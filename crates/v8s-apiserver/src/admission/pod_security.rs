mod api;
mod configuration;
mod policy;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_api::value::Value;

use self::api::{AUDIT, ENFORCE, WARN, label, policy_to_evaluate};
pub use self::api::{Level, LevelVersion, Policy, Version};
use self::policy::{Finding, evaluate};
use super::{Operation, Outcome, Plugin, Request};

static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");
static PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");

const ANNOTATION_PREFIX: &str = "pod-security.kubernetes.io/";
/// Existing pods looked at when a namespace's enforce level changes, and the time
/// spent on them; what lies beyond is reported as not checked.
const NAMESPACE_MAX_PODS_TO_CHECK: usize = 3000;
const NAMESPACE_POD_CHECK_TIMEOUT: Duration = Duration::from_secs(1);

/// Resources carrying a pod template, with the path to it. Their pods are refused
/// when created, so the template only draws warnings and audit annotations.
const TEMPLATES: [(&str, &str, &str); 8] = [
    ("", "replicationcontrollers", "/spec/template"),
    ("", "podtemplates", "/template"),
    ("apps", "replicasets", "/spec/template"),
    ("apps", "deployments", "/spec/template"),
    ("apps", "statefulsets", "/spec/template"),
    ("apps", "daemonsets", "/spec/template"),
    ("batch", "jobs", "/spec/template"),
    ("batch", "cronjobs", "/spec/jobTemplate/spec/template"),
];
const IGNORED_POD_SUBRESOURCES: [&str; 8] = [
    "exec",
    "attach",
    "binding",
    "eviction",
    "log",
    "portforward",
    "proxy",
    "status",
];

/// The cluster-wide part of pod security: what applies where no label says otherwise,
/// and who is not subject to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodSecurityConfiguration {
    pub defaults: Policy,
    pub exempt_usernames: Vec<String>,
    pub exempt_runtime_classes: Vec<String>,
    pub exempt_namespaces: Vec<String>,
}

/// Holds pods to the Pod Security Standards level their namespace's labels select.
pub struct PodSecurity {
    configuration: PodSecurityConfiguration,
    max_pods_to_check: usize,
    pod_check_timeout: Duration,
}

fn text<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value.pointer(pointer).and_then(Value::as_str).unwrap_or("")
}

fn list<'a>(value: &'a Value, pointer: &str) -> &'a [Value] {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn forbidden_detail(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|finding| match finding.detail.as_str() {
            "" => finding.reason.clone(),
            detail => format!("{} ({detail})", finding.reason),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn named<'a>(items: &'a [Value], name: &str) -> Option<&'a Value> {
    items.iter().find(|item| text(item, "/name") == name)
}

/// Whether an update can change what the pod violates: only images and volumes can
/// change in a pod's spec, besides fields no check reads.
fn is_significant_pod_update(pod: &Value, old: &Value) -> bool {
    let image_changed = |new: &Value, old: &Value| text(new, "/image") != text(old, "/image");
    let (init, old_init) = (
        list(pod, "/spec/initContainers"),
        list(old, "/spec/initContainers"),
    );
    if init.len() != old_init.len() {
        return true;
    }
    let without_size_limit = |volume: &Value| {
        let mut volume = volume.clone();
        if let Some(empty_dir) = volume.get_mut("emptyDir").and_then(Value::as_object_mut) {
            empty_dir.remove("sizeLimit");
        }
        volume
    };
    let old_volumes = list(old, "/spec/volumes");
    for volume in list(pod, "/spec/volumes") {
        let Some(before) = named(old_volumes, text(volume, "/name")) else {
            return true;
        };
        let both_empty_dir = [volume, before]
            .iter()
            .all(|v| v.get("emptyDir").is_some_and(Value::is_object));
        let changed = if both_empty_dir {
            without_size_limit(volume) != without_size_limit(before)
        } else {
            volume != before
        };
        if changed {
            return true;
        }
    }
    for kind in ["/spec/containers", "/spec/ephemeralContainers"] {
        let before = list(old, kind);
        for container in list(pod, kind) {
            match named(before, text(container, "/name")) {
                Some(old) if !image_changed(container, old) => {}
                _ => return true,
            }
        }
    }
    init.iter()
        .zip(old_init)
        .any(|(new, old)| image_changed(new, old))
}

impl PodSecurity {
    #[must_use]
    pub const fn new(configuration: PodSecurityConfiguration) -> Self {
        Self {
            configuration,
            max_pods_to_check: NAMESPACE_MAX_PODS_TO_CHECK,
            pod_check_timeout: NAMESPACE_POD_CHECK_TIMEOUT,
        }
    }

    fn exempt_namespace(&self, namespace: &str) -> bool {
        !namespace.is_empty()
            && self
                .configuration
                .exempt_namespaces
                .iter()
                .any(|exempt| exempt == namespace)
    }

    fn exempt_user(&self, user: &str) -> bool {
        !user.is_empty()
            && self
                .configuration
                .exempt_usernames
                .iter()
                .any(|exempt| exempt == user)
    }

    fn exempt_runtime_class(&self, spec: &Value) -> bool {
        let class = text(spec, "/runtimeClassName");
        !class.is_empty()
            && self
                .configuration
                .exempt_runtime_classes
                .iter()
                .any(|exempt| exempt == class)
    }

    /// The warning for labels on an exempt namespace, which have no effect there.
    fn exempt_namespace_warning(&self, namespace: &Value, policy: &Policy) -> Option<String> {
        if policy.fully_privileged() || policy.equivalent(&self.configuration.defaults) {
            return None;
        }
        let ignored: Vec<String> = [
            (ENFORCE, policy.enforce),
            (AUDIT, policy.audit),
            (WARN, policy.warn),
        ]
        .into_iter()
        .filter(|(mode, selected)| {
            selected.level != Level::Privileged
                && (label(namespace, mode).is_some()
                    || label(namespace, &format!("{mode}-version")).is_some())
        })
        .map(|(mode, selected)| format!("{mode}={selected}"))
        .collect();
        Some(format!(
            "namespace {:?} is exempt from Pod Security, and the policy ({}) will be ignored",
            text(namespace, "/metadata/name"),
            ignored.join(", ")
        ))
    }

    fn validate_namespace(
        &self,
        request: &Request<'_>,
        namespace: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.subresource.is_empty() {
            return Ok(());
        }
        let name = text(namespace, "/metadata/name");
        let defaults = self.configuration.defaults;
        let (policy, errors) = policy_to_evaluate(namespace, defaults);
        let invalid = || Status::invalid(&request.kind.group_kind(), name, &errors);
        let old = match (request.operation, request.old_object) {
            (Operation::Create, _) => {
                if !errors.is_empty() {
                    return Err(invalid());
                }
                if self.exempt_namespace(name) {
                    outcome
                        .warnings
                        .extend(self.exempt_namespace_warning(namespace, &policy));
                }
                return Ok(());
            }
            (Operation::Update, Some(old)) => old,
            _ => return Ok(()),
        };
        let (old_policy, old_errors) = policy_to_evaluate(old, defaults);
        // Labels that were already wrong may stay as they are, so that the namespace
        // can still be changed otherwise.
        if !errors.is_empty() && errors != old_errors {
            return Err(invalid());
        }
        let (new, before) = (policy.enforce, old_policy.enforce);
        let relaxed = new.version == before.version && new.level <= before.level;
        if new == before || new.level == Level::Privileged || relaxed {
            return Ok(());
        }
        if self.exempt_namespace(name) {
            outcome
                .warnings
                .extend(self.exempt_namespace_warning(namespace, &policy));
            return Ok(());
        }
        outcome
            .warnings
            .extend(self.evaluate_pods_in_namespace(request, name, new));
        Ok(())
    }

    /// Pods to check first: one per controller, since replicas look alike.
    fn prioritize<'a>(&self, pods: &'a [Value]) -> Vec<&'a Value> {
        let mut prioritized = Vec::with_capacity(pods.len());
        let mut replicas = Vec::new();
        let mut controllers = BTreeSet::new();
        for pod in pods {
            if self.exempt_runtime_class(pod.get("spec").unwrap_or(&Value::Null)) {
                continue;
            }
            let controller = list(pod, "/metadata/ownerReferences")
                .iter()
                .find(|owner| owner.get("controller").and_then(Value::as_bool) == Some(true));
            match controller {
                Some(owner) if !controllers.insert(text(owner, "/uid")) => replicas.push(pod),
                _ => prioritized.push(pod),
            }
        }
        prioritized.append(&mut replicas);
        prioritized
    }

    /// Warnings about the pods of a namespace that violate its new enforce level.
    fn evaluate_pods_in_namespace(
        &self,
        request: &Request<'_>,
        namespace: &str,
        enforce: LevelVersion,
    ) -> Vec<String> {
        let deadline = Instant::now() + self.pod_check_timeout;
        let Ok(pods) = request.list(&PODS, Some(namespace)) else {
            return vec![
                "failed to list pods while checking new PodSecurity enforce level".to_owned(),
            ];
        };
        let prioritized = self.prioritize(&pods);
        let total = prioritized.len();
        let mut checked = total.min(self.max_pods_to_check);
        // Per distinct set of reasons: the first pod by name and how many pods share it.
        let mut violations: BTreeMap<String, (&str, usize)> = BTreeMap::new();
        for (index, pod) in prioritized.iter().take(checked).enumerate() {
            let empty = Value::Null;
            let findings = evaluate(
                enforce,
                pod.get("metadata").unwrap_or(&empty),
                pod.get("spec").unwrap_or(&empty),
            );
            if !findings.is_empty() {
                let reasons = findings
                    .iter()
                    .map(|finding| finding.reason.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let name = text(pod, "/metadata/name");
                let entry = violations.entry(reasons).or_insert((name, 0));
                entry.0 = entry.0.min(name);
                entry.1 += 1;
            }
            if Instant::now() >= deadline {
                checked = index + 1;
                break;
            }
        }
        let mut warnings = Vec::new();
        if checked < total {
            warnings.push(format!(
                "new PodSecurity enforce level only checked against the first {checked} of \
                 {total} existing pods"
            ));
        }
        if !violations.is_empty() {
            warnings.push(format!(
                "existing pods in namespace {namespace:?} violate the new PodSecurity enforce \
                 level {:?}",
                enforce.to_string()
            ));
        }
        let mut per_pod: Vec<String> = violations
            .into_iter()
            .map(|(reasons, (pod, count))| match count {
                1 => format!("{pod}: {reasons}"),
                2 => format!("{pod} (and 1 other pod): {reasons}"),
                _ => format!("{pod} (and {} other pods): {reasons}", count - 1),
            })
            .collect();
        per_pod.sort();
        warnings.append(&mut per_pod);
        warnings
    }

    /// Whether an exemption by namespace or user applies; records which.
    fn exempt(&self, request: &Request<'_>, outcome: &mut Outcome) -> bool {
        let reason = if self.exempt_namespace(request.namespace) {
            "namespace"
        } else if self.exempt_user(&request.user.name) {
            "user"
        } else {
            return false;
        };
        annotate(outcome, "exempt", reason);
        true
    }

    fn validate_pod(
        &self,
        request: &Request<'_>,
        pod: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if IGNORED_POD_SUBRESOURCES.contains(&request.subresource) || self.exempt(request, outcome)
        {
            return Ok(());
        }
        let namespace = match request.get(&NAMESPACES, None, request.namespace) {
            Ok(Some(namespace)) => namespace,
            failed => {
                let cause = match failed {
                    Err(status) => status.message,
                    _ => format!("namespaces {:?} not found", request.namespace),
                };
                let status = Status::internal_error(format_args!(
                    "failed to lookup namespace {:?}",
                    request.namespace
                ));
                annotate(outcome, "error", &format!("{}: {cause}", status.message));
                return Err(status);
            }
        };
        let (policy, errors) = policy_to_evaluate(&namespace, self.configuration.defaults);
        if errors.is_empty() && policy.fully_privileged() {
            annotate(outcome, "enforce-policy", "privileged:latest");
            return Ok(());
        }
        if !pod.is_object() {
            let status = Status::bad_request("failed to decode pod");
            annotate(outcome, "error", &status.message);
            return Err(status);
        }
        if request.operation == Operation::Update
            && request
                .old_object
                .is_some_and(|old| !is_significant_pod_update(pod, old))
        {
            return Ok(());
        }
        let empty = Value::Null;
        self.evaluate_pod(
            request,
            policy,
            errors.aggregate(),
            (
                pod,
                pod.get("metadata").unwrap_or(&empty),
                pod.get("spec").unwrap_or(&empty),
            ),
            true,
            outcome,
        )
    }

    fn validate_pod_controller(
        &self,
        request: &Request<'_>,
        template_path: &str,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.subresource.is_empty() || self.exempt(request, outcome) {
            return Ok(());
        }
        let namespace = match request.get(&NAMESPACES, None, request.namespace) {
            Ok(Some(namespace)) => namespace,
            failed => {
                let cause = match failed {
                    Err(status) => status.message,
                    _ => format!("namespaces {:?} not found", request.namespace),
                };
                annotate(
                    outcome,
                    "error",
                    &format!(
                        "failed to lookup namespace {:?}: {cause}",
                        request.namespace
                    ),
                );
                return Ok(());
            }
        };
        let (policy, errors) = policy_to_evaluate(&namespace, self.configuration.defaults);
        if errors.is_empty()
            && policy.warn.level == Level::Privileged
            && policy.audit.level == Level::Privileged
        {
            return Ok(());
        }
        let Some(template) = object.pointer(template_path).filter(|t| t.is_object()) else {
            return Ok(());
        };
        let empty = Value::Null;
        self.evaluate_pod(
            request,
            policy,
            errors.aggregate(),
            (
                object,
                template.get("metadata").unwrap_or(&empty),
                template.get("spec").unwrap_or(&empty),
            ),
            false,
            outcome,
        )
    }

    /// Applies the three modes to a pod or pod template. `subject` is the request's
    /// object with the pod metadata and pod spec found in it.
    fn evaluate_pod(
        &self,
        request: &Request<'_>,
        policy: Policy,
        label_errors: Option<String>,
        subject: (&Value, &Value, &Value),
        enforce: bool,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let (object, metadata, spec) = subject;
        if self.exempt_runtime_class(spec) {
            annotate(outcome, "exempt", "runtimeClass");
            return Ok(());
        }
        if let Some(errors) = label_errors {
            annotate(
                outcome,
                "error",
                &format!("Failed to parse policy: {errors}"),
            );
        }
        let mut refusal = None;
        if enforce {
            annotate(outcome, "enforce-policy", &policy.enforce.to_string());
            let findings = evaluate(policy.enforce, metadata, spec);
            if !findings.is_empty() {
                let name = match request.name {
                    "" => text(object, "/metadata/name"),
                    name => name,
                };
                refusal = Some(Status::forbidden(
                    &request.group_resource(),
                    name,
                    format_args!(
                        "violates PodSecurity {:?}: {}",
                        policy.enforce.to_string(),
                        forbidden_detail(&findings)
                    ),
                ));
            }
        }
        let audit = evaluate(policy.audit, metadata, spec);
        if !audit.is_empty() {
            annotate(
                outcome,
                "audit-violations",
                &format!(
                    "would violate PodSecurity {:?}: {}",
                    policy.audit.to_string(),
                    forbidden_detail(&audit)
                ),
            );
        }
        if let Some(status) = refusal {
            return Err(status);
        }
        // What enforce has just allowed need not be warned about.
        if !(enforce && policy.warn == policy.enforce) {
            let warn = evaluate(policy.warn, metadata, spec);
            if !warn.is_empty() {
                outcome.warnings.push(format!(
                    "would violate PodSecurity {:?}: {}",
                    policy.warn.to_string(),
                    forbidden_detail(&warn)
                ));
            }
        }
        Ok(())
    }
}

fn annotate(outcome: &mut Outcome, key: &str, value: &str) {
    outcome
        .audit_annotations
        .push((format!("{ANNOTATION_PREFIX}{key}"), value.to_owned()));
}

impl Plugin for PodSecurity {
    fn name(&self) -> &'static str {
        "PodSecurity"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !matches!(request.operation, Operation::Create | Operation::Update) {
            return Ok(());
        }
        if request.is_resource("", "namespaces") {
            return self.validate_namespace(request, object, outcome);
        }
        if request.is_resource("", "pods") {
            return self.validate_pod(request, object, outcome);
        }
        let template = TEMPLATES
            .iter()
            .find(|(group, resource, _)| request.is_resource(group, resource));
        match template {
            Some((_, _, path)) => self.validate_pod_controller(request, path, object, outcome),
            None => Ok(()),
        }
    }
}
