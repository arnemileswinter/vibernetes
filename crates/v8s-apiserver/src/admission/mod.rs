//! Admission: the plugins every write passes between authorization and the store.
//!
//! [`Chain`] runs its plugins in order, first all mutations ([`Chain::admit`]), then,
//! on the object as it will be stored, all checks ([`Chain::validate`]). The registry
//! calls both for every create, update and delete; handlers call them for connect
//! requests. One plugin lives in one file named after it.

mod always_pull_images;
mod certificate_approval;
mod certificate_signing;
mod certificate_subject_restriction;
mod cluster_trust_bundle_attest;
mod configuration;
mod default_ingress_class;
mod default_storage_class;
mod default_toleration_seconds;
mod equivalent;
mod event_rate_limit;
mod expression_check;
mod extended_resource_toleration;
mod image_policy_webhook;
mod limit_pod_hard_anti_affinity_topology;
mod limit_ranger;
mod manifests;
mod matching;
mod mutating_admission_policy;
#[cfg(test)]
mod mutating_admission_policy_tests;
mod mutating_admission_webhook;
mod namespace_auto_provision;
mod namespace_exists;
mod namespace_lifecycle;
mod node_declared_feature_validator;
mod node_restriction;
mod owner_references_permission_enforcement;
mod persistent_volume_claim_resize;
mod plugin_configuration;
mod pod_node_selector;
mod pod_resize_validator;
mod pod_security;
mod pod_toleration_restriction;
mod pod_topology_labels;
mod policy;
mod priority;
mod recent;
mod resource_quota;
mod runtime_class;
mod service_account;
mod standard;
mod storage_object_in_use_protection;
#[cfg(test)]
mod subresource_tests;
mod taint_nodes_by_condition;
#[cfg(test)]
mod tests;
mod tolerations;
mod type_checking;
mod validating_admission_policy;
#[cfg(test)]
mod validating_admission_policy_tests;
mod validating_admission_webhook;
mod webhook;
mod webhook_client;
#[cfg(test)]
mod webhook_tests;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

use serde::Deserialize;
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{
    GroupResource, GroupVersionKind, GroupVersionResource, ResourceRef, ResourceScope,
};
use v8s_api::meta::validation::is_qualified_name;
use v8s_api::quantity::Quantity;
use v8s_api::schema::{Floats, Tables, find_untyped};
use v8s_api::status::Status;
use v8s_api::value::Value;

pub use self::always_pull_images::AlwaysPullImages;
pub use self::certificate_approval::CertificateApproval;
pub use self::certificate_signing::CertificateSigning;
pub use self::certificate_subject_restriction::CertificateSubjectRestriction;
pub use self::cluster_trust_bundle_attest::ClusterTrustBundleAttest;
pub use self::default_ingress_class::DefaultIngressClass;
pub use self::default_storage_class::DefaultStorageClass;
pub use self::default_toleration_seconds::DefaultTolerationSeconds;
pub use self::event_rate_limit::{EventRateLimit, EventRateLimitConfiguration};
pub use self::expression_check::check_expression;
pub use self::extended_resource_toleration::ExtendedResourceToleration;
pub use self::image_policy_webhook::{ImagePolicyWebhook, ImagePolicyWebhookConfiguration};
pub use self::limit_pod_hard_anti_affinity_topology::LimitPodHardAntiAffinityTopology;
pub use self::limit_ranger::LimitRanger;
pub use self::mutating_admission_policy::MutatingAdmissionPolicy;
pub use self::mutating_admission_webhook::MutatingAdmissionWebhook;
pub use self::namespace_auto_provision::NamespaceAutoProvision;
pub use self::namespace_exists::NamespaceExists;
pub use self::namespace_lifecycle::NamespaceLifecycle;
pub use self::node_declared_feature_validator::NodeDeclaredFeatureValidator;
pub use self::node_restriction::NodeRestriction;
pub use self::owner_references_permission_enforcement::OwnerReferencesPermissionEnforcement;
pub use self::persistent_volume_claim_resize::PersistentVolumeClaimResize;
pub use self::plugin_configuration::{AdmissionConfiguration, ConfigurationError};
pub use self::pod_node_selector::{PodNodeSelector, PodNodeSelectorConfiguration};
pub use self::pod_resize_validator::PodResizeValidator;
pub use self::pod_security::{
    Level, LevelVersion, PodSecurity, PodSecurityConfiguration, Policy, Version,
};
pub use self::pod_toleration_restriction::{
    PodTolerationRestriction, PodTolerationRestrictionConfiguration,
};
pub use self::pod_topology_labels::PodTopologyLabels;
pub use self::priority::Priority;
pub use self::resource_quota::{
    Charge, LimitedScope, QuotaEvaluator, ResourceList, ResourceQuota, ResourceQuotaConfiguration,
};
pub use self::runtime_class::RuntimeClass;
pub use self::service_account::ServiceAccount;
pub use self::standard::{Dependencies, PluginSelection};
pub use self::storage_object_in_use_protection::StorageObjectInUseProtection;
pub use self::taint_nodes_by_condition::TaintNodesByCondition;
pub use self::type_checking::{ExpressionWarning, check_types};
pub use self::validating_admission_policy::ValidatingAdmissionPolicy;
pub use self::validating_admission_webhook::ValidatingAdmissionWebhook;
pub use self::webhook_client::{
    Backend, Connection, Dialer, Identity, Kubeconfigs, Target, WebhookUsers,
};
use crate::authz::{Attributes, Authorization, Authorizer};
use crate::metrics;
use crate::registry::{ListOptions, Registry, Staged, UserInfo, reshape};
use crate::remarks;
use crate::settle::settled_with;

static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Refuses to judge by a stored object of the core group with a value that is not of its
/// type: a limit read from it would count as one that is not set.
fn check_readable(kind: &str, object: &Value) -> Result<(), Status> {
    let schema = Tables::builtin().kind("", "v1", kind);
    match schema.and_then(|schema| find_untyped(object, schema)) {
        Some(path) => Err(Status::internal_error(format!(
            "{kind} {} cannot be read: {path} is not of its type",
            object.pointer("/metadata/name").unwrap_or(&Value::Null)
        ))),
        None => Ok(()),
    }
}

/// The amount a value stands for, written as a string or as a bare number.
fn quantity(value: &Value) -> Option<Quantity> {
    Quantity::deserialize(value).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Create,
    Update,
    Delete,
    Connect,
}

impl Operation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
        }
    }
}

/// The options of the request, as an admission review reports them.
#[derive(Debug, Clone, PartialEq)]
pub enum Options<'a> {
    None,
    /// `CreateOptions`, `UpdateOptions` or `PatchOptions` by operation.
    Write {
        field_manager: Option<&'a str>,
        field_validation: &'a str,
    },
    Delete(&'a DeleteOptions),
}

/// What is asked, by whom. The object itself is passed alongside: it is `Null` when the
/// operation has none (delete), and the options object of a connect request.
pub struct Request<'a> {
    pub registry: &'a Registry,
    pub operation: Operation,
    pub user: &'a UserInfo,
    pub resource: &'a GroupVersionResource,
    /// The kind of the objects, by what the server serves under the request's path.
    pub kind: &'a GroupVersionKind,
    /// The kind and resource the client addressed. They differ from the two above when
    /// the objects are shown in another form than that.
    pub requested: (&'a GroupVersionKind, &'a GroupVersionResource),
    /// Empty for the resource itself.
    pub subresource: &'a str,
    /// Empty for cluster-scoped resources.
    pub namespace: &'a str,
    /// Empty for a create that leaves the name to `generateName`.
    pub name: &'a str,
    /// The stored object for update and delete.
    pub old_object: Option<&'a Value>,
    pub options: Options<'a>,
    pub dry_run: bool,
}

impl Request<'_> {
    #[must_use]
    pub fn group_resource(&self) -> GroupResource {
        self.resource.group_resource()
    }

    /// Whether the request is for the given resource, whatever its version.
    #[must_use]
    pub fn is_resource(&self, group: &str, resource: &str) -> bool {
        self.resource.group == group && self.resource.resource == resource
    }

    /// Whether the request is for something in a namespace, not for a namespace itself.
    pub(super) fn is_in_namespace(&self) -> bool {
        let is_namespace = self.kind.group.is_empty() && self.kind.kind == "Namespace";
        !self.namespace.is_empty() && !is_namespace
    }

    /// Whether the request creates a pod or can change what one is made of.
    pub(super) fn sets_pod_spec(&self) -> bool {
        self.is_resource("", "pods")
            && matches!(self.operation, Operation::Create | Operation::Update)
            && matches!(self.subresource, "" | "dynamic")
    }

    /// Holds `object`, as a webhook or a policy made it, to the schema of its kind as
    /// decoding a request does: what the schema does not declare is dropped.
    ///
    /// # Errors
    /// What is not of the type the schema declares.
    pub(super) fn reshape(&self, object: &mut Value, floats: Floats) -> Result<(), String> {
        let Ok(info) = self.registry.resource(self.resource) else {
            return Ok(());
        };
        let form = info.form(Some(self.subresource));
        // The options of a connect request are of no form.
        if self.kind != form.kind {
            return Ok(());
        }
        reshape(&form, object, floats)
    }

    /// A 403 naming the object as upstream names it: by its name, else its `generateName`.
    #[must_use]
    pub fn forbidden(&self, object: &Value, cause: impl std::fmt::Display) -> Status {
        let meta = |key| object.pointer(key).and_then(Value::as_str).unwrap_or("");
        let name = if object.is_object() {
            match meta("/metadata/name") {
                "" => meta("/metadata/generateName"),
                name => name,
            }
        } else {
            self.name
        };
        Status::forbidden(&self.group_resource(), name, cause)
    }

    /// The stored object, `None` when it does not exist.
    ///
    /// # Errors
    /// 500 when the lookup itself fails.
    pub fn get(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Option<Value>, Status> {
        let target = ResourceRef {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
            name: name.into(),
            subresource: None,
        };
        match self.registry.get(&target) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(Status::internal_error),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(Status::internal_error(status.message)),
        }
    }

    /// The namespace the request is in.
    ///
    /// # Errors
    /// 404 when it does not exist.
    pub(super) fn own_namespace(&self) -> Result<Value, Status> {
        self.get(&NAMESPACES, None, self.namespace)?
            .ok_or_else(|| Status::not_found(&NAMESPACES.group_resource(), self.namespace))
    }

    /// The name of the class the annotation marks as default; of several, the newest, then
    /// the first by name.
    ///
    /// # Errors
    /// 500 when the lookup itself fails.
    pub fn default_class(
        &self,
        gvr: &GroupVersionResource,
        annotation: &str,
    ) -> Result<Option<String>, Status> {
        let meta = |class: &Value, key: &str| {
            class
                .pointer(&format!("/metadata/{key}"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let mut defaults: Vec<(String, String)> = self
            .list(gvr, None)?
            .iter()
            .filter(|class| {
                class
                    .pointer("/metadata/annotations")
                    .and_then(|a| a.get(annotation))
                    .and_then(Value::as_str)
                    == Some("true")
            })
            .map(|class| (meta(class, "creationTimestamp"), meta(class, "name")))
            .collect();
        defaults.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        Ok(defaults.into_iter().next().map(|(_, name)| name))
    }

    /// Every stored object of a resource, in one namespace or in all.
    ///
    /// # Errors
    /// 500 when the lookup itself fails.
    pub fn list(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
    ) -> Result<Vec<Value>, Status> {
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        let listed = self
            .registry
            .list(&scope, &ListOptions::default())
            .map_err(|status| Status::internal_error(status.message))?;
        listed
            .items
            .iter()
            .map(|bytes| serde_json::from_slice(bytes).map_err(Status::internal_error))
            .collect()
    }
}

/// An access to a resource that a plugin asks the authorizer about.
#[derive(Debug, Clone, Copy)]
pub(super) struct Access<'a> {
    pub verb: &'a str,
    pub group: &'a str,
    pub version: &'a str,
    pub resource: &'a str,
    pub subresource: &'a str,
    pub namespace: &'a str,
    pub name: &'a str,
}

impl Access<'_> {
    pub(super) fn authorize(&self, authorizer: &dyn Authorizer, user: &UserInfo) -> Authorization {
        authorizer.authorize(&Attributes {
            user,
            verb: self.verb,
            is_resource_request: true,
            path: "",
            namespace: self.namespace,
            api_group: self.group,
            api_version: self.version,
            resource: self.resource,
            subresource: self.subresource,
            name: self.name,
            field_selector: "",
            label_selector: "",
        })
    }
}

/// The elements of a list by their `name`, of several with one name the first.
pub(crate) fn by_name(list: &[Value]) -> HashMap<&str, &Value> {
    let mut found = HashMap::with_capacity(list.len());
    for element in list {
        let name = element.get("name").and_then(Value::as_str);
        found.entry(name.unwrap_or_default()).or_insert(element);
    }
    found
}

/// Whether the user holds `verb` on the signer, by its name or by its whole domain.
pub(crate) fn allowed_for_signer(
    authorizer: &dyn Authorizer,
    user: &UserInfo,
    verb: &str,
    signer: &str,
) -> bool {
    let domain = format!("{}/*", signer.split('/').next().unwrap_or_default());
    [signer, &domain].into_iter().any(|name| {
        Access {
            verb,
            group: "certificates.k8s.io",
            version: "*",
            resource: "signers",
            subresource: "",
            namespace: "",
            name,
        }
        .authorize(authorizer, user)
        .is_allowed()
    })
}

#[derive(Debug, Default, Clone)]
pub struct Outcome {
    /// One entry per `Warning` header.
    pub warnings: Vec<String>,
    pub audit_annotations: Vec<(String, String)>,
    /// How many of the annotations are in the audit record.
    published: usize,
    /// A webhook or policy changed the object: it must be defaulted again, and the
    /// built-in plugins see it once more.
    pub mutated_externally: bool,
    /// Set while the mutating plugins run a second time.
    pub reinvocation: bool,
    pub(super) webhooks: mutating_admission_webhook::Reinvocation,
    pub(super) policies: mutating_admission_policy::Reinvocation,
    /// Set by a plugin that was asked in a phase it takes no part in.
    absent: bool,
    /// Writes of plugins that the registry commits with the write of the request.
    pub(crate) staged: Staged,
}

impl Outcome {
    /// Puts what the plugins noted into the audit record of the request, refused or not.
    /// The client of a refused request gets its warnings from here: there is no result
    /// that carries them.
    fn publish(&mut self, refused: bool) {
        for (key, value) in &self.audit_annotations[self.published..] {
            if key.contains('/') && is_qualified_name(key).is_empty() {
                remarks::annotate(key, value);
            } else {
                tracing::warn!(
                    key,
                    "an audit annotation is dropped: its key is not a prefix and a name"
                );
            }
        }
        self.published = self.audit_annotations.len();
        if refused {
            for warning in &self.warnings {
                remarks::warn(warning);
            }
        }
    }
}

/// A plugin that decides from the request and the registry's state alone.
pub trait Plugin: Send + Sync {
    fn name(&self) -> &'static str;

    /// May change the object. Runs before validation of the object.
    ///
    /// # Errors
    /// The `Status` that refuses the request.
    fn admit(
        &self,
        _request: &Request<'_>,
        _object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        outcome.absent = true;
        Ok(())
    }

    /// Sees the object as it will be stored.
    ///
    /// # Errors
    /// The `Status` that refuses the request.
    fn validate(
        &self,
        _request: &Request<'_>,
        _object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        outcome.absent = true;
        Ok(())
    }
}

/// A plugin that waits for something: another server, or a write of its own.
pub trait AsyncPlugin: Send + Sync {
    fn name(&self) -> &'static str;

    fn admit<'a>(
        &'a self,
        _request: &'a Request<'a>,
        _object: &'a mut Value,
        outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        outcome.absent = true;
        Box::pin(std::future::ready(Ok(())))
    }

    fn validate<'a>(
        &'a self,
        _request: &'a Request<'a>,
        _object: &'a Value,
        outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        outcome.absent = true;
        Box::pin(std::future::ready(Ok(())))
    }

    /// Whether `validate` stages writes in the outcome. It is then asked again when one of
    /// them loses against another writer.
    fn stages(&self) -> bool {
        false
    }
}

pub enum Step {
    Sync(Box<dyn Plugin>),
    Async(Box<dyn AsyncPlugin>),
}

impl Step {
    pub fn sync(plugin: impl Plugin + 'static) -> Self {
        Self::Sync(Box::new(plugin))
    }

    pub fn asynchronous(plugin: impl AsyncPlugin + 'static) -> Self {
        Self::Async(Box::new(plugin))
    }

    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sync(plugin) => plugin.name(),
            Self::Async(plugin) => plugin.name(),
        }
    }

    /// Counts that the plugin was asked, if it takes part in `phase`.
    fn count(
        &self,
        phase: metrics::Step,
        request: &Request<'_>,
        outcome: &mut Outcome,
        rejected: bool,
        started: Instant,
    ) {
        if !std::mem::take(&mut outcome.absent) {
            let operation = request.operation.as_str();
            metrics::admission_controller(
                self.name(),
                phase,
                operation,
                rejected,
                started.elapsed(),
            );
        }
    }
}

pub struct Chain {
    steps: Vec<Step>,
}

impl Chain {
    #[must_use]
    pub fn new(steps: Vec<Step>) -> Self {
        Self { steps }
    }

    /// The names of the plugins in the order they run.
    pub fn names(&self) -> impl Iterator<Item = &'static str> {
        self.steps.iter().map(Step::name)
    }

    async fn mutate(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        for step in &self.steps {
            let started = Instant::now();
            let admitted = match step {
                Step::Sync(plugin) => {
                    let mut state = (std::mem::take(object), std::mem::take(outcome));
                    let admitted = settled_with(&mut state, |(object, outcome)| {
                        plugin.admit(request, object, outcome)
                    })
                    .await;
                    (*object, *outcome) = state;
                    admitted.flatten()
                }
                Step::Async(plugin) => plugin.admit(request, object, outcome).await,
            };
            let rejected = admitted.is_err();
            step.count(metrics::Step::Admit, request, outcome, rejected, started);
            admitted?;
        }
        Ok(())
    }

    /// Runs the mutating phase. When a webhook or policy changed the object, every
    /// plugin runs once more so that none decides on an object it has not seen.
    ///
    /// # Errors
    /// The `Status` of the first plugin that refuses.
    pub async fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let started = Instant::now();
        let mut result = self.mutate(request, object, outcome).await;
        if result.is_ok() && outcome.mutated_externally {
            outcome.reinvocation = true;
            result = self.mutate(request, object, outcome).await;
            outcome.reinvocation = false;
        }
        metrics::admission_step(
            metrics::Step::Admit,
            request.operation.as_str(),
            result.is_err(),
            started.elapsed(),
        );
        outcome.publish(result.is_err());
        result
    }

    async fn check(
        &self,
        request: &Request<'_>,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        for step in &self.steps {
            let started = Instant::now();
            let validated = match step {
                Step::Sync(plugin) => {
                    let mut state = std::mem::take(outcome);
                    let validated = settled_with(&mut state, |outcome| {
                        plugin.validate(request, object, outcome)
                    })
                    .await;
                    *outcome = state;
                    validated.flatten()
                }
                Step::Async(plugin) => plugin.validate(request, object, outcome).await,
            };
            let rejected = validated.is_err();
            step.count(metrics::Step::Validate, request, outcome, rejected, started);
            validated?;
        }
        Ok(())
    }

    /// Has the plugins that staged writes decide again, after one of the writes lost
    /// against another writer.
    ///
    /// # Errors
    /// The `Status` of the first plugin that refuses.
    pub(crate) async fn restage(
        &self,
        request: &Request<'_>,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        outcome.staged = Staged::default();
        for step in &self.steps {
            if let Step::Async(plugin) = step
                && plugin.stages()
            {
                plugin.validate(request, object, outcome).await?;
            }
        }
        Ok(())
    }

    /// Runs the validating phase.
    ///
    /// # Errors
    /// The `Status` of the first plugin that refuses.
    pub async fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let started = Instant::now();
        let result = self.check(request, object, outcome).await;
        metrics::admission_step(
            metrics::Step::Validate,
            request.operation.as_str(),
            result.is_err(),
            started.elapsed(),
        );
        outcome.publish(result.is_err());
        result
    }
}
