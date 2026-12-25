//! Pod: defaults, validation, the rules for updates through the pod itself and through
//! `status`, `ephemeralcontainers` and `resize`, graceful deletion, and the created
//! subresources `binding` and `eviction`.

mod binding;
mod eviction;
mod printer;
#[cfg(test)]
mod tests;
mod update;

use serde_json::json;
use v8s_api::ident::ResourceRef;
use v8s_api::quantity::Quantity;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::time::Time;
use v8s_api::value::Value;

use super::access::{
    child_mut, default_to, existing_mut, field, int, list, list_mut, map, remove, semantic_eq, set,
    string, strings,
};
use super::apimachinery::nonnegative;
use super::podspec::{self, Options, containers};
use super::resources::{self, resource_list};
use super::{Column, Context, Generation, Strategy, SubresourceFuture, field_at};
use crate::registry::WriteOptions;

pub struct Pod;

const SCHEDULED: &str = "PodScheduled";
const MIRROR_ANNOTATION: &str = "kubernetes.io/config.mirror";

fn spec(pod: &Value) -> &Value {
    pod.get("spec").unwrap_or(&Value::Null)
}

fn status(pod: &Value) -> &Value {
    pod.get("status").unwrap_or(&Value::Null)
}

fn metadata(pod: &Value) -> &Value {
    pod.get("metadata").unwrap_or(&Value::Null)
}

fn options(pod: &Value, old: Option<&Value>) -> Options {
    let mut options = Options::new(
        pod.get("spec"),
        old.and_then(|old| old.get("spec")),
        old.and_then(|old| old.get("metadata")),
    );
    options.resource_is_pod = true;
    options
}

/// Sets or replaces the condition of its type. The transition time moves only when the
/// status changes.
fn update_condition(pod: &mut Value, mut condition: Value, now: Time) {
    let Some(Value::Object(status)) = child_mut(pod, "status") else {
        return;
    };
    let conditions = status
        .entry("conditions")
        .or_insert_with(|| Value::Array(Vec::new()));
    let Some(conditions) = conditions.as_array_mut() else {
        return;
    };
    let existing = conditions
        .iter_mut()
        .find(|c| string(c, "type") == string(&condition, "type"));
    let mut transition = Value::from(now.to_string());
    match existing {
        Some(existing) => {
            if string(existing, "status") == string(&condition, "status")
                && let Some(kept) = field(existing, "lastTransitionTime")
            {
                transition = kept.clone();
            }
            set(&mut condition, "lastTransitionTime", transition);
            *existing = condition;
        }
        None => {
            set(&mut condition, "lastTransitionTime", transition);
            conditions.push(condition);
        }
    }
}

fn has_condition(pod: &Value, kind: &str, status_value: &str) -> bool {
    list(status(pod), "conditions")
        .iter()
        .any(|c| string(c, "type") == kind && string(c, "status") == status_value)
}

fn is_restartable_init(container: &Value) -> bool {
    string(container, "restartPolicy") == "Always"
}

fn requirements_qos(resources: Option<&Value>) -> &'static str {
    let resources = resources.unwrap_or(&Value::Null);
    if map(resources, "requests").is_empty() && map(resources, "limits").is_empty() {
        return "BestEffort";
    }
    let amount = |kind: &str, name: &str| {
        resource_list(resources, kind)
            .find(|(n, _)| *n == name)
            .map_or_else(Quantity::default, |(_, q)| q)
    };
    let mut class = "";
    for name in [resources::CPU, resources::MEMORY] {
        let (request, limit) = (amount("requests", name), amount("limits", name));
        let this = if request != limit {
            return "Burstable";
        } else if request.is_zero() {
            "BestEffort"
        } else {
            "Guaranteed"
        };
        if class.is_empty() {
            class = this;
        } else if class != this {
            return "Burstable";
        }
    }
    class
}

fn has_compute(resources: &Value) -> bool {
    ["requests", "limits"].iter().any(|kind| {
        map(resources, kind)
            .keys()
            .any(|name| name == resources::CPU || name == resources::MEMORY)
    })
}

/// The QoS class the resources of a pod put it in.
fn compute_qos(pod: &Value) -> &'static str {
    let spec = spec(pod);
    if let Some(resources) = field(spec, "resources").filter(|r| has_compute(r)) {
        return requirements_qos(Some(resources));
    }
    let mut class = "";
    for container in list(spec, "initContainers")
        .iter()
        .chain(list(spec, "containers"))
    {
        let this = requirements_qos(container.get("resources"));
        if this == "Burstable" {
            return this;
        } else if class.is_empty() {
            class = this;
        } else if class != this {
            return "Burstable";
        }
    }
    if class.is_empty() {
        "BestEffort"
    } else {
        class
    }
}

pub(crate) fn qos(pod: &Value) -> &str {
    match string(status(pod), "qosClass") {
        "" => compute_qos(pod),
        class => class,
    }
}

/// Appends a requirement to `term.labelSelector` for every listed key the pod has a label
/// for.
fn merge_label_keys(term: &mut Value, keys_field: &str, operator: &str, labels: &Value) {
    let keys: Vec<String> = strings(term, keys_field).map(str::to_owned).collect();
    let Some(Value::Object(selector)) = existing_mut(term, "labelSelector") else {
        return;
    };
    for key in keys {
        let Some(value) = labels.get(&key) else {
            continue;
        };
        let expressions = selector
            .entry("matchExpressions")
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(expressions) = expressions.as_array_mut() {
            expressions.push(json!({"key": key, "operator": operator, "values": [value]}));
        }
    }
}

fn merge_label_keys_into_selectors(pod: &mut Value) {
    let labels = metadata(pod).get("labels").cloned().unwrap_or_default();
    let Some(spec) = existing_mut(pod, "spec") else {
        return;
    };
    for kind in ["podAffinity", "podAntiAffinity"] {
        let Some(affinity) = existing_mut(spec, "affinity").and_then(|a| existing_mut(a, kind))
        else {
            continue;
        };
        for term in list_mut(affinity, "requiredDuringSchedulingIgnoredDuringExecution") {
            merge_label_keys(term, "matchLabelKeys", "In", &labels);
            merge_label_keys(term, "mismatchLabelKeys", "NotIn", &labels);
        }
        for weighted in list_mut(affinity, "preferredDuringSchedulingIgnoredDuringExecution") {
            if let Some(term) = existing_mut(weighted, "podAffinityTerm") {
                merge_label_keys(term, "matchLabelKeys", "In", &labels);
                merge_label_keys(term, "mismatchLabelKeys", "NotIn", &labels);
            }
        }
    }
    for constraint in list_mut(spec, "topologySpreadConstraints") {
        merge_label_keys(constraint, "matchLabelKeys", "In", &labels);
    }
}

type Amounts = std::collections::BTreeMap<String, Quantity>;

fn add_to(total: &mut Amounts, container: &Value, kind: &str) {
    for (name, quantity) in resource_list(container.get("resources").unwrap_or(&Value::Null), kind)
    {
        total.entry(name.to_owned()).or_default().add(&quantity);
    }
}

fn raise_to(total: &mut Amounts, other: &Amounts) {
    for (name, quantity) in other {
        let entry = total.entry(name.clone()).or_default();
        if *quantity > *entry {
            *entry = quantity.clone();
        }
    }
}

/// What the containers of a pod ask for together: the sum over the containers that run
/// side by side, or the largest init step if that is more.
fn aggregate(spec: &Value, kind: &str) -> Amounts {
    let mut running = Amounts::new();
    for container in list(spec, "containers") {
        add_to(&mut running, container, kind);
    }
    let (mut sidecars, mut peak) = (Amounts::new(), Amounts::new());
    for container in list(spec, "initContainers") {
        if is_restartable_init(container) {
            add_to(&mut running, container, kind);
            add_to(&mut sidecars, container, kind);
            raise_to(&mut peak, &sidecars);
        } else {
            let mut step = sidecars.clone();
            add_to(&mut step, container, kind);
            raise_to(&mut peak, &step);
        }
    }
    raise_to(&mut running, &peak);
    running
}

fn is_pod_level(name: &str) -> bool {
    name == resources::CPU || name == resources::MEMORY || resources::is_huge_page(name)
}

/// Completes pod-level resources from each other and from the containers.
fn default_pod_level_resources(pod: &mut Value) {
    let pod_spec = spec(pod);
    let Some(given) = field(pod_spec, "resources") else {
        return;
    };
    if map(given, "requests").is_empty() && map(given, "limits").is_empty() {
        return;
    }
    let mut requests = map(given, "requests").clone();
    let mut limits = map(given, "limits").clone();
    let container_limits = aggregate(pod_spec, "limits");
    for (name, limit) in &container_limits {
        if resources::is_huge_page(name)
            && !requests.contains_key(name)
            && !limits.contains_key(name)
        {
            limits.insert(name.clone(), limit.to_string().into());
        }
    }
    for (name, request) in aggregate(pod_spec, "requests") {
        if !requests.contains_key(&name)
            && is_pod_level(&name)
            && resources::is_overcommit_allowed(&name)
        {
            requests.insert(name, request.to_string().into());
        }
    }
    for (name, limit) in &limits {
        if !requests.contains_key(name) && is_pod_level(name) {
            requests.insert(name.clone(), limit.clone());
        }
    }
    let every_container_limits = |name: &str| {
        ["initContainers", "containers", "ephemeralContainers"]
            .iter()
            .flat_map(|kind| list(pod_spec, kind))
            .all(|c| {
                c.get("resources")
                    .is_some_and(|r| map(r, "limits").contains_key(name))
            })
    };
    let candidates: Vec<String> = requests
        .keys()
        .filter(|name| is_pod_level(name) && !limits.contains_key(*name))
        .filter(|name| every_container_limits(name))
        .cloned()
        .collect();
    for name in candidates {
        let Some(mut limit) = container_limits.get(&name).cloned() else {
            continue;
        };
        if let Some(request) = requests.get(&name).and_then(resources::quantity)
            && request > limit
        {
            limit = request;
        }
        limits.insert(name, limit.to_string().into());
    }
    let Some(resources) = existing_mut(pod, "spec").and_then(|s| existing_mut(s, "resources"))
    else {
        return;
    };
    if !requests.is_empty() {
        set(resources, "requests", Value::Object(requests));
    }
    if !limits.is_empty() {
        set(resources, "limits", Value::Object(limits));
    }
}

/// A pod keeps the pod-level resources it has when an update leaves them out.
fn keep_pod_level_resources(pod: &mut Value, old: &Value) {
    if field(spec(pod), "resources").is_none()
        && let Some(resources) = field(spec(old), "resources")
        && let Some(spec) = existing_mut(pod, "spec")
    {
        set(spec, "resources", resources.clone());
    }
}

fn bump_generation(pod: &mut Value, old: &Value) {
    if semantic_eq(pod.get("spec"), old.get("spec")) {
        return;
    }
    let generation = int(metadata(old), "generation").unwrap_or(0) + 1;
    if let Some(metadata) = existing_mut(pod, "metadata") {
        set(metadata, "generation", generation);
    }
}

/// A status update that leaves an observed generation out means the one already recorded.
fn keep_observed_generations(pod: &mut Value, old: &Value) {
    let old_status = status(old);
    let Some(status) = existing_mut(pod, "status") else {
        return;
    };
    if int(status, "observedGeneration").unwrap_or(0) == 0
        && let Some(observed) = field(old_status, "observedGeneration")
    {
        set(status, "observedGeneration", observed.clone());
    }
    let mut used = vec![false; list(old_status, "conditions").len()];
    for condition in list_mut(status, "conditions") {
        let previous = list(old_status, "conditions")
            .iter()
            .enumerate()
            .find(|(i, c)| !used[*i] && string(c, "type") == string(condition, "type"));
        let Some((index, previous)) = previous else {
            continue;
        };
        used[index] = true;
        if int(condition, "observedGeneration").unwrap_or(0) == 0
            && let Some(observed) = field(previous, "observedGeneration")
        {
            set(condition, "observedGeneration", observed.clone());
        }
    }
}

/// The checks every write of a pod makes on the whole object.
fn validate_metadata_and_spec(pod: &Value, options: &Options) -> ErrorList {
    let spec_path = Path::new("spec");
    let pod_spec = spec(pod);
    let mut errors = podspec::validate_pod_specific_annotations(
        metadata(pod),
        pod_spec,
        &Path::new("metadata").child("annotations"),
        options,
    );
    errors.append(podspec::validate(
        pod_spec,
        pod.get("metadata"),
        &spec_path,
        options,
    ));
    if string(pod_spec, "serviceAccountName").is_empty() {
        for (v, volume) in list(pod_spec, "volumes").iter().enumerate() {
            let sources = volume
                .get("projected")
                .map(|projected| list(projected, "sources"))
                .unwrap_or_default();
            for (s, source) in sources.iter().enumerate() {
                if field(source, "serviceAccountToken").is_some() {
                    let path = spec_path
                        .child("volumes")
                        .index(v)
                        .child("projected")
                        .child("sources")
                        .index(s)
                        .child("serviceAccountToken");
                    errors.push(Error::forbidden(
                        &path,
                        "must not be specified when serviceAccountName is not set",
                    ));
                }
            }
        }
    }
    if let Some(seconds) = int(pod_spec, "terminationGracePeriodSeconds") {
        errors.append(nonnegative(
            seconds,
            &spec_path.child("terminationGracePeriodSeconds"),
        ));
    }
    for kind in ["containers", "initContainers"] {
        errors.append(containers::validate_containers_only_for_pod(
            list(pod_spec, kind),
            &spec_path.child(kind),
        ));
    }
    errors
}

fn validate_create(pod: &Value) -> ErrorList {
    let mut errors = validate_metadata_and_spec(pod, &options(pod, None));
    let spec_path = Path::new("spec");
    let pod_spec = spec(pod);
    errors.append(podspec::validate_seccomp_annotations_and_fields(
        metadata(pod),
        pod_spec,
        &spec_path,
    ));
    errors.append(
        podspec::validate_app_armor_annotations_and_fields_match_on_create(
            metadata(pod),
            pod_spec,
            &spec_path,
        ),
    );
    if !list(pod_spec, "ephemeralContainers").is_empty() {
        errors.push(Error::forbidden(
            &spec_path.child("ephemeralContainers"),
            "cannot be set on create",
        ));
    }
    if !string(pod_spec, "nodeName").is_empty() && !list(pod_spec, "schedulingGates").is_empty() {
        errors.push(Error::forbidden(
            &spec_path.child("nodeName"),
            "cannot be set until all schedulingGates have been cleared",
        ));
    }
    errors
}

/// Gives a pod that does not come through the API, a node's static pod, the defaults
/// and the checks of one that is created there.
///
/// # Errors
/// What is invalid about the pod.
pub fn default_and_validate(pod: &mut Value) -> Result<(), String> {
    podspec::set_pod_defaults(pod);
    merge_label_keys_into_selectors(pod);
    default_pod_level_resources(pod);
    let mut errors = crate::registry::objectmeta::validate(pod, true, Pod.name_validator());
    errors.append(validate_create(pod));
    errors.aggregate().map_or(Ok(()), Err)
}

impl Strategy for Pod {
    fn generation(&self) -> Generation {
        Generation::Fixed
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &[
            "spec.nodeName",
            "spec.restartPolicy",
            "spec.schedulerName",
            "spec.serviceAccountName",
            "spec.hostNetwork",
            "status.phase",
            "status.podIP",
            "status.nominatedNodeName",
        ]
    }

    fn field(&self, object: &Value, name: &str) -> String {
        match name {
            "spec.hostNetwork" => super::access::is_true(spec(object), "hostNetwork").to_string(),
            "status.podIP" => list(status(object), "podIPs")
                .first()
                .map(|ip| string(ip, "ip").to_owned())
                .unwrap_or_default(),
            _ => field_at(object, name),
        }
    }

    fn columns(&self) -> &'static [Column] {
        &printer::COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        printer::cells(object, crate::registry::now())
    }

    fn prepare_for_create(&self, ctx: &Context<'_>, object: &mut Value) {
        podspec::drop_disabled_fields(object, None);
        podspec::set_pod_defaults(object);
        set(object, "status", json!({"phase": "Pending"}));
        if !list(spec(object), "schedulingGates").is_empty() {
            update_condition(
                object,
                json!({
                    "type": SCHEDULED,
                    "status": "False",
                    "reason": "SchedulingGated",
                    "message": "Scheduling is blocked due to non-empty scheduling gates",
                }),
                ctx.now,
            );
        }
        merge_label_keys_into_selectors(object);
        default_pod_level_resources(object);
        let class = compute_qos(object);
        if let Some(status) = existing_mut(object, "status") {
            set(status, "qosClass", class);
        }
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        podspec::drop_disabled_fields(object, Some(old));
        if let Some(status) = existing_mut(object, "status") {
            podspec::drop_disabled_status_fields(status, field(old, "status"));
        }
        podspec::set_pod_defaults(object);
        match ctx.subresource {
            Some("status") => {
                let owners = field(metadata(old), "ownerReferences").cloned();
                if let Some(metadata) = existing_mut(object, "metadata") {
                    match owners {
                        Some(owners) => set(metadata, "ownerReferences", owners),
                        None => remove(metadata, "ownerReferences"),
                    }
                }
                if let Some(status) = child_mut(object, "status") {
                    for key in [
                        "qosClass",
                        "resourceClaimStatuses",
                        "extendedResourceClaimStatus",
                        "extraNodeAllocatableResources",
                    ] {
                        if let Some(kept) = field(self::status(old), key) {
                            default_to(status, key, kept.clone());
                        }
                    }
                }
                keep_observed_generations(object, old);
            }
            Some("ephemeralcontainers") => bump_generation(object, old),
            Some(_) => {
                keep_pod_level_resources(object, old);
                default_pod_level_resources(object);
                bump_generation(object, old);
            }
            None => {
                keep_pod_level_resources(object, old);
                bump_generation(object, old);
            }
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_create(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let options = options(object, Some(old));
        match ctx.subresource {
            Some("status") => update::validate_status(object, old, &options),
            Some("ephemeralcontainers") => {
                update::validate_ephemeral_containers(object, old, &options)
            }
            Some(_) => update::validate_resize(object, old, &options),
            None => update::validate(object, old, &options),
        }
    }

    fn update_subresource(&self, subresource: &str, object: Value, old: &Value) -> Option<Value> {
        match subresource {
            "ephemeralcontainers" => Some(update::only_ephemeral_containers(&object, old)),
            "resize" => Some(update::only_resize(object, old)),
            _ => None,
        }
    }

    fn create_subresource<'a>(
        &'a self,
        ctx: &'a Context<'a>,
        target: &'a ResourceRef,
        body: Value,
        options: &'a WriteOptions,
    ) -> Option<SubresourceFuture<'a>> {
        match ctx.subresource {
            Some("binding") => Some(Box::pin(binding::bind(ctx, target, body, options))),
            Some("eviction") => Some(Box::pin(eviction::evict(ctx, target, body, options))),
            _ => None,
        }
    }

    fn grace_period(&self, object: &Value, requested: Option<i64>) -> Option<i64> {
        let phase = string(status(object), "phase");
        if string(spec(object), "nodeName").is_empty() || phase == "Failed" || phase == "Succeeded"
        {
            return Some(0);
        }
        let period = requested
            .or_else(|| int(spec(object), "terminationGracePeriodSeconds"))
            .unwrap_or(0);
        Some(if period < 0 { 1 } else { period })
    }
}
