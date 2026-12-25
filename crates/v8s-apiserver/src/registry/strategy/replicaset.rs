use v8s_api::selector::labels::{Selector, label_selector_as_selector};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, child_mut, default_to, existing_mut, field, int, map, remove, string};
use super::apimachinery::{self, IMMUTABLE, immutable, nonnegative, parse_label_selector};
use super::podspec::{self, Options};
use super::scale;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, field_at};

pub struct ReplicaSet;

#[cfg(test)]
pub(super) mod tests;

const WORKLOAD_NAME_ANNOTATION: &str = "scheduling.k8s.io/workload-name";
const GROUP_TEMPLATE_NAME_ANNOTATION: &str = "scheduling.k8s.io/group-template-name";
const DELEGATION_ANNOTATIONS: [&str; 2] =
    [WORKLOAD_NAME_ANNOTATION, GROUP_TEMPLATE_NAME_ANNOTATION];

const COLUMNS: [Column; 8] = [
    NAME_COLUMN,
    Column::new(
        "Desired",
        "integer",
        "replicas is the number of desired pods. This is a pointer to distinguish between \
         explicit zero and unspecified. Defaults to 1. More info: \
         https://kubernetes.io/docs/concepts/workloads/controllers/replicaset",
    ),
    Column::new(
        "Current",
        "integer",
        "replicas is the most recently observed number of non-terminating pods. More info: \
         https://kubernetes.io/docs/concepts/workloads/controllers/replicaset",
    ),
    Column::new(
        "Ready",
        "integer",
        "readyReplicas is the number of non-terminating pods targeted by this ReplicaSet with a \
         Ready Condition.",
    ),
    AGE_COLUMN,
    Column::new(
        "Containers",
        "string",
        "Names of each container in the template.",
    )
    .wide(),
    Column::new(
        "Images",
        "string",
        "Images referenced by each container in the template.",
    )
    .wide(),
    Column::new(
        "Selector",
        "string",
        "selector is a label query over pods that should match the replica count. Label keys \
         and values that must match in order to be controlled by this replica set. It must \
         match the pod template's labels. More info: \
         https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors",
    )
    .wide(),
];

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

/// Validates the required, non-empty `selector` of a workload `spec`. `kind` names the
/// workload in the message for an empty selector; `mismatch` is the message for a
/// selector that cannot be evaluated.
pub(super) fn validate_selector(
    spec: &Value,
    path: &Path,
    kind: &str,
    mismatch: &str,
) -> (ErrorList, Option<Selector>) {
    let path = path.child("selector");
    let mut errors = ErrorList::new();
    let given = field(spec, "selector");
    match given {
        None => errors.push(Error::required(&path, "")),
        Some(selector) => {
            errors.append(apimachinery::label_selector(Some(selector), &path, false));
            if map(selector, "matchLabels").is_empty()
                && super::access::list(selector, "matchExpressions").is_empty()
            {
                errors.push(Error::invalid(
                    &path,
                    selector,
                    format!("empty selector is invalid for {kind}"),
                ));
            }
        }
    }
    match label_selector_as_selector(parse_label_selector(given).as_ref()) {
        Ok(selector) => (errors, Some(selector)),
        Err(_) => {
            errors.push(Error::invalid(
                &path,
                given.unwrap_or(&Value::Null),
                mismatch,
            ));
            (errors, None)
        }
    }
}

/// The error for a template whose labels `selector` does not select.
pub(super) fn validate_selector_matches(
    template: &Value,
    selector: &Selector,
    path: &Path,
) -> ErrorList {
    let labels = at(template, "metadata/labels");
    let set = labels
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_owned()))
        .collect();
    if selector.is_empty() || selector.matches(&set) {
        return ErrorList::new();
    }
    Error::invalid(
        &path.child("metadata").child("labels"),
        BadValue::Json(
            labels
                .cloned()
                .unwrap_or_else(|| Value::Object(Default::default())),
        ),
        "`selector` does not match template `labels`",
    )
    .into()
}

/// The restart policy and deadline every controller that keeps its pods running demands
/// of its template. `kind` names the controller in the message.
pub(super) fn validate_runs_forever(template: &Value, path: &Path, kind: &str) -> ErrorList {
    let mut errors = ErrorList::new();
    let pod_spec = template.get("spec").unwrap_or(&Value::Null);
    let restart_policy = string(pod_spec, "restartPolicy");
    if restart_policy != "Always" {
        errors.push(Error::not_supported(
            &path.child("spec").child("restartPolicy"),
            restart_policy,
            &["Always"],
        ));
    }
    if int(pod_spec, "activeDeadlineSeconds").is_some() {
        errors.push(Error::forbidden(
            &path.child("spec").child("activeDeadlineSeconds"),
            format!("activeDeadlineSeconds in {kind} is not Supported"),
        ));
    }
    errors
}

/// Validates the template of a ReplicaSet or of the ReplicaSets a Deployment makes.
pub(super) fn validate_template(
    template: &Value,
    selector: &Selector,
    path: &Path,
    options: &Options,
) -> ErrorList {
    let mut errors = validate_selector_matches(template, selector, path);
    errors.append(podspec::validate_template(template, path, options));
    errors.append(validate_runs_forever(template, path, "ReplicaSet"));
    errors
}

/// Non-negative counters of a workload status, none of `bounded` above `status.replicas`
/// and no more available than ready. `ready` is how the message names the ready count.
pub(super) fn validate_replica_counts(
    status: &Value,
    path: &Path,
    counters: &[&str],
    bounded: &[&str],
    ready: &str,
) -> ErrorList {
    let count = |key: &str| int(status, key).unwrap_or(0);
    let mut errors = ErrorList::new();
    for key in counters {
        errors.append(nonnegative(count(key), &path.child(key)));
    }
    for key in bounded {
        if count(key) > count("replicas") {
            errors.push(Error::invalid(
                &path.child(key),
                count(key),
                "cannot be greater than status.replicas",
            ));
        }
    }
    if count("availableReplicas") > count("readyReplicas") {
        errors.push(Error::invalid(
            &path.child("availableReplicas"),
            count("availableReplicas"),
            format!("cannot be greater than {ready}"),
        ));
    }
    errors
}

/// `status.collisionCount` never goes down.
pub(super) fn validate_collision_count(object: &Value, old: &Value) -> ErrorList {
    let count = |o: &Value| at(o, "status/collisionCount").and_then(Value::as_i64);
    match (count(object), count(old)) {
        (new, Some(old)) if new.is_none_or(|new| new < old) => Error::invalid(
            &Path::new("status").child("collisionCount"),
            new.unwrap_or(0),
            "cannot be decremented",
        )
        .into(),
        _ => ErrorList::new(),
    }
}

fn annotation<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    at(object, "metadata/annotations")?.get(key)?.as_str()
}

/// The annotations that hand scheduling to a workload object come as a pair.
pub(super) fn validate_delegation_annotations(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    if DELEGATION_ANNOTATIONS
        .iter()
        .all(|key| annotation(object, key).is_none())
    {
        return errors;
    }
    let path = Path::new("metadata").child("annotations");
    for key in DELEGATION_ANNOTATIONS {
        if annotation(object, key).unwrap_or_default().is_empty() {
            errors.push(Error::required(
                &path.key(key),
                format!(
                    "must be set to a non-empty value when {WORKLOAD_NAME_ANNOTATION} or \
                     {GROUP_TEMPLATE_NAME_ANNOTATION} is set"
                ),
            ));
        }
    }
    errors
}

pub(super) fn validate_delegation_annotations_update(object: &Value, old: &Value) -> ErrorList {
    let path = Path::new("metadata").child("annotations");
    DELEGATION_ANNOTATIONS
        .iter()
        .filter(|key| annotation(object, key) != annotation(old, key))
        .map(|key| {
            Error::invalid(
                &path.key(key),
                annotation(object, key).unwrap_or_default(),
                IMMUTABLE,
            )
        })
        .collect()
}

fn set_defaults(object: &mut Value, old: Option<&Value>) {
    if let Some(spec) = child_mut(object, "spec") {
        default_to(spec, "replicas", 1);
        if let Some(template) = existing_mut(spec, "template") {
            podspec::set_template_defaults(template, old.and_then(|old| at(old, "spec/template")));
        }
    }
}

fn validate_spec(object: &Value, old: Option<&Value>) -> ErrorList {
    let path = Path::new("spec");
    let spec = spec(object);
    let mut errors = ErrorList::new();
    for key in ["replicas", "minReadySeconds"] {
        errors.append(nonnegative(int(spec, key).unwrap_or(0), &path.child(key)));
    }
    let (selector_errors, selector) =
        validate_selector(spec, &path, "deployment", "invalid label selector");
    errors.append(selector_errors);
    if let Some(selector) = selector {
        let template = field(spec, "template");
        let options = Options::for_template(template, old.and_then(|old| at(old, "spec/template")));
        errors.append(validate_template(
            template.unwrap_or(&Value::Null),
            &selector,
            &path.child("template"),
            &options,
        ));
    }
    errors
}

fn validate_status(object: &Value) -> ErrorList {
    let status = object.get("status").unwrap_or(&Value::Null);
    validate_replica_counts(
        status,
        &Path::new("status"),
        &[
            "replicas",
            "fullyLabeledReplicas",
            "readyReplicas",
            "availableReplicas",
            "observedGeneration",
            "terminatingReplicas",
        ],
        &["fullyLabeledReplicas", "readyReplicas", "availableReplicas"],
        "readyReplicas",
    )
}

impl Strategy for ReplicaSet {
    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["status.replicas"]
    }

    fn field(&self, object: &Value, name: &str) -> String {
        match name {
            "status.replicas" => at(object, "status/replicas")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .to_string(),
            _ => field_at(object, name),
        }
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let count = |path: &str| at(object, path).and_then(Value::as_i64).unwrap_or(0);
        let (names, images) =
            podspec::container_cells(at(object, "spec/template").unwrap_or(&Value::Null));
        vec![
            count("spec/replicas").into(),
            count("status/replicas").into(),
            count("status/readyReplicas").into(),
            names.into(),
            images.into(),
            apimachinery::format_label_selector(at(object, "spec/selector")).into(),
        ]
    }

    fn foreign_subresources(&self) -> &'static [&'static str] {
        &["scale"]
    }

    fn subresource_view(&self, subresource: &str, object: &Value) -> Option<Value> {
        (subresource == "scale").then(|| scale::view(object, scale::label_selector(object)))
    }

    fn update_subresource(&self, subresource: &str, object: Value, old: &Value) -> Option<Value> {
        (subresource == "scale").then(|| scale::apply(&object, old))
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        set_defaults(object, None);
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource != Some("status") {
            set_defaults(object, Some(old));
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let mut errors = validate_spec(object, None);
        errors.append(validate_delegation_annotations(object));
        errors
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = validate_delegation_annotations_update(object, old);
        if ctx.subresource == Some("status") {
            errors.append(validate_status(object));
            return errors;
        }
        errors.append(validate_spec(object, Some(old)));
        errors.append(immutable(
            at(object, "spec/selector"),
            at(old, "spec/selector"),
            &Path::new("spec").child("selector"),
        ));
        errors
    }
}
