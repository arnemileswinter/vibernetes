use serde_json::json;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{
    at, child_mut, default_to, existing_mut, field, int, remove, semantic_eq, set, string,
};
use super::apimachinery::{
    immutable, nonnegative, not_more_than_100_percent, percent_value, positive_int_or_percent,
};
use super::podspec::{self, Options};
use super::replicaset::{
    validate_collision_count, validate_delegation_annotations,
    validate_delegation_annotations_update, validate_replica_counts, validate_selector,
    validate_template,
};
use super::scale;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct Deployment;

#[cfg(test)]
mod tests;

const COLUMNS: [Column; 8] = [
    NAME_COLUMN,
    Column::new("Ready", "string", "Number of the pod with ready state"),
    Column::new(
        "Up-to-date",
        "string",
        "updatedReplicas is total number of non-terminating pods targeted by this deployment \
         that have the desired template spec.",
    ),
    Column::new(
        "Available",
        "string",
        "availableReplicas is the total number of available non-terminating pods (ready for at \
         least minReadySeconds) targeted by this deployment.",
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
        "selector is a label selector for pods. Existing ReplicaSets whose pods are selected by \
         this will be the ones affected by this deployment. It must match the pod template's \
         labels.",
    )
    .wide(),
];

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

/// The number an int-or-percent stands for, whichever of the two it is.
pub(super) fn int_or_percent_value(value: &Value) -> i64 {
    percent_value(value).or_else(|| value.as_i64()).unwrap_or(0)
}

fn validate_strategy(strategy: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let rolling_update = field(strategy, "rollingUpdate");
    match string(strategy, "type") {
        "Recreate" => {
            if rolling_update.is_some() {
                errors.push(Error::forbidden(
                    &path.child("rollingUpdate"),
                    "may not be specified when strategy `type` is 'Recreate'",
                ));
            }
        }
        "RollingUpdate" => match rolling_update {
            None => errors.push(Error::required(
                &path.child("rollingUpdate"),
                "this should be defaulted and never be nil",
            )),
            Some(rolling_update) => {
                let path = path.child("rollingUpdate");
                let zero = json!(0);
                let amount = |key: &str| field(rolling_update, key).unwrap_or(&zero);
                let (unavailable, surge) = (amount("maxUnavailable"), amount("maxSurge"));
                let unavailable_path = path.child("maxUnavailable");
                errors.append(positive_int_or_percent(unavailable, &unavailable_path));
                errors.append(positive_int_or_percent(surge, &path.child("maxSurge")));
                if int_or_percent_value(unavailable) == 0 && int_or_percent_value(surge) == 0 {
                    errors.push(Error::invalid(
                        &unavailable_path,
                        unavailable,
                        "may not be 0 when `maxSurge` is 0",
                    ));
                }
                errors.append(not_more_than_100_percent(unavailable, &unavailable_path));
            }
        },
        _ => errors.push(Error::not_supported(
            path,
            strategy,
            &["Recreate", "RollingUpdate"],
        )),
    }
    errors
}

fn set_defaults(object: &mut Value, old: Option<&Value>) {
    let Some(spec) = child_mut(object, "spec") else {
        return;
    };
    default_to(spec, "replicas", 1);
    if let Some(strategy) = child_mut(spec, "strategy") {
        default_to(strategy, "type", "RollingUpdate");
        if string(strategy, "type") == "RollingUpdate"
            && let Some(rolling_update) = child_mut(strategy, "rollingUpdate")
        {
            default_to(rolling_update, "maxUnavailable", "25%");
            default_to(rolling_update, "maxSurge", "25%");
        }
    }
    default_to(spec, "revisionHistoryLimit", 10);
    default_to(spec, "progressDeadlineSeconds", 600);
    if let Some(template) = existing_mut(spec, "template") {
        podspec::set_template_defaults(template, old.and_then(|old| at(old, "spec/template")));
    }
}

fn validate_spec(object: &Value, old: Option<&Value>) -> ErrorList {
    let path = Path::new("spec");
    let spec = spec(object);
    let count = |key: &str| int(spec, key).unwrap_or(0);
    let mut errors = nonnegative(count("replicas"), &path.child("replicas"));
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
    errors.append(validate_strategy(
        field(spec, "strategy").unwrap_or(&Value::Null),
        &path.child("strategy"),
    ));
    errors.append(nonnegative(
        count("minReadySeconds"),
        &path.child("minReadySeconds"),
    ));
    if let Some(limit) = int(spec, "revisionHistoryLimit") {
        errors.append(nonnegative(limit, &path.child("revisionHistoryLimit")));
    }
    if let Some(deadline) = int(spec, "progressDeadlineSeconds") {
        let path = path.child("progressDeadlineSeconds");
        errors.append(nonnegative(deadline, &path));
        if deadline <= count("minReadySeconds") {
            errors.push(Error::invalid(
                &path,
                deadline,
                "must be greater than minReadySeconds",
            ));
        }
    }
    errors
}

fn validate_status(object: &Value, old: &Value) -> ErrorList {
    let status = object.get("status").unwrap_or(&Value::Null);
    let mut errors = validate_replica_counts(
        status,
        &Path::new("status"),
        &[
            "observedGeneration",
            "replicas",
            "updatedReplicas",
            "readyReplicas",
            "availableReplicas",
            "unavailableReplicas",
            "terminatingReplicas",
            "collisionCount",
        ],
        &["updatedReplicas", "readyReplicas", "availableReplicas"],
        "readyReplicas",
    );
    errors.append(validate_collision_count(object, old));
    errors
}

impl Strategy for Deployment {
    fn generation(&self) -> Generation {
        Generation::Fixed
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let count = |path: &str| at(object, path).and_then(Value::as_i64).unwrap_or(0);
        let (names, images) =
            podspec::container_cells(at(object, "spec/template").unwrap_or(&Value::Null));
        vec![
            format!(
                "{}/{}",
                count("status/readyReplicas"),
                count("spec/replicas")
            )
            .into(),
            count("status/updatedReplicas").into(),
            count("status/availableReplicas").into(),
            names.into(),
            images.into(),
            scale::label_selector(object).into(),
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
        if let Some(spec) = existing_mut(object, "spec") {
            remove(spec, "scheduling");
        }
        set_defaults(object, None);
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource == Some("status") {
            let labels = at(old, "metadata/labels").cloned();
            if let Some(metadata) = existing_mut(object, "metadata") {
                match labels {
                    Some(labels) => set(metadata, "labels", labels),
                    None => remove(metadata, "labels"),
                }
            }
            return;
        }
        if let Some(spec) = existing_mut(object, "spec") {
            remove(spec, "scheduling");
        }
        set_defaults(object, Some(old));
        let annotations = |o: &Value| at(o, "metadata/annotations").cloned();
        if !semantic_eq(object.get("spec"), old.get("spec"))
            || !semantic_eq(annotations(object).as_ref(), annotations(old).as_ref())
        {
            let generation = at(old, "metadata/generation")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if let Some(metadata) = existing_mut(object, "metadata") {
                set(metadata, "generation", generation + 1);
            }
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let mut errors = validate_spec(object, None);
        errors.append(validate_delegation_annotations(object));
        errors
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            let mut errors = validate_delegation_annotations_update(object, old);
            errors.append(validate_status(object, old));
            return errors;
        }
        let mut errors = validate_spec(object, Some(old));
        errors.append(validate_delegation_annotations_update(object, old));
        errors.append(immutable(
            at(object, "spec/selector"),
            at(old, "spec/selector"),
            &Path::new("spec").child("selector"),
        ));
        errors
    }
}
