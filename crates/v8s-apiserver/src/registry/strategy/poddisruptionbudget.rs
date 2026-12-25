use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, field, int, list, opt_string};
use super::apimachinery::{
    conditions, label_selector, nonnegative, not_more_than_100_percent, positive_int_or_percent,
};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct PodDisruptionBudget;

const COLUMNS: [Column; 5] = [
    NAME_COLUMN,
    Column::new(
        "Min Available",
        "string",
        "The minimum number of pods that must be available.",
    ),
    Column::new(
        "Max Unavailable",
        "string",
        "The maximum number of pods that may be unavailable.",
    ),
    Column::new(
        "Allowed Disruptions",
        "integer",
        "Calculated number of pods that may be disrupted at this time.",
    ),
    AGE_COLUMN,
];
const EVICTION_POLICIES: [&str; 2] = ["AlwaysAllow", "IfHealthyBudget"];

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn validate_spec(object: &Value, allow_invalid_label_values: bool) -> ErrorList {
    let path = Path::new("spec");
    let spec = spec(object);
    let mut errors = ErrorList::new();
    let (min, max) = (field(spec, "minAvailable"), field(spec, "maxUnavailable"));
    if min.is_some() && max.is_some() {
        errors.push(Error::invalid(
            &path,
            spec,
            "minAvailable and maxUnavailable cannot be both set",
        ));
    }
    for (key, value) in [("minAvailable", min), ("maxUnavailable", max)] {
        if let Some(value) = value {
            errors.append(positive_int_or_percent(value, &path.child(key)));
            errors.append(not_more_than_100_percent(value, &path.child(key)));
        }
    }
    errors.append(label_selector(
        field(spec, "selector"),
        &path.child("selector"),
        allow_invalid_label_values,
    ));
    if let Some(policy) = opt_string(spec, "unhealthyPodEvictionPolicy")
        && !EVICTION_POLICIES.contains(&policy)
    {
        errors.push(Error::not_supported(
            &path.child("unhealthyPodEvictionPolicy"),
            policy,
            &EVICTION_POLICIES,
        ));
    }
    errors
}

fn validate_status(object: &Value) -> ErrorList {
    let path = Path::new("status");
    let status = object.get("status").unwrap_or(&Value::Null);
    let mut errors = conditions(list(status, "conditions"), &path.child("conditions"));
    for key in [
        "disruptionsAllowed",
        "currentHealthy",
        "desiredHealthy",
        "expectedPods",
    ] {
        errors.append(nonnegative(int(status, key).unwrap_or(0), &path.child(key)));
    }
    errors
}

fn int_or_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
        None => "N/A".to_owned(),
    }
}

impl Strategy for PodDisruptionBudget {
    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let spec = spec(object);
        vec![
            int_or_string(field(spec, "minAvailable")).into(),
            int_or_string(field(spec, "maxUnavailable")).into(),
            at(object, "status/disruptionsAllowed")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        super::access::remove(object, "status");
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(object, false)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            return validate_status(object);
        }
        let tolerated =
            !label_selector(field(spec(old), "selector"), &Path::new(""), false).is_empty();
        validate_spec(object, tolerated)
    }
}

#[cfg(test)]
mod tests;
