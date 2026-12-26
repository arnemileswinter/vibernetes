use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use v8s_api::meta::validation::is_qualified_name;
use v8s_api::quantity::Quantity;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{existing_mut, list, list_mut, map, string};
use super::resources::{
    RequirementOptions, is_limit_only, is_overcommit_allowed, resource_list,
    validate_container_name, validate_name,
};
use super::{CREATED_AT_COLUMNS, Column, Context, Generation, Strategy, created_at};

const STANDARD_TYPES: [&str; 3] = ["Pod", "Container", "PersistentVolumeClaim"];
const LISTS: [&str; 5] = [
    "max",
    "min",
    "default",
    "defaultRequest",
    "maxLimitRequestRatio",
];
/// The largest value whose thousandfold still fits in an `i64`.
const MAX_MILLI_VALUE: i64 = i64::MAX / 1000;

pub struct LimitRange;

fn validate_type(kind: &str, path: &Path) -> ErrorList {
    let errors: ErrorList = is_qualified_name(kind)
        .into_iter()
        .map(|message| Error::invalid(path, kind, message))
        .collect();
    if errors.is_empty() && !kind.contains('/') && !STANDARD_TYPES.contains(&kind) {
        return Error::invalid(
            path,
            kind,
            "must be a standard limit type or fully qualified",
        )
        .into();
    }
    errors
}

fn validate_resource(kind: &str, name: &str, path: &Path) -> ErrorList {
    if is_limit_only(name) {
        return Error::forbidden(
            path,
            format!(
                "{name} may only be specified in pod and container limits, not in a LimitRange"
            ),
        )
        .into();
    }
    match kind {
        "Pod" | "Container" => validate_container_name(name, path, RequirementOptions::default()),
        _ => validate_name(name, path),
    }
}

fn validate_item(limit: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let kind = string(limit, "type");
    let lists: BTreeMap<&str, BTreeMap<&str, Quantity>> = LISTS
        .iter()
        .map(|field| (*field, resource_list(limit, field).collect()))
        .collect();
    let mut keys = BTreeSet::new();
    let mut names = |errors: &mut ErrorList, field: &str| {
        for name in map(limit, field).keys() {
            errors.append(validate_resource(kind, name, &path.child(field).key(name)));
            keys.insert(name.as_str());
        }
    };
    names(&mut errors, "max");
    names(&mut errors, "min");
    if kind == "Pod" {
        for field in ["default", "defaultRequest"] {
            if !map(limit, field).is_empty() {
                errors.push(Error::forbidden(
                    &path.child(field),
                    "may not be specified when `type` is 'Pod'",
                ));
            }
        }
    } else {
        names(&mut errors, "default");
        names(&mut errors, "defaultRequest");
    }
    if kind == "PersistentVolumeClaim"
        && !map(limit, "min").contains_key("storage")
        && !map(limit, "max").contains_key("storage")
    {
        errors.push(Error::required(
            &path.child("limits"),
            "either minimum or maximum storage value is required, but neither was provided",
        ));
    }
    names(&mut errors, "maxLimitRequestRatio");

    let considered = |field: &str| kind != "Pod" || !matches!(field, "default" | "defaultRequest");
    for name in keys {
        let get = |field: &str| lists[field].get(name).filter(|_| considered(field));
        let (min, max, default, request, ratio) = (
            get("min"),
            get("max"),
            get("default"),
            get("defaultRequest"),
            get("maxLimitRequestRatio"),
        );
        let mut invalid = |field: &str, shown: &Quantity, detail: String| {
            errors.push(Error::invalid(
                &path.child(field).key(name),
                shown.to_string(),
                detail,
            ));
        };
        if let (Some(min), Some(max)) = (min, max)
            && min > max
        {
            invalid(
                "min",
                min,
                format!("min value {min} is greater than max value {max}"),
            );
        }
        if let (Some(request), Some(min)) = (request, min)
            && min > request
        {
            invalid(
                "defaultRequest",
                request,
                format!("min value {min} is greater than default request value {request}"),
            );
        }
        if let (Some(request), Some(max)) = (request, max)
            && request > max
        {
            invalid(
                "defaultRequest",
                request,
                format!("default request value {request} is greater than max value {max}"),
            );
        }
        if let (Some(request), Some(default)) = (request, default)
            && request > default
        {
            invalid(
                "defaultRequest",
                request,
                format!(
                    "default request value {request} is greater than default limit value {default}"
                ),
            );
        }
        if let (Some(default), Some(min)) = (default, min)
            && min > default
        {
            invalid(
                "default",
                min,
                format!("min value {min} is greater than default value {default}"),
            );
        }
        if let (Some(default), Some(max)) = (default, max)
            && default > max
        {
            invalid(
                "default",
                max,
                format!("default value {default} is greater than max value {max}"),
            );
        }
        if let Some(ratio) = ratio
            && ratio.cmp_i64(1) == Ordering::Less
        {
            invalid(
                "maxLimitRequestRatio",
                ratio,
                format!("ratio {ratio} is less than 1"),
            );
        }
        if let (Some(ratio), Some(min), Some(max)) = (ratio, min, max) {
            let small = |q: &Quantity| q.value() < MAX_MILLI_VALUE;
            #[expect(
                clippy::cast_precision_loss,
                reason = "upstream compares the ratio in float64"
            )]
            let (ratio_value, limit) = if small(ratio) && small(min) && small(max) {
                (
                    ratio.milli_value() as f64 / 1000.0,
                    max.milli_value() as f64 / min.milli_value() as f64,
                )
            } else {
                (
                    ratio.value() as f64,
                    max.value() as f64 / min.value() as f64,
                )
            };
            if ratio_value > limit {
                invalid(
                    "maxLimitRequestRatio",
                    ratio,
                    format!("ratio {ratio} is greater than max/min = {limit:.6}"),
                );
            }
        }
        if !is_overcommit_allowed(name)
            && let (Some(default), Some(request)) = (default, request)
            && default != request
        {
            invalid(
                "defaultRequest",
                request,
                format!(
                    "default value {default} must equal to defaultRequest value {request} in \
                     {name}"
                ),
            );
        }
    }
    errors
}

fn validate_limit_range(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("spec").child("limits");
    let spec = object.get("spec").unwrap_or(&Value::Null);
    let mut seen = HashSet::new();
    for (i, limit) in list(spec, "limits").iter().enumerate() {
        let at = path.index(i);
        let kind = string(limit, "type");
        errors.append(validate_type(kind, &at.child("type")));
        if !seen.insert(kind) {
            errors.push(Error::duplicate(&at.child("type"), kind));
        }
        errors.append(validate_item(limit, &at));
    }
    errors
}

/// Container limits get a default limit from the maximum and a default request from the
/// default limit, then from the minimum.
fn set_defaults(object: &mut Value) {
    let Some(spec) = existing_mut(object, "spec") else {
        return;
    };
    for limit in list_mut(spec, "limits") {
        if string(limit, "type") != "Container" {
            continue;
        }
        let entries = |limit: &Value, field: &str| map(limit, field).clone();
        let mut default = entries(limit, "default");
        for (name, value) in entries(limit, "max") {
            default.entry(name).or_insert(value);
        }
        let mut request = entries(limit, "defaultRequest");
        for (name, value) in default.iter().chain(&entries(limit, "min")) {
            request.entry(name.clone()).or_insert_with(|| value.clone());
        }
        let Some(fields) = limit.as_object_mut() else {
            continue;
        };
        fields.insert("default".to_owned(), Value::Object(default));
        fields.insert("defaultRequest".to_owned(), Value::Object(request));
    }
}

impl Strategy for LimitRange {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn columns(&self) -> &'static [Column] {
        &CREATED_AT_COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![created_at(object)]
    }

    fn allow_create_on_update(&self) -> bool {
        true
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        set_defaults(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_limit_range(object)
    }
}

#[cfg(test)]
mod tests;
