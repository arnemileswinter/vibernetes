use std::collections::BTreeSet;

use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{child_mut, field, list, map, string, strings};
use super::resources::{is_standard_quota, quantity, validate_quantity_value, validate_quota_name};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, field_at};

const CROSS_NAMESPACE_POD_AFFINITY: &str = "CrossNamespacePodAffinity";
const STANDARD_SCOPES: [&str; 7] = [
    "Terminating",
    "NotTerminating",
    "BestEffort",
    "NotBestEffort",
    "PriorityClass",
    "VolumeAttributesClass",
    CROSS_NAMESPACE_POD_AFFINITY,
];
const CONFLICTING_SCOPES: [[&str; 2]; 2] = [
    ["BestEffort", "NotBestEffort"],
    ["Terminating", "NotTerminating"],
];
const POD_COMPUTE: [&str; 6] = [
    "cpu",
    "memory",
    "limits.cpu",
    "limits.memory",
    "requests.cpu",
    "requests.memory",
];

pub struct ResourceQuota;

fn scope_fits(scope: &str, resource: &str) -> bool {
    match scope {
        "Terminating"
        | "NotTerminating"
        | "NotBestEffort"
        | "PriorityClass"
        | CROSS_NAMESPACE_POD_AFFINITY => resource == "pods" || POD_COMPUTE.contains(&resource),
        "BestEffort" => resource == "pods",
        "VolumeAttributesClass" => {
            resource == "persistentvolumeclaims" || resource == "requests.storage"
        }
        _ => true,
    }
}

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn status(object: &Value) -> &Value {
    object.get("status").unwrap_or(&Value::Null)
}

/// Checks every name of the list, and every value that none of the `stored` lists holds
/// under the same name: a value the object already has was accepted when it was stored.
fn validate_resource_list(holder: &Value, key: &str, path: &Path, stored: &[&Value]) -> ErrorList {
    let mut errors = ErrorList::new();
    for (name, value) in map(holder, key) {
        let at = path.key(name);
        errors.append(validate_quota_name(name, &at));
        let Some(value) = quantity(value) else {
            continue;
        };
        let kept = stored
            .iter()
            .any(|list| list.get(name).and_then(quantity).as_ref() == Some(&value));
        if !kept {
            errors.append(validate_quantity_value(name, &value, &at));
        }
    }
    errors
}

fn scopes_json(spec: &Value) -> BadValue {
    BadValue::Json(spec.get("scopes").cloned().unwrap_or_default())
}

fn conflicts(scopes: &BTreeSet<&str>) -> usize {
    CONFLICTING_SCOPES
        .iter()
        .filter(|pair| pair.iter().all(|scope| scopes.contains(scope)))
        .count()
}

fn validate_scopes(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = path.child("scopes");
    let mut seen = BTreeSet::new();
    for scope in strings(spec, "scopes") {
        if !STANDARD_SCOPES.contains(&scope) {
            errors.push(Error::invalid(
                &path,
                scopes_json(spec),
                "unsupported scope",
            ));
        }
        for resource in map(spec, "hard").keys() {
            if is_standard_quota(resource) && !scope_fits(scope, resource) {
                errors.push(Error::invalid(
                    &path,
                    scopes_json(spec),
                    "unsupported scope applied to resource",
                ));
            }
        }
        seen.insert(scope);
    }
    for _ in 0..conflicts(&seen) {
        errors.push(Error::invalid(
            &path,
            scopes_json(spec),
            "conflicting scopes",
        ));
    }
    errors
}

/// The selector as upstream shows it: the JSON of a Go struct without field tags.
fn selector_json(selector: &Value) -> String {
    let expressions: Vec<String> = list(selector, "matchExpressions")
        .iter()
        .map(|e| {
            format!(
                "{{\"ScopeName\":{},\"Operator\":{},\"Values\":{}}}",
                Value::from(string(e, "scopeName")),
                Value::from(string(e, "operator")),
                e.get("values").cloned().unwrap_or_default()
            )
        })
        .collect();
    if selector.get("matchExpressions").is_none_or(Value::is_null) {
        return "{\"MatchExpressions\":null}".to_owned();
    }
    format!("{{\"MatchExpressions\":[{}]}}", expressions.join(","))
}

fn validate_scope_selector(spec: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(selector) = field(spec, "scopeSelector") else {
        return errors;
    };
    let path = path.child("scopeSelector").child("matchExpressions");
    let mut seen = BTreeSet::new();
    for requirement in list(selector, "matchExpressions") {
        let scope = string(requirement, "scopeName");
        let operator = string(requirement, "operator");
        let values = list(requirement, "values");
        if !STANDARD_SCOPES.contains(&scope) {
            errors.push(Error::invalid(
                &path.child("scopeName"),
                scope,
                "unsupported scope",
            ));
        }
        for resource in map(spec, "hard").keys() {
            if is_standard_quota(resource) && !scope_fits(scope, resource) {
                errors.push(Error {
                    bad_value: BadValue::Omitted,
                    detail: format!(
                        "{}: unsupported scope applied to resource",
                        selector_json(selector)
                    ),
                    ..Error::invalid(&path, "", "")
                });
            }
        }
        if matches!(
            scope,
            "BestEffort"
                | "NotBestEffort"
                | "Terminating"
                | "NotTerminating"
                | CROSS_NAMESPACE_POD_AFFINITY
        ) && operator != "Exists"
        {
            errors.push(Error::invalid(
                &path.child("operator"),
                operator,
                "must be 'Exists' when scope is any of ResourceQuotaScopeTerminating, \
                 ResourceQuotaScopeNotTerminating, ResourceQuotaScopeBestEffort, \
                 ResourceQuotaScopeNotBestEffort or ResourceQuotaScopeCrossNamespacePodAffinity",
            ));
        }
        match operator {
            "In" | "NotIn" if values.is_empty() => errors.push(Error::required(
                &path.child("values"),
                "must be at least one value when `operator` is 'In' or 'NotIn' for scope \
                 selector",
            )),
            "In" | "NotIn" => {}
            "Exists" | "DoesNotExist" if !values.is_empty() => errors.push(Error::invalid(
                &path.child("values"),
                BadValue::Json(values.to_vec().into()),
                "must be no value when `operator` is 'Exist' or 'DoesNotExist' for scope \
                 selector",
            )),
            "Exists" | "DoesNotExist" => {}
            _ => errors.push(Error::invalid(
                &path.child("operator"),
                operator,
                "not a valid selector operator",
            )),
        }
        seen.insert(scope);
    }
    for _ in 0..conflicts(&seen) {
        errors.push(Error::invalid(
            &path,
            scopes_json(spec),
            "conflicting scopes",
        ));
    }
    errors
}

fn validate_spec(object: &Value, old_hard: &[&Value]) -> ErrorList {
    let (spec, path) = (spec(object), Path::new("spec"));
    let mut errors = validate_resource_list(spec, "hard", &path.child("hard"), old_hard);
    errors.append(validate_scopes(spec, &path));
    errors.append(validate_scope_selector(spec, &path));
    errors
}

fn validate_create(object: &Value) -> ErrorList {
    let mut errors = validate_spec(object, &[]);
    let path = Path::new("status");
    for key in ["hard", "used"] {
        errors.append(validate_resource_list(
            status(object),
            key,
            &path.child(key),
            &[],
        ));
    }
    errors
}

fn scope_set(object: &Value) -> BTreeSet<&str> {
    strings(spec(object), "scopes").collect()
}

fn validate_changed(object: &Value, old: &Value) -> ErrorList {
    let old_hard = spec(old).get("hard").unwrap_or(&Value::Null);
    let mut errors = validate_spec(object, &[old_hard]);
    if scope_set(object) != scope_set(old) {
        errors.push(Error::invalid(
            &Path::new("spec").child("scopes"),
            scopes_json(spec(object)),
            "field is immutable",
        ));
    }
    errors
}

fn validate_status_changed(object: &Value, old: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    if field_at(object, "metadata.resourceVersion").is_empty() {
        errors.push(Error::required(&Path::new("resourceVersion"), ""));
    }
    let stored = |holder: &Value, key: &str| holder.get(key).cloned().unwrap_or_default();
    let path = Path::new("status");
    let hard = [stored(status(old), "hard"), stored(spec(old), "hard")];
    errors.append(validate_resource_list(
        status(object),
        "hard",
        &path.child("hard"),
        &[&hard[0], &hard[1]],
    ));
    errors.append(validate_resource_list(
        status(object),
        "used",
        &path.child("used"),
        &[&stored(status(old), "used")],
    ));
    errors
}

impl Strategy for ResourceQuota {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn returns_deleted_object(&self) -> bool {
        true
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 4] = [
            NAME_COLUMN,
            Column::new(
                "Request",
                "string",
                "Request represents a minimum amount of cpu/memory that a container may consume.",
            ),
            Column::new(
                "Limit",
                "string",
                "Limits control the maximum amount of cpu/memory that a container may use \
                 independent of contention on the node.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let (mut requests, mut limits) = (Vec::new(), Vec::new());
        let shown = |value: Option<&Value>| {
            value
                .and_then(quantity)
                .map_or_else(|| "0".to_owned(), |q| q.to_string())
        };
        for (name, hard) in map(status(object), "hard") {
            let used = map(status(object), "used").get(name);
            let entry = format!("{name}: {}/{}", shown(used), shown(Some(hard)));
            if name.starts_with("limits.") {
                limits.push(entry);
            } else {
                requests.push(entry);
            }
        }
        vec![requests.join(", ").into(), limits.join(", ").into()]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(status) = child_mut(object, "status").and_then(Value::as_object_mut) {
            status.clear();
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_create(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            validate_status_changed(object, old)
        } else {
            validate_changed(object, old)
        }
    }
}

#[cfg(test)]
mod tests;
