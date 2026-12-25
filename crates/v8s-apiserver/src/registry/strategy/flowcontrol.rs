//! What FlowSchema and PriorityLevelConfiguration share.

use std::collections::BTreeSet;

use serde_json::json;
use v8s_api::ident::GroupVersionResource;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{list, string};
use super::{BootstrapObject, flowschema, prioritylevelconfiguration};

pub(super) const GROUP: &str = "flowcontrol.apiserver.k8s.io";
pub(super) const EXEMPT: &str = "exempt";
pub(super) const CATCH_ALL: &str = "catch-all";

/// A bootstrap object of this group: named, and marked as kept up to date by the server.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the JSON built here borrows it"
)]
pub(super) fn bootstrap_object(kind: &str, name: &str, spec: Value) -> Value {
    json!({
        "apiVersion": format!("{GROUP}/v1"),
        "kind": kind,
        "metadata": {
            "name": name,
            "annotations": {"apf.kubernetes.io/autoupdate-spec": "true"},
        },
        "spec": spec,
    })
}

/// `value` without the members a typed reader could not tell from absent ones.
pub(super) fn semantic(value: &Value) -> Value {
    match value {
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| (key.clone(), semantic(value)))
            .filter(|(_, value)| match value {
                Value::Null => false,
                Value::Bool(set) => *set,
                Value::String(text) => !text.is_empty(),
                Value::Array(items) => !items.is_empty(),
                _ => true,
            })
            .collect::<serde_json::Map<_, _>>()
            .into(),
        Value::Array(items) => items.iter().map(semantic).collect(),
        other => other.clone(),
    }
}

/// Whether a stored object of this group no longer says what `wanted` says.
pub(super) fn spec_differs(live: &Value, wanted: &Value) -> bool {
    let spec = |object: &Value| semantic(object.get("spec").unwrap_or(&Value::Null));
    spec(live) != spec(wanted)
}

/// Conditions have a type, and no two the same one.
pub(super) fn validate_status(object: &Value) -> ErrorList {
    let path = Path::new("status").child("conditions");
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    let status = object.get("status").unwrap_or(&Value::Null);
    for (i, condition) in list(status, "conditions").iter().enumerate() {
        let kind = string(condition, "type");
        let kind_path = path.index(i).child("type");
        if !seen.insert(kind) {
            errors.push(Error::duplicate(&kind_path, kind));
        }
        if kind.is_empty() {
            errors.push(Error::required(&kind_path, ""));
        }
    }
    errors
}

/// The priority levels and flow schemas a new cluster starts with, levels first.
pub(super) fn bootstrap_objects() -> Vec<BootstrapObject> {
    let of = |resource: &'static str, objects: Vec<Value>| {
        objects.into_iter().map(move |object| BootstrapObject {
            gvr: GroupVersionResource::from_static(GROUP, "v1", resource),
            namespace: None,
            object,
        })
    };
    of(
        "prioritylevelconfigurations",
        prioritylevelconfiguration::bootstrap_objects(),
    )
    .chain(of("flowschemas", flowschema::bootstrap_objects()))
    .collect()
}
