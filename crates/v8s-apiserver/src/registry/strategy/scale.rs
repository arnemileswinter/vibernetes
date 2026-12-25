//! The `scale` subresource: an `autoscaling/v1` `Scale` over a workload's replica count.

use serde_json::json;
use v8s_api::selector::labels::label_selector_as_selector;
use v8s_api::value::Value;

use super::access::{at, child_mut, int, set, string, string_map};
use super::apimachinery::parse_label_selector;

/// `spec.selector` of a workload that selects with a label map, as a selector string.
pub(super) fn map_selector(object: &Value) -> String {
    let spec = object.get("spec").unwrap_or(&Value::Null);
    format_labels(string_map(spec, "selector"), "")
}

/// `spec.selector` of a workload that selects with a `LabelSelector`, as a selector
/// string.
pub(super) fn label_selector(object: &Value) -> String {
    label_selector_as_selector(parse_label_selector(at(object, "spec/selector")).as_ref())
        .map(|selector| selector.to_string())
        .unwrap_or_default()
}

/// `key=value` pairs joined by commas, or `empty` when there are none.
pub(super) fn format_labels<'a>(
    labels: impl Iterator<Item = (&'a str, &'a str)>,
    empty: &str,
) -> String {
    let pairs: Vec<String> = labels
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    if pairs.is_empty() {
        empty.to_owned()
    } else {
        pairs.join(",")
    }
}

/// The `Scale` of a workload with `spec.replicas` and `status.replicas`.
pub(super) fn view(object: &Value, selector: String) -> Value {
    let metadata = object.get("metadata").unwrap_or(&Value::Null);
    let mut meta = serde_json::Map::new();
    for key in [
        "name",
        "namespace",
        "uid",
        "resourceVersion",
        "creationTimestamp",
    ] {
        if let Some(value) = metadata.get(key) {
            meta.insert(key.to_owned(), value.clone());
        }
    }
    let mut status =
        json!({"replicas": at(object, "status/replicas").and_then(Value::as_i64).unwrap_or(0)});
    if !selector.is_empty() {
        set(&mut status, "selector", selector);
    }
    json!({
        "kind": "Scale",
        "apiVersion": "autoscaling/v1",
        "metadata": meta,
        "spec": {"replicas": at(object, "spec/replicas").and_then(Value::as_i64).unwrap_or(0)},
        "status": status,
    })
}

/// The stored workload with the replica count of an updated `Scale`.
pub(super) fn apply(scale: &Value, old: &Value) -> Value {
    let mut object = old.clone();
    let replicas = int(scale.get("spec").unwrap_or(&Value::Null), "replicas").unwrap_or(0);
    if let Some(spec) = child_mut(&mut object, "spec") {
        set(spec, "replicas", replicas);
    }
    let version = string(
        scale.get("metadata").unwrap_or(&Value::Null),
        "resourceVersion",
    );
    if !version.is_empty()
        && let Some(metadata) = child_mut(&mut object, "metadata")
    {
        set(metadata, "resourceVersion", version);
    }
    object
}
