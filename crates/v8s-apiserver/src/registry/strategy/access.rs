//! Reading and defaulting fields of the dynamic value. Absent and `null` are the same.

use std::sync::LazyLock;

use v8s_api::value::{Map, Value};

static EMPTY: LazyLock<Map<String, Value>> = LazyLock::new(Map::new);

pub(super) fn field<'a>(object: &'a Value, key: &str) -> Option<&'a Value> {
    object.get(key).filter(|v| !v.is_null())
}

/// The string field, or `""`.
pub(super) fn string<'a>(object: &'a Value, key: &str) -> &'a str {
    object.get(key).and_then(Value::as_str).unwrap_or_default()
}

pub(super) fn opt_string<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

pub(super) fn int(object: &Value, key: &str) -> Option<i64> {
    object.get(key).and_then(Value::as_i64)
}

pub(super) fn boolean(object: &Value, key: &str) -> Option<bool> {
    object.get(key).and_then(Value::as_bool)
}

pub(super) fn is_true(object: &Value, key: &str) -> bool {
    boolean(object, key) == Some(true)
}

/// The elements of the list field; none if it is absent.
pub(super) fn list<'a>(object: &'a Value, key: &str) -> &'a [Value] {
    object
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// The entries of the map field; none if it is absent.
pub(super) fn map<'a>(object: &'a Value, key: &str) -> &'a Map<String, Value> {
    object.get(key).and_then(Value::as_object).unwrap_or(&EMPTY)
}

/// The strings of a list of strings.
pub(super) fn strings<'a>(object: &'a Value, key: &str) -> impl Iterator<Item = &'a str> + Clone {
    list(object, key)
        .iter()
        .map(|v| v.as_str().unwrap_or_default())
}

/// The string entries of a map of strings.
pub(super) fn string_map<'a>(
    object: &'a Value,
    key: &str,
) -> impl Iterator<Item = (&'a str, &'a str)> + Clone {
    map(object, key)
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str().unwrap_or_default()))
}

/// The value at a `/`-separated path, if every step exists.
pub(super) fn at<'a>(object: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('/')
        .try_fold(object, |value, key| value.get(key))
        .filter(|v| !v.is_null())
}

/// The object field for writing, created empty if absent. `None` if `object` is not an
/// object or the field holds something else.
pub(super) fn child_mut<'a>(object: &'a mut Value, key: &str) -> Option<&'a mut Value> {
    let child = object
        .as_object_mut()?
        .entry(key)
        .or_insert_with(|| Value::Object(Map::new()));
    if child.is_null() {
        *child = Value::Object(Map::new());
    }
    child.is_object().then_some(child)
}

/// The object field for writing, only if it is present.
pub(super) fn existing_mut<'a>(object: &'a mut Value, key: &str) -> Option<&'a mut Value> {
    object.get_mut(key).filter(|v| v.is_object())
}

/// The elements of the list field for writing; none if it is absent.
pub(super) fn list_mut<'a>(object: &'a mut Value, key: &str) -> &'a mut [Value] {
    object
        .get_mut(key)
        .and_then(Value::as_array_mut)
        .map_or(&mut [], Vec::as_mut_slice)
}

/// Sets the field unless it has a value. An empty string counts as none when `value` is
/// a string, as for a Go string field.
pub(super) fn default_to(object: &mut Value, key: &str, value: impl Into<Value>) {
    let Some(fields) = object.as_object_mut() else {
        return;
    };
    let value = value.into();
    let unset = match fields.get(key) {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty() && value.is_string(),
        Some(_) => false,
    };
    if unset {
        fields.insert(key.to_owned(), value);
    }
}

pub(super) fn set(object: &mut Value, key: &str, value: impl Into<Value>) {
    if let Some(fields) = object.as_object_mut() {
        fields.insert(key.to_owned(), value.into());
    }
}

pub(super) fn remove(object: &mut Value, key: &str) {
    if let Some(fields) = object.as_object_mut() {
        fields.remove(key);
    }
}

/// Whether two optional values mean the same to the API: an absent value equals an empty
/// list or map, and quantities are compared by amount, not by spelling.
pub(super) fn semantic_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    semantic_eq_as(a, b, Reading::Plain)
}

#[derive(Clone, Copy, PartialEq)]
enum Reading {
    Plain,
    /// A map from resource name to quantity.
    QuantityMap,
    Quantity,
}

fn is_empty(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Array(items)) => items.is_empty(),
        Some(Value::Object(fields)) => fields.is_empty(),
        Some(_) => false,
    }
}

const QUANTITY_MAPS: [&str; 4] = ["limits", "requests", "overhead", "capacity"];
const QUANTITY_FIELDS: [&str; 2] = ["sizeLimit", "divisor"];

fn semantic_eq_as(a: Option<&Value>, b: Option<&Value>, reading: Reading) -> bool {
    match (a, b) {
        (Some(Value::Object(a)), Some(Value::Object(b))) => a
            .keys()
            .chain(b.keys().filter(|key| !a.contains_key(*key)))
            .all(|key| {
                let child = match key.as_str() {
                    _ if reading == Reading::QuantityMap => Reading::Quantity,
                    key if QUANTITY_MAPS.contains(&key) => Reading::QuantityMap,
                    key if QUANTITY_FIELDS.contains(&key) => Reading::Quantity,
                    _ => Reading::Plain,
                };
                semantic_eq_as(a.get(key), b.get(key), child)
            }),
        (Some(Value::Array(a)), Some(Value::Array(b))) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(a, b)| semantic_eq_as(Some(a), Some(b), Reading::Plain))
        }
        (Some(a), Some(b)) if reading == Reading::Quantity => {
            match (super::resources::quantity(a), super::resources::quantity(b)) {
                (Some(a), Some(b)) => a == b,
                _ => a == b,
            }
        }
        (Some(a), Some(b)) if a == b => true,
        _ => is_empty(a) && is_empty(b),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn semantic_equality() {
        let eq = |a: Value, b: Value| semantic_eq(Some(&a), Some(&b));
        assert!(eq(json!({"a": []}), json!({})));
        assert!(eq(json!({"a": {}}), json!({"a": null})));
        assert!(eq(
            json!({"resources": {"limits": {"cpu": "1", "memory": "1Gi"}}}),
            json!({"resources": {"limits": {"cpu": "1000m", "memory": "1024Mi"}}})
        ));
        assert!(eq(json!({"sizeLimit": "1Ki"}), json!({"sizeLimit": 1024})));
        assert!(!eq(json!({"image": "1"}), json!({"image": "1000m"})));
        assert!(!eq(json!({"a": [1, 2]}), json!({"a": [2, 1]})));
        assert!(!eq(json!({"a": "x"}), json!({})));
        assert!(semantic_eq(None, Some(&json!([]))));
    }

    #[test]
    fn defaulting_respects_what_is_set() {
        let mut object = json!({"a": "", "b": 0, "c": null});
        default_to(&mut object, "a", "x");
        default_to(&mut object, "b", 5);
        default_to(&mut object, "c", true);
        default_to(&mut object, "d", "y");
        assert_eq!(object, json!({"a": "x", "b": 0, "c": true, "d": "y"}));
        assert!(child_mut(&mut object, "e").is_some());
        assert!(child_mut(&mut object, "a").is_none());
        assert_eq!(at(&object, "e"), Some(&json!({})));
    }
}
