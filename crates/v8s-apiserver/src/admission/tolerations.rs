//! Tolerations as the plugins that add to them compare them.

use v8s_api::value::Value;

fn text<'a>(toleration: &'a Value, key: &str) -> &'a str {
    toleration
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// Puts `toleration` in the place of the pod's tolerations of the same key, operator,
/// value and effect, or after all of them.
pub(super) fn set(pod: &mut Value, toleration: &Value) {
    let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    let tolerations = spec
        .entry("tolerations")
        .or_insert_with(|| Value::Array(Vec::new()));
    if tolerations.is_null() {
        *tolerations = Value::Array(Vec::new());
    }
    let Some(tolerations) = tolerations.as_array_mut() else {
        return;
    };
    let mut replaced = false;
    for present in tolerations.iter_mut() {
        let same = ["key", "operator", "value", "effect"]
            .iter()
            .all(|key| text(present, key) == text(toleration, key));
        if same {
            present.clone_from(toleration);
            replaced = true;
        }
    }
    if !replaced {
        tolerations.push(toleration.clone());
    }
}
