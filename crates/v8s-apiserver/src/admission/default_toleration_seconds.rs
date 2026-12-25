use serde_json::json;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

const NOT_READY: &str = "node.kubernetes.io/not-ready";
const UNREACHABLE: &str = "node.kubernetes.io/unreachable";
const SECONDS: i64 = 300;

/// Gives every pod a bounded toleration for a node that is not ready or unreachable,
/// unless the pod says how it tolerates that itself.
pub struct DefaultTolerationSeconds;

/// Whether a toleration covers the `NoExecute` taint with `key`.
fn tolerates(toleration: &Value, key: &str) -> bool {
    let text = |field| toleration.get(field).and_then(Value::as_str).unwrap_or("");
    let effect = text("effect");
    let has_key = text("key");
    (has_key == key || has_key.is_empty()) && (effect == "NoExecute" || effect.is_empty())
}

impl Plugin for DefaultTolerationSeconds {
    fn name(&self) -> &'static str {
        "DefaultTolerationSeconds"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.is_resource("", "pods")
            || !matches!(request.operation, Operation::Create | Operation::Update)
            || !matches!(request.subresource, "" | "dynamic")
        {
            return Ok(());
        }
        let Some(spec) = object.get_mut("spec").and_then(Value::as_object_mut) else {
            return Ok(());
        };
        let tolerations = spec
            .entry("tolerations")
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(tolerations) = tolerations.as_array_mut() else {
            return Ok(());
        };
        for key in [NOT_READY, UNREACHABLE] {
            if !tolerations.iter().any(|t| tolerates(t, key)) {
                tolerations.push(json!({
                    "key": key,
                    "operator": "Exists",
                    "effect": "NoExecute",
                    "tolerationSeconds": SECONDS,
                }));
            }
        }
        Ok(())
    }
}
