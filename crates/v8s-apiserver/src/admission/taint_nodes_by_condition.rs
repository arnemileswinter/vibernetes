use serde_json::json;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

const NOT_READY: &str = "node.kubernetes.io/not-ready";

/// A new node is unschedulable until the node lifecycle controller has seen it ready.
pub struct TaintNodesByCondition;

impl Plugin for TaintNodesByCondition {
    fn name(&self) -> &'static str {
        "TaintNodesByCondition"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        node: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.operation != Operation::Create
            || !request.is_resource("", "nodes")
            || !request.subresource.is_empty()
        {
            return Ok(());
        }
        let Some(top) = node.as_object_mut() else {
            return Ok(());
        };
        let spec = top.entry("spec").or_insert_with(|| json!({}));
        let Some(spec) = spec.as_object_mut() else {
            return Ok(());
        };
        let taints = spec.entry("taints").or_insert_with(|| json!([]));
        let Some(taints) = taints.as_array_mut() else {
            return Ok(());
        };
        let tainted = taints.iter().any(|taint| {
            taint.get("key").and_then(Value::as_str) == Some(NOT_READY)
                && taint.get("effect").and_then(Value::as_str) == Some("NoSchedule")
        });
        if !tainted {
            taints.push(json!({"key": NOT_READY, "effect": "NoSchedule"}));
        }
        Ok(())
    }
}
