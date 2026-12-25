use std::collections::BTreeSet;

use serde_json::json;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Outcome, Plugin, Request, tolerations};
use crate::registry::strategy::is_extended;

/// Lets a pod that requests an extended resource onto the nodes that are tainted with
/// the resource's name to keep other pods away.
pub struct ExtendedResourceToleration;

impl Plugin for ExtendedResourceToleration {
    fn name(&self) -> &'static str {
        "ExtendedResourceToleration"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !request.sets_pod_spec() {
            return Ok(());
        }
        let extended: BTreeSet<String> = ["/spec/containers", "/spec/initContainers"]
            .into_iter()
            .filter_map(|list| object.pointer(list).and_then(Value::as_array))
            .flatten()
            .filter_map(|c| c.pointer("/resources/requests").and_then(Value::as_object))
            .flat_map(|requests| requests.keys())
            .filter(|name| is_extended(name))
            .cloned()
            .collect();
        for name in extended {
            let toleration = json!({"key": name, "operator": "Exists", "effect": "NoSchedule"});
            tolerations::set(object, &toleration);
        }
        Ok(())
    }
}
