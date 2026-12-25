//! What the JSON of a pod says where the pod as a whole cannot be read.

use std::sync::Arc;

use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use v8s_api::client::Object;
use v8s_api::quantity::Quantity;

/// A text that is there and not empty.
pub fn text_at(object: &Value, pointer: &str) -> Option<String> {
    let text = object.pointer(pointer)?.as_str()?;
    (!text.is_empty()).then(|| text.to_owned())
}

#[derive(Debug)]
pub struct UnreadPod {
    pub node: Option<String>,
    pub scheduler: Option<String>,
    /// All its containers have ended for good.
    pub is_over: bool,
    /// A scheduler bound the pod or its node has started it. Both are told by the status,
    /// which is not for whoever makes a pod to write; the node's name anybody can.
    pub is_taken: bool,
}

impl UnreadPod {
    pub fn of(object: &Object) -> Self {
        let pod = object.decode::<Value>().unwrap_or_default();
        let conditions = pod.pointer("/status/conditions").and_then(Value::as_array);
        let is_scheduled = conditions
            .into_iter()
            .flatten()
            .any(|condition| condition["type"] == "PodScheduled" && condition["status"] == "True");
        let phase = text_at(&pod, "/status/phase");
        Self {
            node: text_at(&pod, "/spec/nodeName"),
            scheduler: text_at(&pod, "/spec/schedulerName"),
            is_over: matches!(phase.as_deref(), Some("Succeeded" | "Failed")),
            is_taken: is_scheduled || text_at(&pod, "/status/startTime").is_some(),
        }
    }
}

/// The amounts of a list that can be read and take something.
fn amounts(list: Option<&Value>) -> Value {
    let list = list.and_then(Value::as_object).into_iter().flatten();
    let readable = list
        .filter(|(_, amount)| Quantity::deserialize(*amount).is_ok_and(|amount| amount.sign() > 0));
    let readable: Map<String, Value> = readable
        .map(|(name, amount)| (name.clone(), amount.clone()))
        .collect();
    readable.into()
}

/// The pod with nothing but what it asks of its node, as far as that can be read.
pub fn requests_of(object: &Object) -> Object {
    let pod = object.decode::<Value>().unwrap_or_default();
    let requests = |of: &Value| json!({"requests": amounts(of.pointer("/resources/requests"))});
    let containers = |field: &str| -> Value {
        let containers = pod["spec"][field].as_array().into_iter().flatten();
        let bare = containers.map(|container| {
            json!({
                "restartPolicy": container["restartPolicy"].as_str(),
                "resources": requests(container),
            })
        });
        bare.collect()
    };
    let spec = &pod["spec"];
    let priority = spec["priority"].as_i64();
    let bare = json!({"spec": {
        "nodeName": spec["nodeName"].as_str(),
        "priority": priority.filter(|priority| i32::try_from(*priority).is_ok()),
        "containers": containers("containers"),
        "initContainers": containers("initContainers"),
        "overhead": amounts(spec.get("overhead")),
        "resources": spec["resources"].is_object().then(|| requests(spec)),
    }});
    Object {
        bytes: Bytes::from(bare.to_string()),
        meta: Arc::clone(&object.meta),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Pod;

    fn object(pod: &Value) -> Object {
        Object::from_bytes(Bytes::from(pod.to_string())).unwrap()
    }

    #[test]
    fn only_the_status_says_that_a_pod_is_taken() {
        let pod = |status: Value| {
            let pod = json!({
                "metadata": {"name": "p", "annotations": {"startTime": "now"}},
                "spec": {"nodeName": "n"},
                "status": status,
            });
            UnreadPod::of(&object(&pod))
        };
        let condition =
            |kind: &str, status: &str| json!({"conditions": [{"type": kind, "status": status}]});
        assert_eq!(pod(Value::Null).node.as_deref(), Some("n"));
        for status in [
            json!({"phase": "Pending", "qosClass": "Burstable"}),
            condition("PodScheduled", "False"),
            // Anybody who may evict a pod gives it this one.
            condition("DisruptionTarget", "True"),
        ] {
            assert!(!pod(status.clone()).is_taken, "{status}");
        }
        assert!(pod(condition("PodScheduled", "True")).is_taken);
        assert!(pod(json!({"startTime": "2024-01-01T00:00:00Z"})).is_taken);
        assert!(pod(json!({"phase": "Failed"})).is_over);
    }

    #[test]
    fn requests_are_read_whatever_is_around_them() {
        let pod = json!({
            "metadata": {"name": "p"},
            "spec": {
                "nodeName": "n",
                "priority": 7,
                "tolerations": 5,
                "overhead": {"cpu": "100m"},
                "initContainers": [{"name": "i", "restartPolicy": "Always",
                    "resources": {"requests": {"cpu": "1"}}}],
                "containers": [
                    {"name": "a", "ports": [{"hostPort": -0.0}],
                        "resources": {"requests": {"cpu": "2", "memory": "much"}}},
                    {"name": "b", "resources": {"requests": {"cpu": "-9", "memory": "1Gi"}}},
                ],
            },
        });
        assert!(Pod::decode(&object(&pod)).is_err());
        let bare = Pod::decode(&requests_of(&object(&pod))).unwrap();
        assert_eq!((&*bare.node_name, bare.info.priority), ("n", 7));
        let requests = &bare.info.requests.requests;
        assert_eq!((requests.milli_cpu, requests.memory), (3100, 1 << 30));
        // Nothing at all is a pod that asks for nothing.
        let nothing = object(&json!({"metadata": {"name": "p"}, "spec": 1}));
        assert!(Pod::decode(&requests_of(&nothing)).is_ok());
    }
}
