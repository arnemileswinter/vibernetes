use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_api::value::{Map, Value};

use super::{Operation, Outcome, Plugin, Request};

static NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
const LABELS: [&str; 2] = [
    "topology.kubernetes.io/zone",
    "topology.kubernetes.io/region",
];

/// Copies the node's zone and region labels onto a pod when it is bound, so that the pod
/// can learn where it runs through the downward API.
pub struct PodTopologyLabels;

impl Plugin for PodTopologyLabels {
    fn name(&self) -> &'static str {
        "PodTopologyLabels"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.operation != Operation::Create || !request.is_resource("", "pods") {
            return Ok(());
        }
        let node = match request.subresource {
            "" => object.pointer("/spec/nodeName"),
            "binding" if object.pointer("/target/kind").and_then(Value::as_str) == Some("Node") => {
                object.pointer("/target/name")
            }
            _ => None,
        };
        let Some(node) = node.and_then(Value::as_str).filter(|name| !name.is_empty()) else {
            return Ok(());
        };
        let Some(node) = request.get(&NODES, None, node)? else {
            return Ok(());
        };
        let copied: Vec<(&str, &Value)> = LABELS
            .iter()
            .filter_map(|label| Some((*label, node.pointer("/metadata/labels")?.get(label)?)))
            .collect();
        if copied.is_empty() {
            return Ok(());
        }
        let Some(metadata) = object.get_mut("metadata").and_then(Value::as_object_mut) else {
            return Ok(());
        };
        let labels = metadata
            .entry("labels")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(labels) = labels.as_object_mut() {
            for (label, value) in copied {
                labels.insert(label.to_owned(), value.clone());
            }
        }
        Ok(())
    }
}
