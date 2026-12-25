//! The pod a DaemonSet puts on a node: what it tolerates, how it is pinned to its node, and
//! which nodes it may run on.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{Affinity, Pod, Taint, Toleration};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use v8s_api::client::Object;
use v8s_api::meta::StringMap;

use super::scheduling::{RequiredNodeAffinity, find_untolerated_taint};
use crate::framework::Error;

/// Names the revision a pod was made from.
pub(super) const UNIQUE_LABEL: &str = "controller-revision-hash";
/// The way pods named their revision before revisions had hashes.
pub(super) const TEMPLATE_GENERATION_LABEL: &str = "pod-template-generation";
pub(super) const TEMPLATE_GENERATION_ANNOTATION: &str = "deprecated.daemonset.template.generation";

const NAME_FIELD: &str = "metadata.name";
const NO_EXECUTE: &str = "NoExecute";
const NO_SCHEDULE: &str = "NoSchedule";

/// Daemon pods stay through node trouble and start on nodes that take no ordinary pods.
const TOLERATIONS: [(&str, &str); 6] = [
    ("node.kubernetes.io/not-ready", NO_EXECUTE),
    ("node.kubernetes.io/unreachable", NO_EXECUTE),
    ("node.kubernetes.io/disk-pressure", NO_SCHEDULE),
    ("node.kubernetes.io/memory-pressure", NO_SCHEDULE),
    ("node.kubernetes.io/pid-pressure", NO_SCHEDULE),
    ("node.kubernetes.io/unschedulable", NO_SCHEDULE),
];
const HOST_NETWORK_TOLERATION: (&str, &str) =
    ("node.kubernetes.io/network-unavailable", NO_SCHEDULE);

fn object(value: &mut Value) -> &mut Value {
    if !value.is_object() {
        *value = Value::Object(Map::new());
    }
    value
}

fn child<'a>(value: &'a mut Value, key: &str) -> &'a mut Value {
    &mut object(value)[key]
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or_default()
}

/// Adds a toleration for every taint with `key` and `effect`, in place of any that says the
/// same with a time limit.
fn tolerate(tolerations: &mut Vec<Value>, key: &str, effect: &str) {
    let same = |existing: &Value| {
        text(existing, "key") == key
            && text(existing, "effect") == effect
            && text(existing, "operator") == "Exists"
            && text(existing, "value").is_empty()
    };
    let unlimited = |existing: &Value| existing.get("tolerationSeconds").is_none_or(Value::is_null);
    if tolerations
        .iter()
        .any(|existing| same(existing) && unlimited(existing))
    {
        return;
    }
    let toleration = json!({"key": key, "operator": "Exists", "effect": effect});
    let mut replaced = false;
    for existing in tolerations.iter_mut().filter(|existing| same(existing)) {
        *existing = toleration.clone();
        replaced = true;
    }
    if !replaced {
        tolerations.push(toleration);
    }
}

fn add_daemon_tolerations(spec: &mut Value) {
    let host_network = spec.get("hostNetwork").and_then(Value::as_bool) == Some(true);
    let slot = child(spec, "tolerations");
    let mut tolerations = match slot.take() {
        Value::Array(tolerations) => tolerations,
        _ => Vec::new(),
    };
    for (key, effect) in TOLERATIONS {
        tolerate(&mut tolerations, key, effect);
    }
    if host_network {
        tolerate(
            &mut tolerations,
            HOST_NETWORK_TOLERATION.0,
            HOST_NETWORK_TOLERATION.1,
        );
    }
    *slot = Value::Array(tolerations);
}

/// The template daemon pods are created from: the DaemonSet's, with the daemon tolerations
/// and the labels that name the revision.
pub(super) fn pod_template(template: &Value, generation: Option<i64>, hash: &str) -> Value {
    let mut template = template.clone();
    add_daemon_tolerations(child(&mut template, "spec"));
    let labels = object(child(child(&mut template, "metadata"), "labels"));
    if let Some(generation) = generation {
        labels[TEMPLATE_GENERATION_LABEL] = generation.to_string().into();
    }
    if !hash.is_empty() {
        labels[UNIQUE_LABEL] = hash.into();
    }
    template
}

/// Makes the scheduler put the pod on `node` and nowhere else: its required node affinity
/// becomes the node's name. Whatever the template required there was already checked against
/// the node.
pub(super) fn pin_to_node(pod_spec: &mut Value, node: &str) {
    let required = child(
        child(child(pod_spec, "affinity"), "nodeAffinity"),
        "requiredDuringSchedulingIgnoredDuringExecution",
    );
    object(required)["nodeSelectorTerms"] =
        json!([{"matchFields": [{"key": NAME_FIELD, "operator": "In", "values": [node]}]}]);
}

/// The node a daemon pod is on or is meant for.
pub(super) fn target_node_name(pod: &Pod) -> Option<&str> {
    let spec = pod.spec.as_ref()?;
    if let Some(node) = spec.node_name.as_deref().filter(|node| !node.is_empty()) {
        return Some(node);
    }
    let required = spec
        .affinity
        .as_ref()?
        .node_affinity
        .as_ref()?
        .required_during_scheduling_ignored_during_execution
        .as_ref()?;
    let pinned = required
        .node_selector_terms
        .iter()
        .flat_map(|term| term.match_fields.iter().flatten())
        .find(|field| field.key == NAME_FIELD && field.operator == "In")?;
    match pinned.values.as_deref() {
        Some([node]) => Some(node),
        _ => None,
    }
}

/// Whether the pod was made from the revision `hash` names or, for pods older than hashes,
/// from the template generation.
pub(super) fn is_pod_updated(pod: &Pod, hash: &str, generation: Option<i64>) -> bool {
    let label = |key: &str| {
        pod.metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(key))
            .map(String::as_str)
    };
    let generation_matches = generation.is_some_and(|generation| {
        label(TEMPLATE_GENERATION_LABEL) == Some(generation.to_string().as_str())
    });
    let hash_matches = !hash.is_empty() && label(UNIQUE_LABEL) == Some(hash);
    hash_matches || generation_matches
}

/// What the controller reads of a node.
#[derive(Debug, Clone)]
pub(super) struct Node {
    pub(super) name: String,
    pub(super) labels: StringMap,
    pub(super) taints: Vec<Taint>,
}

impl Node {
    pub(super) fn of(object: &Object) -> Result<Self, Error> {
        #[derive(Deserialize)]
        struct Spec {
            taints: Option<Vec<Taint>>,
        }
        #[derive(Deserialize)]
        struct View {
            spec: Option<Spec>,
        }
        let view: View = object.decode()?;
        Ok(Self {
            name: object.meta.name.to_string(),
            labels: object.meta.labels.clone(),
            taints: view.spec.and_then(|spec| spec.taints).unwrap_or_default(),
        })
    }
}

/// Where the daemon pods of one DaemonSet may go.
#[derive(Debug, Default)]
pub(super) struct Placement {
    node_name: String,
    tolerations: Vec<Toleration>,
    required: RequiredNodeAffinity,
}

impl Placement {
    /// Reads the placement out of the template daemon pods are created from, the one
    /// [`pod_template`] returns.
    pub(super) fn of(pod_template: &Value) -> Result<Self, Error> {
        #[derive(Deserialize, Default)]
        #[serde(rename_all = "camelCase")]
        struct Spec {
            node_name: Option<String>,
            node_selector: Option<BTreeMap<String, String>>,
            affinity: Option<Affinity>,
            tolerations: Option<Vec<Toleration>>,
        }
        let spec: Spec = match pod_template.get("spec") {
            Some(spec) if !spec.is_null() => Spec::deserialize(spec)?,
            _ => Spec::default(),
        };
        let required = spec
            .affinity
            .as_ref()
            .and_then(|affinity| affinity.node_affinity.as_ref())
            .and_then(|node| {
                node.required_during_scheduling_ignored_during_execution
                    .as_ref()
            });
        Ok(Self {
            node_name: spec.node_name.unwrap_or_default(),
            tolerations: spec.tolerations.unwrap_or_default(),
            required: RequiredNodeAffinity::new(spec.node_selector.as_ref(), required),
        })
    }

    /// Whether a daemon pod is to be started on the node, and whether one that is there may
    /// stay. A pod stays where it would not be started if only taints that keep new pods
    /// away stand against it.
    pub(super) fn node_should_run(&self, node: &Node) -> (bool, bool) {
        if !self.node_name.is_empty() && self.node_name != node.name {
            return (false, false);
        }
        if !self.required.matches(&node.name, &node.labels) {
            return (false, false);
        }
        let untolerated = |effects: &[&str]| {
            find_untolerated_taint(&node.taints, &self.tolerations, |taint| {
                effects.contains(&taint.effect.as_str())
            })
            .is_some()
        };
        if untolerated(&[NO_EXECUTE, NO_SCHEDULE]) {
            return (false, !untolerated(&[NO_EXECUTE]));
        }
        (true, true)
    }
}

#[cfg(test)]
mod tests;
