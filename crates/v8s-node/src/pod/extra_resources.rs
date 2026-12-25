//! Node resources a pod uses beyond its spec, for the devices allocated to its resource
//! claims. The scheduler writes them into the pod's status before it binds the pod; here
//! they become part of what the pod and its containers ask for, so that admission,
//! cgroups, the runtime and eviction all count them without knowing of them.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{Container, Pod, PodSpec};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as QuantityText;
use serde::Deserialize;
use v8s_api::client::Object;
use v8s_api::quantity::Quantity;

use super::resources::peak_container_requests;

#[derive(Deserialize)]
struct WithExtra {
    #[serde(default)]
    status: Status,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Status {
    #[serde(default)]
    extra_node_allocatable_resources: Vec<Extra>,
}

/// What one container uses on top of its spec, or with no name the pod as a whole.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Extra {
    #[serde(default)]
    container_name: String,
    #[serde(default)]
    requests: BTreeMap<String, QuantityText>,
    #[serde(default)]
    limits: BTreeMap<String, QuantityText>,
}

fn parsed(text: &QuantityText) -> Quantity {
    text.0.parse().unwrap_or_default()
}

fn sum(a: &QuantityText, b: &QuantityText) -> QuantityText {
    let mut total = parsed(a);
    total.add(&parsed(b));
    QuantityText(total.to_string())
}

/// Requests are added whatever the spec says; a limit only where the spec sets one, so
/// that a container without a limit stays without.
fn add_to_container(container: &mut Container, extra: &Extra) {
    let resources = container.resources.get_or_insert_default();
    if !extra.requests.is_empty() {
        let requests = resources.requests.get_or_insert_default();
        for (name, amount) in &extra.requests {
            let total = requests
                .get(name)
                .map_or_else(|| amount.clone(), |own| sum(own, amount));
            requests.insert(name.clone(), total);
        }
    }
    for (name, amount) in &extra.limits {
        let own = resources
            .limits
            .as_mut()
            .and_then(|limits| limits.get_mut(name))
            .filter(|own| !parsed(own).is_zero());
        if let Some(own) = own {
            *own = sum(own, amount);
        }
    }
}

/// The pod's footprint is its spec plus the entry for the pod. What that entry holds
/// beyond what the container entries already added to the peak of the containers is
/// counted as overhead of the pod. Resources the pod itself declares are its footprint
/// as they stand.
fn add_to_pod(spec: &mut PodSpec, whole: &Extra, peak_before: &BTreeMap<String, Quantity>) {
    let peak_after = peak_container_requests(spec);
    let declared = |name: &str| {
        spec.resources
            .as_ref()
            .and_then(|own| own.requests.as_ref())
            .is_some_and(|requests| requests.contains_key(name))
    };
    let mut remainders = Vec::new();
    for (name, amount) in &whole.requests {
        if declared(name) {
            continue;
        }
        let mut remainder = parsed(amount);
        if let Some(after) = peak_after.get(name) {
            let mut added = after.clone();
            if let Some(before) = peak_before.get(name) {
                added.sub(before);
            }
            remainder.sub(&added);
        }
        if remainder.sign() > 0 {
            remainders.push((name.clone(), QuantityText(remainder.to_string())));
        }
    }
    if remainders.is_empty() {
        return;
    }
    let overhead = spec.overhead.get_or_insert_default();
    for (name, remainder) in remainders {
        let total = overhead
            .get(&name)
            .map_or_else(|| remainder.clone(), |own| sum(own, &remainder));
        overhead.insert(name, total);
    }
}

fn add(pod: &mut Pod, extras: &[Extra]) {
    let Some(spec) = pod.spec.as_mut() else {
        return;
    };
    let peak_before = peak_container_requests(spec);
    let containers = spec
        .init_containers
        .iter_mut()
        .flatten()
        .chain(&mut spec.containers);
    for container in containers {
        let extra = extras.iter().find(|extra| {
            !extra.container_name.is_empty() && extra.container_name == container.name
        });
        if let Some(extra) = extra {
            add_to_container(container, extra);
        }
    }
    if let Some(whole) = extras.iter().find(|extra| extra.container_name.is_empty()) {
        add_to_pod(spec, whole, &peak_before);
    }
}

/// The pod of `object` as this node runs it: with the extra node resources of its status
/// added to the resources of its spec.
pub(crate) fn decode(object: &Object) -> Result<Pod, serde_json::Error> {
    let mut pod: Pod = object.decode()?;
    let extras = object
        .decode::<WithExtra>()?
        .status
        .extra_node_allocatable_resources;
    if !extras.is_empty() {
        add(&mut pod, &extras);
    }
    Ok(pod)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[expect(clippy::needless_pass_by_value, reason = "literals at every call")]
    fn folded(pod: Value) -> Value {
        let extras = serde_json::from_value::<WithExtra>(pod.clone())
            .unwrap()
            .status
            .extra_node_allocatable_resources;
        let mut pod: Pod = serde_json::from_value(pod).unwrap();
        add(&mut pod, &extras);
        serde_json::to_value(pod.spec).unwrap()
    }

    #[test]
    fn extra_resources_of_the_status_are_added_to_the_spec() {
        let spec = folded(json!({
            "metadata": {"name": "p"},
            "spec": {"containers": [
                {"name": "a", "resources": {
                    "requests": {"cpu": "1", "memory": "1Gi"},
                    "limits": {"memory": "1Gi"}}},
                {"name": "b"},
            ]},
            "status": {"extraNodeAllocatableResources": [
                {"containerName": "", "requests": {"cpu": "3", "memory": "1Gi"}},
                {"containerName": "a",
                 "requests": {"cpu": "2", "memory": "1Gi"},
                 "limits": {"cpu": "2", "memory": "1Gi"}},
            ]},
        }));
        let a = &spec["containers"][0]["resources"];
        assert_eq!(a["requests"], json!({"cpu": "3", "memory": "2Gi"}));
        // No CPU limit in the spec, none afterwards.
        assert_eq!(a["limits"], json!({"memory": "2Gi"}));
        assert_eq!(spec["containers"][1].get("resources"), None);
        // The pod entry asks for one CPU more than its containers together.
        assert_eq!(spec["overhead"], json!({"cpu": "1"}));
    }

    #[test]
    fn a_pod_without_extra_resources_is_left_as_it_is() {
        let pod = json!({
            "metadata": {"name": "p"},
            "spec": {"containers": [{"name": "a"}]},
            "status": {"phase": "Pending"},
        });
        let before: Pod = serde_json::from_value(pod.clone()).unwrap();
        assert_eq!(folded(pod), serde_json::to_value(before.spec).unwrap());
    }

    #[test]
    fn resources_the_pod_declares_are_its_footprint() {
        let spec = folded(json!({
            "metadata": {"name": "p"},
            "spec": {
                "resources": {"requests": {"cpu": "4"}},
                "containers": [{"name": "a"}],
            },
            "status": {"extraNodeAllocatableResources": [
                {"containerName": "", "requests": {"cpu": "2"}},
            ]},
        }));
        assert_eq!(spec.get("overhead"), None);
    }
}
