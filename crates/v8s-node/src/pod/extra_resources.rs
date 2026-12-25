//! Node resources a pod uses beyond its spec, for the devices allocated to its resource
//! claims. The scheduler writes them into the pod's status before it binds the pod: one
//! entry for the pod as a whole and one for each container that uses such a device.
//!
//! The pod type this agent works with has no room for them, so they are noted here by
//! pod uid when a pod is read, and the places that turn a spec into cgroup values,
//! runtime settings and admission sums ask here what to add.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use k8s_openapi::api::core::v1::{Container, Pod};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as QuantityText;
use serde::Deserialize;
use v8s_api::client::Object;
use v8s_api::quantity::Quantity;

const MEMORY: &str = "memory";
const HUGEPAGES_PREFIX: &str = "hugepages-";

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
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Extra {
    #[serde(default)]
    container_name: String,
    #[serde(default)]
    pub requests: BTreeMap<String, QuantityText>,
    #[serde(default)]
    pub limits: BTreeMap<String, QuantityText>,
}

fn parsed(text: &QuantityText) -> Quantity {
    text.0.parse().unwrap_or_default()
}

fn sum(a: &QuantityText, b: &QuantityText) -> QuantityText {
    let mut total = parsed(a);
    total.add(&parsed(b));
    QuantityText(total.to_string())
}

fn memory(list: &BTreeMap<String, QuantityText>) -> i64 {
    list.get(MEMORY).map_or(0, |amount| parsed(amount).value())
}

/// The entries of the pods of this node by pod uid; bounded by the pods bound to the
/// node, whose entries leave with them.
static KNOWN: Mutex<BTreeMap<String, Vec<Extra>>> = Mutex::new(BTreeMap::new());

fn known() -> MutexGuard<'static, BTreeMap<String, Vec<Extra>>> {
    KNOWN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The pod of `object`, with the extra node resources of its status noted for as long
/// as the node has the pod.
pub(crate) fn decode(object: &Object) -> Result<Pod, serde_json::Error> {
    let pod: Pod = object.decode()?;
    let extras = object
        .decode::<WithExtra>()?
        .status
        .extra_node_allocatable_resources;
    note(pod_uid(&pod), extras);
    Ok(pod)
}

fn pod_uid(pod: &Pod) -> &str {
    pod.metadata.uid.as_deref().unwrap_or_default()
}

fn note(pod_uid: &str, extras: Vec<Extra>) {
    if extras.is_empty() || pod_uid.is_empty() {
        known().remove(pod_uid);
    } else {
        known().insert(pod_uid.to_owned(), extras);
    }
}

/// Drops what is noted for a pod the node no longer has.
pub(crate) fn forget(pod_uid: &str) {
    known().remove(pod_uid);
}

/// Whether the pod uses node resources beyond its spec.
pub(crate) fn used_by(pod_uid: &str) -> bool {
    known().contains_key(pod_uid)
}

fn entries(pod: &Pod) -> Vec<Extra> {
    known().get(pod_uid(pod)).cloned().unwrap_or_default()
}

fn entry(pod: &Pod, container_name: &str) -> Option<Extra> {
    known()
        .get(pod_uid(pod))?
        .iter()
        .find(|extra| extra.container_name == container_name)
        .cloned()
}

/// What the pod as a whole uses beyond the peak of its containers' specs. Added to the
/// sums over the containers; resources the pod itself declares stand as declared.
pub(crate) fn of_pod(pod: &Pod) -> Option<Extra> {
    entry(pod, "")
}

/// What the container of that name uses beyond its spec.
pub(crate) fn of_container(pod: &Pod, container_name: &str) -> Option<Extra> {
    entry(pod, container_name).filter(|_| !container_name.is_empty())
}

/// The container with what it uses beyond its spec: requests are added whatever the spec
/// says, a limit only where the spec sets one, so that a container without a limit stays
/// without. Huge pages are the exception, since without a limit a container may use
/// none: there the entry is the limit, unless the pod as a whole has one.
pub(crate) fn applied<'a>(pod: &Pod, container: &'a Container) -> Cow<'a, Container> {
    let Some(extra) = of_container(pod, &container.name) else {
        return Cow::Borrowed(container);
    };
    let pod_limits = |name: &str| {
        pod.spec
            .as_ref()
            .and_then(|spec| spec.resources.as_ref())
            .and_then(|own| own.limits.as_ref())
            .is_some_and(|limits| limits.contains_key(name))
    };
    let mut container = container.clone();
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
        } else if name.starts_with(HUGEPAGES_PREFIX)
            && !pod_limits(name)
            && !resources
                .limits
                .as_ref()
                .is_some_and(|limits| limits.contains_key(name))
        {
            resources
                .limits
                .get_or_insert_default()
                .insert(name.clone(), amount.clone());
        }
    }
    Cow::Owned(container)
}

/// The memory of devices shared within the pod that counts as requested by the
/// container when the kernel picks a victim: what the container can reach, scaled down
/// when the containers together can reach more than the pod holds.
pub(crate) fn shared_memory(pod: &Pod, container_name: &str) -> i64 {
    let extras = entries(pod);
    let reach = |name: &str| {
        extras
            .iter()
            .find(|extra| !name.is_empty() && extra.container_name == name)
            .map_or(0, |extra| {
                memory(&extra.limits)
                    .saturating_sub(memory(&extra.requests))
                    .max(0)
            })
    };
    let reachable = reach(container_name);
    if reachable == 0 {
        return 0;
    }
    let Some(spec) = pod.spec.as_ref() else {
        return 0;
    };
    let lasting = spec
        .init_containers
        .iter()
        .flatten()
        .filter(|c| c.restart_policy.as_deref() == Some("Always"))
        .chain(&spec.containers);
    let (mut reach_of_all, mut requested_by_all) = (0_i64, 0_i64);
    for container in lasting {
        reach_of_all = reach_of_all.saturating_add(reach(&container.name));
        let own = extras
            .iter()
            .find(|extra| extra.container_name == container.name);
        requested_by_all =
            requested_by_all.saturating_add(own.map_or(0, |extra| memory(&extra.requests)));
    }
    let shared = extras
        .iter()
        .find(|extra| extra.container_name.is_empty())
        .map_or(0, |whole| memory(&whole.requests))
        .saturating_sub(requested_by_all)
        .max(0);
    if shared >= reach_of_all {
        return reachable;
    }
    let scaled = i128::from(reachable) * i128::from(shared) / i128::from(reach_of_all.max(1));
    i64::try_from(scaled).unwrap_or(reachable)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn noted(pod: Value) -> Pod {
        let extras = serde_json::from_value::<WithExtra>(pod.clone())
            .unwrap()
            .status
            .extra_node_allocatable_resources;
        let pod: Pod = serde_json::from_value(pod).unwrap();
        note(pod_uid(&pod), extras);
        pod
    }

    fn with_device(uid: &str) -> Pod {
        noted(json!({
            "metadata": {"name": "p", "uid": uid},
            "spec": {"containers": [
                {"name": "a", "resources": {
                    "requests": {"cpu": "1", "memory": "1Gi"},
                    "limits": {"memory": "1Gi"}}},
                {"name": "b"},
            ]},
            "status": {"extraNodeAllocatableResources": [
                {"containerName": "", "requests": {"cpu": "3", "memory": "3Gi"},
                 "limits": {"memory": "3Gi"}},
                {"containerName": "a",
                 "requests": {"cpu": "2", "memory": "1Gi"},
                 "limits": {"cpu": "2", "memory": "3Gi"}},
            ]},
        }))
    }

    #[test]
    fn a_container_gets_its_entry_on_top_of_its_spec() {
        let pod = with_device("extra-container");
        let spec = pod.spec.as_ref().unwrap();
        let a = serde_json::to_value(&applied(&pod, &spec.containers[0]).resources).unwrap();
        assert_eq!(a["requests"], json!({"cpu": "3", "memory": "2Gi"}));
        // No CPU limit in the spec, none afterwards.
        assert_eq!(a["limits"], json!({"memory": "4Gi"}));
        assert!(matches!(
            applied(&pod, &spec.containers[1]),
            Cow::Borrowed(_)
        ));
        assert_eq!(parsed(&of_pod(&pod).unwrap().requests["cpu"]).value(), 3);
    }

    #[test]
    fn huge_pages_of_a_device_are_the_limit_of_a_container_without_one() {
        let with = |pod_level: Value| {
            noted(json!({
                "metadata": {"name": "p", "uid": format!("extra-huge-{pod_level}")},
                "spec": {"resources": pod_level, "containers": [{"name": "a"}]},
                "status": {"extraNodeAllocatableResources": [
                    {"containerName": "a", "limits": {"hugepages-2Mi": "4Mi"}},
                ]},
            }))
        };
        let limits = |pod: &Pod| {
            let container = &pod.spec.as_ref().unwrap().containers[0];
            serde_json::to_value(&applied(pod, container).resources).unwrap()["limits"].clone()
        };
        assert_eq!(limits(&with(json!({}))), json!({"hugepages-2Mi": "4Mi"}));
        let pod_level = json!({"limits": {"hugepages-2Mi": "8Mi"}});
        assert_eq!(limits(&with(pod_level)), Value::Null);
    }

    #[test]
    fn shared_memory_is_what_the_container_reaches_of_what_the_pod_holds() {
        let pod = with_device("extra-shared");
        // The container reaches 2Gi beyond its own request, and the pod holds 2Gi beyond
        // what its containers request.
        assert_eq!(shared_memory(&pod, "a"), 2 << 30);
        assert_eq!(shared_memory(&pod, "b"), 0);
    }

    #[test]
    fn entries_leave_with_their_pod_or_its_status() {
        let pod = with_device("extra-gone");
        assert!(used_by("extra-gone"));
        forget("extra-gone");
        assert_eq!(of_pod(&pod), None);

        with_device("extra-cleared");
        let cleared = noted(json!({
            "metadata": {"name": "p", "uid": "extra-cleared"},
            "spec": {"containers": [{"name": "a"}]},
        }));
        assert!(!used_by("extra-cleared"));
        let container = &cleared.spec.as_ref().unwrap().containers[0];
        assert!(matches!(applied(&cleared, container), Cow::Borrowed(_)));
    }
}
