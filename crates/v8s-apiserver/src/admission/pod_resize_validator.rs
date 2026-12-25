use v8s_api::ident::GroupVersionResource;
use v8s_api::quantity::Quantity;
use v8s_api::status::{Status, StatusCause};
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

static NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
const OS_LABEL: &str = "kubernetes.io/os";
const REASON_NODE_CAPACITY: &str = "NodeCapacity";
const REASON_UNSUPPORTED_PLATFORM: &str = "UnsupportedPlatform";

/// A resize of a bound pod must fit what its node can allocate at all, and the node
/// must run Linux.
pub struct PodResizeValidator;

fn quantity(list: Option<&Value>, resource: &str) -> Quantity {
    list.and_then(|list| list.get(resource))
        .and_then(Value::as_str)
        .and_then(|text| text.parse().ok())
        .unwrap_or_default()
}

fn containers<'a>(pod: &'a Value, field: &str) -> impl Iterator<Item = &'a Value> {
    pod.pointer("/spec")
        .and_then(|spec| spec.get(field))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn is_sidecar(container: &Value) -> bool {
    container.get("restartPolicy").and_then(Value::as_str) == Some("Always")
}

/// What the pod requests of `resource` (`cpu` or `memory`) from its node: its
/// containers together or its largest init step, whichever is more, or the pod-level
/// request where one is set, with the pod's overhead.
pub(super) fn pod_request(pod: &Value, resource: &str) -> Quantity {
    let of = |container: &Value| quantity(container.pointer("/resources/requests"), resource);
    let mut running = Quantity::default();
    for container in containers(pod, "containers") {
        running.add(&of(container));
    }
    let mut sidecars = Quantity::default();
    let mut largest_init = Quantity::default();
    for container in containers(pod, "initContainers") {
        let mut step = of(container);
        if is_sidecar(container) {
            running.add(&step);
            sidecars.add(&step);
            step = sidecars.clone();
        } else {
            step.add(&sidecars);
        }
        largest_init = largest_init.max(step);
    }
    let mut total = running.max(largest_init);
    let extra = pod
        .pointer("/status/extraNodeAllocatableResources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|extra| {
            extra
                .get("containerName")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
        });
    total.add(&quantity(
        extra.and_then(|extra| extra.get("requests")),
        resource,
    ));
    let pod_level = pod.pointer("/spec/resources/requests");
    if pod_level.is_some_and(|requests| requests.get(resource).is_some()) {
        total = quantity(pod_level, resource);
    }
    total.add(&quantity(pod.pointer("/spec/overhead"), resource));
    total
}

/// Every request of the pod by where it stands, for comparison by amount.
fn listed_requests(pod: &Value) -> Vec<(String, Quantity)> {
    let mut all = Vec::new();
    let mut list = |owner: &str, requests: Option<&Value>| {
        for (resource, _) in requests.and_then(Value::as_object).into_iter().flatten() {
            all.push((format!("{owner}/{resource}"), quantity(requests, resource)));
        }
    };
    list("", pod.pointer("/spec/resources/requests"));
    for field in ["initContainers", "containers"] {
        for container in containers(pod, field) {
            let name = container.get("name").and_then(Value::as_str).unwrap_or("");
            list(name, container.pointer("/resources/requests"));
        }
    }
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all
}

fn requests_changed(pod: &Value, old: &Value) -> bool {
    listed_requests(pod) != listed_requests(old)
}

/// Why the resize cannot be, and the cause type to report it with.
pub(super) fn refusal(pod: &Value, old: &Value, node: &Value) -> Option<(String, &'static str)> {
    let node_name = node
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let os = node
        .pointer("/metadata/labels")
        .and_then(|labels| labels.get(OS_LABEL))
        .and_then(Value::as_str);
    if let Some(os) = os.filter(|os| *os != "linux") {
        return Some((
            format!("pod resize is only supported on linux nodes, node {node_name:?} is {os:?}"),
            REASON_UNSUPPORTED_PLATFORM,
        ));
    }
    if !requests_changed(pod, old) {
        return None;
    }
    let allocatable = node.pointer("/status/allocatable");
    let mut short = Vec::new();
    let cpu = (pod_request(pod, "cpu"), quantity(allocatable, "cpu"));
    if cpu.0 > cpu.1 {
        short.push(format!(
            "cpu, requested: {}, allocatable: {}",
            cpu.0.milli_value(),
            cpu.1.milli_value()
        ));
    }
    let memory = (pod_request(pod, "memory"), quantity(allocatable, "memory"));
    if memory.0 > memory.1 {
        short.push(format!(
            "memory, requested: {}, allocatable: {}",
            memory.0.value(),
            memory.1.value()
        ));
    }
    (!short.is_empty()).then(|| {
        (
            format!(
                "node didn't have enough allocatable resources: {}",
                short.join("; ")
            ),
            REASON_NODE_CAPACITY,
        )
    })
}

/// Whether the update is one a node has to carry out on a pod it runs.
pub(super) fn changes_bound_pod(pod: &Value, old: Option<&Value>) -> bool {
    let generation = |pod: &Value| pod.pointer("/metadata/generation").and_then(Value::as_i64);
    let bound = pod
        .pointer("/spec/nodeName")
        .and_then(Value::as_str)
        .is_some_and(|node| !node.is_empty());
    bound && old.is_some_and(|old| generation(old) != generation(pod))
}

impl Plugin for PodResizeValidator {
    fn name(&self) -> &'static str {
        "PodResizeValidator"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        pod: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.operation != Operation::Update
            || !request.is_resource("", "pods")
            || !matches!(request.subresource, "resize" | "dynamic")
            || !changes_bound_pod(pod, request.old_object)
        {
            return Ok(());
        }
        let Some(old) = request.old_object else {
            return Ok(());
        };
        let node_name = pod
            .pointer("/spec/nodeName")
            .and_then(Value::as_str)
            .unwrap_or("");
        let node = request
            .get(&NODES, None, node_name)
            .map_err(|e| {
                request.forbidden(
                    pod,
                    format_args!("failed to get node {node_name:?}: {}", e.message),
                )
            })?
            .ok_or_else(|| request.forbidden(pod, format_args!("node {node_name:?} not found")))?;
        match refusal(pod, old, &node) {
            None => Ok(()),
            Some((message, cause)) => {
                let mut status = request.forbidden(pod, message);
                if let Some(details) = &mut status.details {
                    details.causes.push(StatusCause {
                        cause_type: cause.to_owned(),
                        ..StatusCause::default()
                    });
                }
                Err(status)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn pod(cpu: &str, memory: &str) -> Value {
        json!({
            "metadata": {"name": "p", "generation": 2},
            "spec": {
                "nodeName": "n",
                "containers": [{
                    "name": "c",
                    "resources": {"requests": {"cpu": cpu, "memory": memory}},
                }],
            },
        })
    }

    fn node(os: Option<&str>) -> Value {
        let mut node = json!({
            "metadata": {"name": "n", "labels": {}},
            "status": {"allocatable": {"cpu": "2", "memory": "4Gi"}},
        });
        if let Some(os) = os {
            node["metadata"]["labels"][OS_LABEL] = os.into();
        }
        node
    }

    #[test]
    fn a_resize_beyond_the_node_is_refused_with_its_cause() {
        let old = pod("1", "1Gi");
        assert_eq!(refusal(&pod("2", "4Gi"), &old, &node(Some("linux"))), None);
        assert_eq!(
            refusal(&pod("2500m", "8Gi"), &old, &node(None)),
            Some((
                "node didn't have enough allocatable resources: cpu, requested: 2500, \
                 allocatable: 2000; memory, requested: 8589934592, allocatable: 4294967296"
                    .to_owned(),
                REASON_NODE_CAPACITY
            ))
        );
        // Only a change of requests is measured against the node.
        let oversized = pod("3", "1Gi");
        assert_eq!(refusal(&oversized, &oversized, &node(None)), None);
    }

    #[test]
    fn only_linux_nodes_resize() {
        let refused = refusal(&pod("1", "1Gi"), &pod("1", "1Gi"), &node(Some("windows")));
        assert_eq!(
            refused,
            Some((
                "pod resize is only supported on linux nodes, node \"n\" is \"windows\"".to_owned(),
                REASON_UNSUPPORTED_PLATFORM
            ))
        );
    }

    #[test]
    fn requests_count_sidecars_init_steps_pod_level_and_overhead() {
        let mut pod = pod("1", "1Gi");
        pod["spec"]["initContainers"] = json!([
            {"name": "side", "restartPolicy": "Always", "resources": {"requests": {"cpu": "500m"}}},
            {"name": "init", "resources": {"requests": {"cpu": "3"}}},
        ]);
        pod["spec"]["overhead"] = json!({"cpu": "100m"});
        // The init step runs beside the sidecar: 3 + 0.5, more than 1 + 0.5.
        assert_eq!(pod_request(&pod, "cpu").milli_value(), 3600);
        pod["spec"]["resources"] = json!({"requests": {"cpu": "2"}});
        assert_eq!(pod_request(&pod, "cpu").milli_value(), 2100);
        assert_eq!(pod_request(&pod, "memory").value(), 1 << 30);
    }

    #[test]
    fn an_unbound_or_unchanged_pod_is_no_ones_to_check() {
        let new = pod("1", "1Gi");
        let mut old = new.clone();
        assert!(!changes_bound_pod(&new, Some(&old)));
        old["metadata"]["generation"] = 1.into();
        assert!(changes_bound_pod(&new, Some(&old)));
        let mut unbound = new.clone();
        unbound["spec"]["nodeName"] = "".into();
        assert!(!changes_bound_pod(&unbound, Some(&old)));
    }
}
