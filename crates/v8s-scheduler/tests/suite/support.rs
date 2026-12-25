use std::sync::Arc;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::Object;
use v8s_scheduler::config::Profile;
use v8s_scheduler::framework::Cycle;
use v8s_scheduler::model::{NodeInfo, Pod, Snapshot};
use v8s_scheduler::plugins::Rejection;
use v8s_scheduler::volumes::{Resource, Volumes};
use v8s_scheduler::{Configuration, Connection};

pub fn object(value: &Value) -> Object {
    Object::from_bytes(Bytes::from(value.to_string())).unwrap()
}

/// A pod named `name` in namespace `default` with the given labels and spec.
pub fn pod(name: &str, labels: Value, spec: Value) -> Pod {
    pod_in("default", name, labels, spec)
}

pub fn pod_in(namespace: &str, name: &str, labels: Value, spec: Value) -> Pod {
    full_pod(namespace, name, labels, spec, json!({}))
}

pub fn full_pod(namespace: &str, name: &str, labels: Value, spec: Value, status: Value) -> Pod {
    Pod::decode(&object(&json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "uid": format!("{namespace}/{name}"),
            "labels": labels,
        },
        "spec": spec,
        "status": status,
    })))
    .unwrap()
}

/// The profile that scores nodes by one plugin with these arguments only.
pub fn scoring_by(plugin: &str, args: &Value) -> Arc<Profile> {
    let file = json!({
        "apiVersion": "kubescheduler.config.k8s.io/v1",
        "kind": "KubeSchedulerConfiguration",
        "profiles": [{
            "plugins": {"score": {"disabled": [{"name": "*"}], "enabled": [{"name": plugin}]}},
            "pluginConfig": [{"name": plugin, "args": args}],
        }],
    });
    let no_extenders = |_: Connection| Err("there are no extenders".to_owned());
    let configuration = Configuration::parse(file.to_string().as_bytes(), &no_extenders).unwrap();
    Arc::clone(configuration.profile("default-scheduler").unwrap())
}

/// A spec of one container with these requests.
pub fn requests(requests: Value) -> Value {
    json!({"containers": [{"name": "c", "image": "img", "resources": {"requests": requests}}]})
}

pub fn node(name: &str, labels: Value, spec: Value, allocatable: Value) -> NodeInfo {
    NodeInfo::decode(&object(&json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": name, "labels": labels},
        "spec": spec,
        "status": {"allocatable": allocatable},
    })))
    .unwrap()
}

/// A roomy node without taints.
pub fn plain_node(name: &str, labels: Value) -> NodeInfo {
    node(
        name,
        labels,
        json!({}),
        json!({"cpu": "8", "memory": "16Gi", "pods": "110"}),
    )
}

pub fn with_pods(mut node: NodeInfo, pods: &[&Pod]) -> NodeInfo {
    for pod in pods {
        node.add_pod(Arc::clone(&pod.info));
    }
    node
}

pub fn snapshot(mut nodes: Vec<NodeInfo>) -> Snapshot {
    nodes.sort_by(|a, b| a.name().cmp(b.name()));
    Snapshot {
        nodes: nodes.into_iter().map(Arc::new).collect(),
        ..Snapshot::default()
    }
}

/// Storage made of these objects.
pub fn storage(objects: &[(Resource, Value)]) -> Volumes {
    let mut volumes = Volumes::default();
    for (resource, value) in objects {
        volumes.set(*resource, &object(value)).unwrap();
    }
    volumes
}

/// Filters `pod` against the node called `node` of the snapshot.
pub fn filter(pod: &Pod, snapshot: &Snapshot, node: &str) -> Result<(), Rejection> {
    let cycle = Cycle::new(pod, snapshot).unwrap();
    cycle.filter_with_nominated(snapshot.node(node).unwrap())
}

pub fn reasons(result: Result<(), Rejection>) -> (bool, Vec<String>) {
    match result {
        Ok(()) => (false, Vec::new()),
        Err(rejection) => (
            rejection.unresolvable,
            rejection.reasons.iter().map(ToString::to_string).collect(),
        ),
    }
}
