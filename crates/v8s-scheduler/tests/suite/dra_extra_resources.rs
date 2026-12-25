//! Devices that take CPU, memory or other resources of their node: what the pod's
//! status is to say for them and which nodes have room. The numbers of the init
//! container case are upstream's own example.

use serde_json::{Value, json};
use v8s_scheduler::dra::{Resource, Resources};
use v8s_scheduler::framework::{Cycle, scores};
use v8s_scheduler::model::{NodeInfo, Pod, Snapshot};

use crate::support::{full_pod, object, reasons, scoring_by, snapshot, with_pods};

const DRIVER: &str = "cpu.example.com";
const FEATURE: &str = "DRAExtraNodeAllocatableResources";

fn node(features: &[&str], allocatable: Value) -> NodeInfo {
    NodeInfo::decode(&object(&json!({
        "apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"},
        "status": {"allocatable": allocatable, "declaredFeatures": features},
    })))
    .unwrap()
}

fn roomy() -> NodeInfo {
    node(
        &[FEATURE],
        json!({"cpu": "8", "memory": "16Gi", "pods": "110"}),
    )
}

/// The class `dev`, the claim `c` with this status, and on `n1` the device `dev-0`
/// that takes `takes` of the node.
fn cluster(node: NodeInfo, takes: Value, claim_status: Value) -> Snapshot {
    let mut device = json!({"name": "dev-0", "nodeAllocatableResources": takes});
    // A device that an allocation has shares of.
    if claim_status["allocation"].is_object() {
        device["allowMultipleAllocations"] = json!(true);
        device["capacity"] = json!({"cores": {"value": "8"}});
    }
    let objects = [
        (
            Resource::Class,
            json!({"metadata": {"name": "dev"}, "spec": {}}),
        ),
        (
            Resource::Slice,
            json!({
                "metadata": {"name": "n1-slice"},
                "spec": {
                    "driver": DRIVER,
                    "pool": {"name": "n1", "generation": 1, "resourceSliceCount": 1},
                    "nodeName": "n1",
                    "devices": [device],
                },
            }),
        ),
        (
            Resource::Claim,
            json!({
                "metadata": {"name": "c", "namespace": "default", "uid": "uid-c"},
                "spec": {"devices": {"requests": [
                    {"name": "dev", "exactly": {"deviceClassName": "dev"}},
                ]}},
                "status": claim_status,
            }),
        ),
    ];
    let mut resources = Resources::default();
    resources.synced = true;
    resources.now = 1_000_000;
    for (resource, value) in &objects {
        resources.set(*resource, &object(value)).unwrap();
    }
    let mut cluster = snapshot(vec![node]);
    cluster.devices = resources;
    cluster
}

/// The claim's status once `dev-0` is allocated for it, consuming these capacities,
/// and it is reserved for the pods with these UIDs.
fn allocated(consumed: Value, reserved_for: &[&str]) -> Value {
    let reserved: Vec<Value> = reserved_for
        .iter()
        .map(|uid| json!({"resource": "pods", "name": "pod", "uid": uid}))
        .collect();
    json!({
        "allocation": {"devices": {"results": [{
            "request": "dev", "driver": DRIVER, "pool": "n1", "device": "dev-0",
            "consumedCapacity": consumed,
        }]}},
        "reservedFor": reserved,
    })
}

fn container(name: &str, requests: Value, uses_claim: bool) -> Value {
    let claims = if uses_claim {
        json!([{"name": "dev"}])
    } else {
        json!([])
    };
    json!({"name": name, "image": "img", "resources": {"requests": requests, "claims": claims}})
}

fn pod_of(mut spec: Value, status: Value) -> Pod {
    spec["resourceClaims"] = json!([{"name": "dev", "resourceClaimName": "c"}]);
    full_pod("default", "pod", json!({}), spec, status)
}

/// A pod of one container that asks for one CPU and uses the claim.
fn pod() -> Pod {
    let spec = json!({"containers": [container("c", json!({"cpu": "1"}), true)]});
    pod_of(spec, json!({}))
}

fn filter(pod: &Pod, cluster: &Snapshot) -> (bool, Vec<String>) {
    let cycle = Cycle::new(pod, cluster).unwrap();
    reasons(cycle.filter(cluster.node("n1").unwrap()))
}

fn entries(pod: &Pod, cluster: &Snapshot) -> Value {
    let cycle = Cycle::new(pod, cluster).unwrap();
    let devices = cycle.devices().unwrap();
    let placement = devices.reserve(cluster.node("n1").unwrap()).unwrap();
    placement
        .extra_resources
        .iter()
        .map(v8s_scheduler::dra::extra_resources::Entry::json)
        .collect()
}

fn takes_cpu_and_memory() -> Value {
    json!({
        "cpu": {"mapping": {"deviceMultiplier": "2"}},
        "memory": {"overhead": {"perPod": "1Gi", "perContainer": "256Mi"}},
    })
}

#[test]
fn what_devices_take_counts_when_nodes_are_scored() {
    let two_cpus = json!({"cpu": {"mapping": {"deviceMultiplier": "2"}}});
    let score = |pod: &Pod, takes: &Value, plugin: &str, args: &Value| {
        let mut cluster = cluster(roomy(), takes.clone(), json!({}));
        cluster.profile = scoring_by(plugin, args);
        let cycle = Cycle::new(pod, &cluster).unwrap();
        scores(&cycle, &[cluster.node("n1").unwrap()])
    };
    let by_cpu = json!({"scoringStrategy": {
        "type": "LeastAllocated", "resources": [{"name": "cpu", "weight": 1}],
    }});
    // One of eight CPUs, and three.
    assert_eq!(score(&pod(), &json!({}), "NodeResourcesFit", &by_cpu), [87]);
    assert_eq!(score(&pod(), &two_cpus, "NodeResourcesFit", &by_cpu), [62]);

    let asks_nothing = pod_of(
        json!({"containers": [container("c", json!({}), true)]}),
        json!({}),
    );
    let balance = "NodeResourcesBalancedAllocation";
    assert_eq!(score(&asks_nothing, &json!({}), balance, &json!({})), [0]);
    // A quarter of the CPUs and no memory: a deviation of 0.125 where there was none.
    assert_eq!(score(&asks_nothing, &two_cpus, balance, &json!({})), [68]);
}

#[test]
fn devices_without_a_cost_leave_the_status_alone() {
    let cluster = cluster(roomy(), json!({}), json!({}));
    assert_eq!(entries(&pod(), &cluster), json!([]));
    // Such devices need nothing of the node either.
    let plain = node(&[], json!({"cpu": "8", "memory": "16Gi", "pods": "110"}));
    assert_eq!(
        filter(&pod(), &cluster_of(plain, json!({}))),
        (false, vec![])
    );
}

fn cluster_of(node: NodeInfo, takes: Value) -> Snapshot {
    cluster(node, takes, json!({}))
}

#[test]
fn what_devices_take_is_written_for_the_pod_and_its_containers() {
    let cluster = cluster_of(roomy(), takes_cpu_and_memory());
    assert_eq!(filter(&pod(), &cluster), (false, vec![]));
    // The pod takes the mapping and the overhead per pod once; the container may use
    // all of it, and asks for its own overhead.
    assert_eq!(
        entries(&pod(), &cluster),
        json!([
            {
                "containerName": "",
                "requests": {"cpu": "2", "memory": "1280Mi"},
                "limits": {"cpu": "2", "memory": "1280Mi"},
            },
            {
                "containerName": "c",
                "requests": {"memory": "256Mi"},
                "limits": {"cpu": "2", "memory": "1280Mi"},
            },
        ])
    );
}

#[test]
fn a_node_has_to_say_that_it_applies_them() {
    let silent = node(&[], json!({"cpu": "8", "memory": "16Gi", "pods": "110"}));
    assert_eq!(
        filter(&pod(), &cluster_of(silent, takes_cpu_and_memory())),
        (
            true,
            vec![
                "node does not declare the DRAExtraNodeAllocatableResources feature (requires \
                 a kubelet with the DRANodeAllocatableResources feature gate enabled)"
                    .to_owned()
            ]
        )
    );
}

#[test]
fn what_devices_take_counts_against_what_the_node_has_left() {
    // One CPU of the spec and two of the device.
    let small = node(
        &[FEATURE],
        json!({"cpu": "2", "memory": "16Gi", "pods": "110"}),
    );
    assert_eq!(
        filter(&pod(), &cluster_of(small, takes_cpu_and_memory())),
        (true, vec!["Insufficient cpu".to_owned()])
    );
    let other = full_pod(
        "default",
        "other",
        json!({}),
        json!({"containers": [container("c", json!({"cpu": "2"}), false)]}),
        json!({}),
    );
    let four = || {
        node(
            &[FEATURE],
            json!({"cpu": "4", "memory": "16Gi", "pods": "110"}),
        )
    };
    let busy = with_pods(four(), &[&other]);
    // Without the other pod there would be room: evicting it helps.
    assert_eq!(
        filter(&pod(), &cluster_of(busy, takes_cpu_and_memory())),
        (false, vec!["Insufficient cpu".to_owned()])
    );
    assert_eq!(
        filter(&pod(), &cluster_of(four(), takes_cpu_and_memory())),
        (false, vec![])
    );
    let tight = node(
        &[FEATURE],
        json!({"cpu": "8", "memory": "1Gi", "pods": "110"}),
    );
    assert_eq!(
        filter(&pod(), &cluster_of(tight, takes_cpu_and_memory())),
        (true, vec!["Insufficient memory".to_owned()])
    );
}

#[test]
fn a_share_of_a_device_takes_its_share_of_the_node() {
    let per_core =
        json!({"cpu": {"mapping": {"capacityKey": "cores", "capacityMultiplier": "500m"}}});
    let mine = allocated(json!({"cores": "4"}), &["default/pod"]);
    let cluster_with = |status: Value| cluster(roomy(), per_core.clone(), status);
    let written = entries(&pod(), &cluster_with(mine));
    assert_eq!(written.as_array().unwrap().len(), 2);
    assert_eq!(written[0]["containerName"], "");
    let cpu: v8s_api::quantity::Quantity =
        serde_json::from_value(written[0]["requests"]["cpu"].clone()).unwrap();
    assert_eq!(cpu.milli_value(), 2000);
    assert_eq!(written[1]["requests"], Value::Null);

    // A capacity the allocation does not consume is not what the mapping is about.
    let elsewhere = allocated(json!({"memory": "4Gi"}), &["default/pod"]);
    assert_eq!(entries(&pod(), &cluster_with(elsewhere)), json!([]));
    let unknown = json!({"allocation": {"devices": {"results": [
        {"request": "dev", "driver": DRIVER, "pool": "n1", "device": "dev-0"},
    ]}}});
    let (unresolvable, why) = filter(&pod(), &cluster_with(unknown));
    assert!(unresolvable);
    assert!(why[0].contains("ConsumedCapacity is nil"), "{why:?}");
}

#[test]
fn a_device_that_stands_for_a_node_resource_is_one_pods() {
    let per_core = json!({"cpu": {"mapping": {"capacityKey": "cores"}}});
    let taken = (
        true,
        vec![
            "node allocatable resource claim c has a mapped device and cannot be shared across \
             pods"
                .to_owned(),
        ],
    );
    let theirs = allocated(json!({"cores": "1"}), &["default/other"]);
    assert_eq!(
        filter(&pod(), &cluster(roomy(), per_core.clone(), theirs)),
        taken
    );
    // Reserved for this pod as well, the claim is taken when another pod of the node
    // uses it.
    let shared = allocated(json!({"cores": "1"}), &["default/pod", "default/other"]);
    let using = |namespace: &str| {
        let mut spec = json!({"containers": [container("c", json!({}), true)]});
        spec["resourceClaims"] = json!([{"name": "dev", "resourceClaimName": "c"}]);
        full_pod(namespace, "other", json!({}), spec, json!({}))
    };
    let (other, elsewhere) = (using("default"), using("elsewhere"));
    let crowded = with_pods(roomy(), &[&other]);
    assert_eq!(
        filter(&pod(), &cluster(crowded, per_core.clone(), shared.clone())),
        taken
    );
    let unrelated = with_pods(roomy(), &[&elsewhere]);
    assert_eq!(
        filter(
            &pod(),
            &cluster(unrelated, per_core.clone(), shared.clone())
        ),
        (false, vec![])
    );
    let mine = allocated(json!({"cores": "1"}), &["default/pod"]);
    assert_eq!(
        filter(&pod(), &cluster(roomy(), per_core, mine)),
        (false, vec![])
    );
    // Overhead is taken by every pod that uses the device.
    let overhead = json!({"memory": {"overhead": {"perPod": "1Gi"}}});
    let cluster = cluster(roomy(), overhead, shared);
    assert_eq!(filter(&pod(), &cluster), (false, vec![]));
    assert_eq!(
        entries(&pod(), &cluster)[0]["requests"],
        json!({"memory": "1Gi"})
    );
}

#[test]
fn an_init_container_adds_what_the_containers_after_it_do_not_cover() {
    let spec = json!({
        "initContainers": [container("init", json!({"memory": "1Gi"}), true)],
        "containers": [container("c", json!({"memory": "2Gi"}), false)],
    });
    let the_pod = pod_of(spec, json!({}));
    let overhead = json!({"memory": {"overhead": {"perContainer": "2Gi"}}});
    // The init container needs three, the pod two of them anyway.
    assert_eq!(
        entries(&the_pod, &cluster_of(roomy(), overhead.clone())),
        json!([
            {"containerName": "", "requests": {"memory": "1Gi"}, "limits": {"memory": "2Gi"}},
            {"containerName": "init", "requests": {"memory": "2Gi"}, "limits": {"memory": "2Gi"}},
        ])
    );
    let three = |memory: &str| {
        node(
            &[FEATURE],
            json!({"cpu": "8", "memory": memory, "pods": "110"}),
        )
    };
    assert_eq!(
        filter(&the_pod, &cluster_of(three("3Gi"), overhead.clone())),
        (false, vec![])
    );
    assert_eq!(
        filter(&the_pod, &cluster_of(three("2560Mi"), overhead)),
        (true, vec!["Insufficient memory".to_owned()])
    );
}

#[test]
fn what_a_pod_sets_for_all_its_containers_has_to_cover_its_devices() {
    let with = |cpu: &str| {
        let spec = json!({
            "resources": {"requests": {"cpu": cpu}},
            "containers": [container("c", json!({"cpu": "1"}), true)],
        });
        pod_of(spec, json!({}))
    };
    let takes = json!({"cpu": {"mapping": {"deviceMultiplier": "2"}}});
    let four = || {
        node(
            &[FEATURE],
            json!({"cpu": "4", "memory": "16Gi", "pods": "110"}),
        )
    };
    assert_eq!(
        filter(&with("2"), &cluster_of(four(), takes.clone())),
        (
            true,
            vec![
                "pod level request for cpu is insufficient to cover the aggregated container \
                 and node-allocatable DRA requests"
                    .to_owned()
            ]
        )
    );
    // What the pod sets is what it asks: the device's two are part of the four.
    assert_eq!(
        filter(&with("4"), &cluster_of(four(), takes)),
        (false, vec![])
    );
}

#[test]
fn what_the_status_says_counts_as_asked() {
    let recorded = json!({"extraNodeAllocatableResources": [
        {"containerName": "", "requests": {"cpu": "2"}, "limits": {"cpu": "2"}},
    ]});
    let spec = json!({"containers": [container("c", json!({"cpu": "1"}), true)]});
    let placed = pod_of(spec, recorded);
    assert_eq!(placed.info.requests.requests.milli_cpu, 3000);
    assert_eq!(placed.info.requests.non_zero_milli_cpu, 3000);
    assert_eq!(pod().info.requests.requests.milli_cpu, 1000);

    // Placed anew, the pod's devices count once: in place of what the status says.
    let three = node(
        &[FEATURE],
        json!({"cpu": "3", "memory": "16Gi", "pods": "110"}),
    );
    let takes = json!({"cpu": {"mapping": {"deviceMultiplier": "2"}}});
    let cluster = cluster_of(three, takes);
    assert_eq!(filter(&placed, &cluster), (false, vec![]));
}
