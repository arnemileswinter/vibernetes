//! The DynamicResources rules: which claims let a pod onto which node, and what
//! placing it there allocates. The cases follow the upstream plugin's table as far as
//! they are about one scheduling attempt.

use std::sync::Arc;

use serde_json::{Value, json};
use v8s_scheduler::dra::slice::Slice;
use v8s_scheduler::dra::{Resource, Resources};
use v8s_scheduler::framework::{Cycle, Decision, Rng, place, scores};
use v8s_scheduler::model::{Pod, Snapshot};
use v8s_scheduler::plugins::dynamic_resources::Reservation;

use crate::support::{full_pod, node, object, plain_node, reasons, requests, scoring_by, snapshot};

const DRIVER: &str = "gpu.example.com";

fn class(name: &str) -> (Resource, Value) {
    (
        Resource::Class,
        json!({"metadata": {"name": name}, "spec": {}}),
    )
}

/// A slice of the node's own pool with these devices.
fn slice(node: &str, devices: Value) -> (Resource, Value) {
    (
        Resource::Slice,
        json!({
            "metadata": {"name": format!("{node}-slice")},
            "spec": {
                "driver": DRIVER,
                "pool": {"name": node, "generation": 1, "resourceSliceCount": 1},
                "nodeName": node,
                "devices": devices,
            },
        }),
    )
}

fn gpus(names: &[&str]) -> Value {
    names.iter().map(|name| json!({"name": name})).collect()
}

fn claim(name: &str, extra: Value, status: Value) -> (Resource, Value) {
    let mut metadata = json!({"name": name, "namespace": "default", "uid": format!("uid-{name}")});
    for (key, value) in extra.as_object().into_iter().flatten() {
        metadata[key] = value.clone();
    }
    (
        Resource::Claim,
        json!({
            "metadata": metadata,
            "spec": {"devices": {"requests": [
                {"name": "gpu", "exactly": {"deviceClassName": "gpu"}},
            ]}},
            "status": status,
        }),
    )
}

fn allocated_on(node: &str, device: &str) -> Value {
    json!({"allocation": {
        "devices": {"results": [
            {"request": "gpu", "driver": DRIVER, "pool": node, "device": device},
        ]},
        "nodeSelector": {"nodeSelectorTerms": [{"matchFields": [
            {"key": "metadata.name", "operator": "In", "values": [node]},
        ]}]},
    }})
}

fn resources(objects: &[(Resource, Value)]) -> Resources {
    let mut resources = Resources::default();
    resources.synced = true;
    resources.now = 1_000_000;
    for (resource, value) in objects {
        resources.set(*resource, &object(value)).unwrap();
    }
    resources
}

fn cluster(nodes: &[&str], objects: &[(Resource, Value)]) -> Snapshot {
    let nodes = nodes.iter().map(|name| plain_node(name, json!({})));
    let mut cluster = snapshot(nodes.collect());
    cluster.devices = resources(objects);
    cluster
}

/// A pod that uses the claim called `claim` directly.
fn pod(claim: &str) -> Pod {
    let mut spec = requests(json!({"cpu": "1"}));
    spec["resourceClaims"] = json!([{"name": "gpu", "resourceClaimName": claim}]);
    full_pod("default", "pod", json!({}), spec, json!({}))
}

/// Why the pod cannot go anywhere, or `None`.
fn pre_filter(pod: &Pod, cluster: &Snapshot) -> Option<String> {
    Cycle::new(pod, cluster).err().map(|rejection| {
        assert!(rejection.unresolvable);
        rejection.message()
    })
}

fn filter(pod: &Pod, cluster: &Snapshot, node: &str) -> (bool, Vec<String>) {
    let cycle = Cycle::new(pod, cluster).unwrap();
    reasons(cycle.filter(cluster.node(node).unwrap()))
}

fn reserve(pod: &Pod, cluster: &Snapshot, node: &str) -> Vec<Reservation> {
    let cycle = Cycle::new(pod, cluster).unwrap();
    let devices = cycle.devices().unwrap();
    devices.reserve(cluster.node(node).unwrap()).unwrap().claims
}

fn rejected(reason: &str) -> (bool, Vec<String>) {
    (true, vec![reason.to_owned()])
}

#[test]
fn a_pod_without_claims_is_not_looked_at() {
    let plain = full_pod("default", "pod", json!({}), requests(json!({})), json!({}));
    let cluster = cluster(&["n1"], &[]);
    assert!(Cycle::new(&plain, &cluster).unwrap().devices().is_none());
}

#[test]
fn claims_must_exist_and_belong_to_the_pod() {
    let mut unsynced = cluster(&["n1"], &[]);
    unsynced.devices.synced = false;
    assert_eq!(
        pre_filter(&pod("c"), &unsynced).unwrap(),
        "resource claims and devices are not known yet"
    );
    assert_eq!(
        pre_filter(&pod("c"), &cluster(&["n1"], &[])).unwrap(),
        "resourceclaim.resource.k8s.io \"c\" not found"
    );
    let deleting = claim(
        "c",
        json!({"deletionTimestamp": "2026-01-01T00:00:00Z", "finalizers": ["x"]}),
        json!({}),
    );
    assert_eq!(
        pre_filter(&pod("c"), &cluster(&["n1"], &[deleting])).unwrap(),
        "resourceclaim \"c\" is being deleted"
    );

    let mut spec = requests(json!({}));
    spec["resourceClaims"] = json!([{"name": "gpu", "resourceClaimTemplateName": "t"}]);
    let waiting = full_pod("default", "pod", json!({}), spec.clone(), json!({}));
    assert_eq!(
        pre_filter(&waiting, &cluster(&["n1"], &[])).unwrap(),
        "pod \"default/pod\": ResourceClaim not created yet"
    );
    let status = json!({"resourceClaimStatuses": [{"name": "gpu", "resourceClaimName": "c"}]});
    let generated = full_pod("default", "pod", json!({}), spec, status);
    let foreign = cluster(&["n1"], &[class("gpu"), claim("c", json!({}), json!({}))]);
    assert_eq!(
        pre_filter(&generated, &foreign).unwrap(),
        "ResourceClaim default/c was not created for Pod default/pod (Pod is not owner)"
    );
    let owner = json!({"ownerReferences": [{
        "apiVersion": "v1", "kind": "Pod", "name": "pod", "uid": "default/pod",
        "controller": true,
    }]});
    let own = cluster(&["n1"], &[class("gpu"), claim("c", owner, json!({}))]);
    assert_eq!(pre_filter(&generated, &own), None);

    let mut spec = requests(json!({}));
    spec["resourceClaims"] = json!([{"name": "gpu"}]);
    let neither = full_pod("default", "pod", json!({}), spec, json!({}));
    assert_eq!(
        pre_filter(&neither, &cluster(&["n1"], &[])).unwrap(),
        "pod \"default/pod\", spec.resourceClaim \"gpu\": none of the supported fields are set"
    );
}

#[test]
fn a_request_needs_its_class() {
    let cluster = cluster(&["n1"], &[claim("c", json!({}), json!({}))]);
    assert_eq!(
        pre_filter(&pod("c"), &cluster).unwrap(),
        "request gpu: device class gpu does not exist"
    );
}

#[test]
fn devices_are_allocated_where_the_node_has_them() {
    let objects = [
        class("gpu"),
        claim("c", json!({}), json!({})),
        slice("n1", gpus(&["gpu-0"])),
    ];
    let cluster = cluster(&["n1", "n2"], &objects);
    assert_eq!(filter(&pod("c"), &cluster, "n1"), (false, vec![]));
    assert_eq!(
        filter(&pod("c"), &cluster, "n2"),
        rejected("cannot allocate all claims")
    );
    let reserved = reserve(&pod("c"), &cluster, "n1");
    assert_eq!(reserved.len(), 1);
    assert_eq!(
        serde_json::to_value(&reserved[0].allocation).unwrap(),
        allocated_on("n1", "gpu-0")["allocation"]
    );
    let the_pod = pod("c");
    let Decision::Node(node) = place(&the_pod, &cluster, &mut Rng::new(1)) else {
        panic!("the pod fits n1");
    };
    assert_eq!(node.name(), "n1");
}

#[test]
fn allocated_and_pending_devices_are_taken() {
    let other = claim("other", json!({}), allocated_on("n1", "gpu-0"));
    let objects = [
        class("gpu"),
        claim("c", json!({}), json!({})),
        slice("n1", gpus(&["gpu-0", "gpu-1"])),
        other,
    ];
    let mut cluster = cluster(&["n1"], &objects);
    let reserved = reserve(&pod("c"), &cluster, "n1");
    let allocation = reserved[0].allocation.clone().unwrap();
    assert_eq!(allocation.devices.results[0].device, "gpu-1");

    // What another pod's placement has taken but not written counts as well.
    cluster.devices.assume("uid-elsewhere", allocation);
    assert_eq!(
        filter(&pod("c"), &cluster, "n1"),
        rejected("cannot allocate all claims")
    );
    cluster.devices.forget("uid-elsewhere");
    assert_eq!(filter(&pod("c"), &cluster, "n1"), (false, vec![]));

    cluster
        .devices
        .assume("uid-c", allocated_on_result("n1", "gpu-1"));
    assert_eq!(
        pre_filter(&pod("c"), &cluster).unwrap(),
        "resource claim default/c is in the process of being allocated"
    );
}

#[test]
fn nothing_is_allocated_from_a_pool_that_an_unreadable_object_is_about() {
    let objects = [
        class("gpu"),
        claim("c", json!({}), json!({})),
        slice("n1", gpus(&["gpu-0", "gpu-1"])),
        slice("n2", gpus(&["gpu-0", "gpu-1"])),
    ];
    let (_, held) = claim("held", json!({}), allocated_on("n1", "gpu-0"));
    let rule = |selector: Value| {
        json!({
            "metadata": {"name": "rule", "uid": "uid-rule"},
            "spec": {"deviceSelector": selector},
        })
    };
    let (closed, open) = (
        rejected("invalid resource pools were encountered"),
        (false, vec![]),
    );
    for (resource, value, n1, n2) in [
        (Resource::Claim, held, &closed, &open),
        (
            Resource::TaintRule,
            rule(json!({"pool": "n2"})),
            &open,
            &closed,
        ),
        (Resource::TaintRule, rule(json!({})), &closed, &closed),
        (Resource::TaintRule, rule(Value::Null), &open, &open),
    ] {
        let mut cluster = cluster(&["n1", "n2"], &objects);
        let unreadable = object(&value);
        cluster.devices.withhold(resource, &unreadable);
        assert_eq!(&filter(&pod("c"), &cluster, "n1"), n1, "{value}");
        assert_eq!(&filter(&pod("c"), &cluster, "n2"), n2, "{value}");
        cluster.devices.release(&unreadable.meta.uid);
        assert_eq!(filter(&pod("c"), &cluster, "n1"), open);
        assert_eq!(filter(&pod("c"), &cluster, "n2"), open);
    }
}

#[test]
fn a_pool_that_an_unreadable_claim_no_longer_holds_is_free_again() {
    let objects = [
        class("gpu"),
        claim("c", json!({}), json!({})),
        slice("n1", gpus(&["gpu-0"])),
        slice("n2", gpus(&["gpu-0"])),
    ];
    let mut cluster = cluster(&["n1", "n2"], &objects);
    let mut lifts = |status: Value| {
        let (_, held) = claim("held", json!({}), status);
        let lifts = cluster.devices.withhold(Resource::Claim, &object(&held));
        let closed = ["n1", "n2"].map(|node| !filter(&pod("c"), &cluster, node).1.is_empty());
        (lifts, closed)
    };
    assert_eq!(lifts(allocated_on("n1", "gpu-0")), (false, [true, false]));
    assert_eq!(lifts(allocated_on("n1", "gpu-0")), (false, [true, false]));
    assert_eq!(lifts(allocated_on("n2", "gpu-0")), (true, [false, true]));
    assert_eq!(lifts(json!({})), (true, [false, false]));
}

fn allocated_on_result(node: &str, device: &str) -> v8s_scheduler::dra::api::AllocationResult {
    serde_json::from_value(allocated_on(node, device)["allocation"].clone()).unwrap()
}

#[test]
fn an_allocated_claim_ties_the_pod_to_its_nodes() {
    let objects = [
        class("gpu"),
        claim("c", json!({}), allocated_on("n1", "gpu-0")),
    ];
    let cluster = cluster(&["n1", "n2"], &objects);
    assert_eq!(filter(&pod("c"), &cluster, "n1"), (false, vec![]));
    assert_eq!(
        filter(&pod("c"), &cluster, "n2"),
        rejected("resourceclaim not available on the node")
    );
    let reserved = reserve(&pod("c"), &cluster, "n1");
    assert!(reserved[0].allocation.is_none());

    // Devices nobody else uses are given up when they keep the pod off a node.
    let the_pod = pod("c");
    let cycle = Cycle::new(&the_pod, &cluster).unwrap();
    let devices = cycle.devices().unwrap();
    let n2 = [&**cluster.node("n2").unwrap()];
    let stuck = devices.to_deallocate(n2.into_iter(), "default/pod");
    assert_eq!(&*stuck.unwrap().meta.name, "c");
    let n1 = [&**cluster.node("n1").unwrap()];
    assert!(
        devices
            .to_deallocate(n1.into_iter(), "default/pod")
            .is_none()
    );

    let mut used = allocated_on("n1", "gpu-0");
    used["reservedFor"] = json!([{"resource": "pods", "name": "other", "uid": "other"}]);
    let cluster = self::cluster(&["n1", "n2"], &[class("gpu"), claim("c", json!({}), used)]);
    let cycle = Cycle::new(&the_pod, &cluster).unwrap();
    let devices = cycle.devices().unwrap();
    let n2 = [&**cluster.node("n2").unwrap()];
    assert!(
        devices
            .to_deallocate(n2.into_iter(), "default/pod")
            .is_none()
    );
}

#[test]
fn taints_keep_devices_out_unless_tolerated() {
    let rule = (
        Resource::TaintRule,
        json!({
            "metadata": {"name": "broken"},
            "spec": {
                "deviceSelector": {"driver": DRIVER, "pool": "n1", "device": "gpu-0"},
                "taint": {"key": "broken", "value": "yes", "effect": "NoSchedule"},
            },
        }),
    );
    let mut objects = vec![
        class("gpu"),
        claim("c", json!({}), json!({})),
        slice("n1", gpus(&["gpu-0", "gpu-1"])),
        rule,
    ];
    let cluster = cluster(&["n1"], &objects);
    let reserved = reserve(&pod("c"), &cluster, "n1");
    let allocation = reserved[0].allocation.as_ref().unwrap();
    assert_eq!(allocation.devices.results[0].device, "gpu-1");

    objects[1].1["spec"]["devices"]["requests"][0]["exactly"]["tolerations"] =
        json!([{"key": "broken", "operator": "Exists", "effect": "NoSchedule"}]);
    let cluster = self::cluster(&["n1"], &objects);
    let reserved = reserve(&pod("c"), &cluster, "n1");
    let allocation = reserved[0].allocation.as_ref().unwrap();
    assert_eq!(allocation.devices.results[0].device, "gpu-0");
    assert_eq!(allocation.devices.results[0].tolerations.len(), 1);

    // A taint the driver published itself counts the same.
    let tainted = json!([{
        "name": "gpu-0",
        "taints": [{"key": "broken", "effect": "NoExecute"}],
    }]);
    let objects = [
        class("gpu"),
        claim("c", json!({}), json!({})),
        slice("n1", tainted),
    ];
    assert_eq!(
        filter(&pod("c"), &self::cluster(&["n1"], &objects), "n1"),
        rejected("cannot allocate all claims")
    );
}

#[test]
fn selectors_pick_devices_by_attribute_and_capacity() {
    let devices = json!([
        {"name": "small", "attributes": {"model": {"string": "a"}}, "capacity": {"memory": {"value": "8Gi"}}},
        {"name": "large", "attributes": {"model": {"string": "b"}}, "capacity": {"memory": {"value": "24Gi"}}},
    ]);
    let mut wanted = claim("c", json!({}), json!({}));
    wanted.1["spec"]["devices"]["requests"][0]["exactly"]["selectors"] = json!([{"cel": {
        "expression": format!(
            "device.driver == \"{DRIVER}\" && \
             device.capacity[\"{DRIVER}\"].memory.compareTo(quantity(\"16Gi\")) >= 0"
        ),
    }}]);
    let objects = [class("gpu"), wanted, slice("n1", devices)];
    let cluster = cluster(&["n1"], &objects);
    let reserved = reserve(&pod("c"), &cluster, "n1");
    let allocation = reserved[0].allocation.as_ref().unwrap();
    assert_eq!(allocation.devices.results[0].device, "large");
}

#[test]
fn devices_that_skip_node_operations_need_a_node_that_can() {
    let mut skipping = slice("n1", gpus(&["gpu-0"]));
    skipping.1["spec"]["skipNodeOperations"] = json!(["PrepareResources"]);
    let objects = [class("gpu"), claim("c", json!({}), json!({})), skipping];
    let mut cluster = cluster(&["n1"], &objects);
    assert_eq!(
        filter(&pod("c"), &cluster, "n1"),
        rejected("cannot allocate all claims")
    );
    let able = object(&json!({
        "apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"},
        "status": {
            "allocatable": {"cpu": "8", "memory": "16Gi", "pods": "110"},
            "declaredFeatures": ["DRAOptionalNodeOperations"],
        },
    }));
    cluster.nodes = vec![Arc::new(
        v8s_scheduler::model::NodeInfo::decode(&able).unwrap(),
    )];
    assert_eq!(filter(&pod("c"), &cluster, "n1"), (false, vec![]));
    let reserved = reserve(&pod("c"), &cluster, "n1");
    let allocation = reserved[0].allocation.as_ref().unwrap();
    assert_eq!(
        allocation.devices.results[0].skip_node_operations,
        ["PrepareResources"]
    );
}

#[test]
fn devices_that_failed_or_never_became_ready_are_not_waited_for() {
    let pending = |since: &str, conditions: Value| {
        let mut status = allocated_on("n1", "gpu-0");
        status["allocation"]["allocationTimestamp"] = since.into();
        let result = &mut status["allocation"]["devices"]["results"][0];
        result["bindingConditions"] = json!(["Attached"]);
        result["bindingFailureConditions"] = json!(["AttachFailed"]);
        status["devices"] = json!([{
            "driver": DRIVER, "pool": "n1", "device": "gpu-0", "conditions": conditions,
        }]);
        [class("gpu"), claim("c", json!({}), status)]
    };
    let verdict = |objects: &[(Resource, Value)]| {
        let mut cluster = cluster(&["n1"], objects);
        // 2026-01-01T00:10:00Z
        cluster.devices.now = 1_767_226_200;
        filter(&pod("c"), &cluster, "n1")
    };
    let unavailable = rejected("resourceclaim not available on the node");
    let condition = |kind: &str| json!([{"type": kind, "status": "True"}]);
    // Still within its ten minutes.
    assert_eq!(
        verdict(&pending("2026-01-01T00:05:00Z", json!([]))),
        (false, vec![])
    );
    assert_eq!(
        verdict(&pending("2025-12-31T23:00:00Z", json!([]))),
        unavailable
    );
    assert_eq!(
        verdict(&pending("2025-12-31T23:00:00Z", condition("Attached"))),
        (false, vec![])
    );
    assert_eq!(
        verdict(&pending("2026-01-01T00:05:00Z", condition("AttachFailed"))),
        unavailable
    );
}

#[test]
fn earlier_alternatives_score_higher() {
    let mut wanted = claim("c", json!({}), json!({}));
    wanted.1["spec"]["devices"]["requests"] = json!([{"name": "gpu", "firstAvailable": [
        {"name": "big", "deviceClassName": "big"},
        {"name": "small", "deviceClassName": "small"},
    ]}]);
    let selecting = |name: &str| {
        let expression = format!("device.attributes[\"{DRIVER}\"].size == \"{name}\"");
        (
            Resource::Class,
            json!({
                "metadata": {"name": name},
                "spec": {"selectors": [{"cel": {"expression": expression}}]},
            }),
        )
    };
    let sized = |size: &str| json!([{"name": "gpu-0", "attributes": {"size": {"string": size}}}]);
    let objects = [
        selecting("big"),
        selecting("small"),
        wanted,
        slice("n1", sized("small")),
        slice("n2", sized("big")),
    ];
    let cluster = cluster(&["n1", "n2"], &objects);
    let the_pod = pod("c");
    let cycle = Cycle::new(&the_pod, &cluster).unwrap();
    let devices = cycle.devices().unwrap();
    assert!(devices.scores());
    assert_eq!(devices.score(cluster.node("n1").unwrap()), 7);
    assert_eq!(devices.score(cluster.node("n2").unwrap()), 8);
    for seed in 0..8 {
        let Decision::Node(node) = place(&the_pod, &cluster, &mut Rng::new(seed)) else {
            panic!("the pod fits both nodes");
        };
        assert_eq!(node.name(), "n2");
    }
    let reserved = reserve(&the_pod, &cluster, "n1");
    let allocation = reserved[0].allocation.as_ref().unwrap();
    assert_eq!(allocation.devices.results[0].request, "gpu/small");
}

fn asking(requests: Value) -> Value {
    json!({"requests": requests})
}

#[test]
fn devices_stand_in_for_extended_resources() {
    let class = (
        Resource::Class,
        json!({"metadata": {"name": "gpu"}, "spec": {"extendedResourceName": "example.com/gpu"}}),
    );
    let objects = [class, slice("n1", gpus(&["gpu-0", "gpu-1", "gpu-2"]))];
    let mut cluster = cluster(&["n1", "n2"], &objects);
    let spec = json!({
        "initContainers": [
            {"name": "init", "image": "img", "resources": asking(json!({"example.com/gpu": "1"}))},
        ],
        "containers": [
            {"name": "a", "image": "img", "resources": asking(json!({"cpu": "1", "example.com/gpu": "2"}))},
            {"name": "b", "image": "img", "resources": asking(json!({"deviceclass.resource.kubernetes.io/gpu": "1"}))},
        ],
    });
    let the_pod = full_pod("default", "pod", json!({}), spec, json!({}));
    assert_eq!(
        filter(&the_pod, &cluster, "n2"),
        rejected("cannot allocate all claims")
    );
    assert_eq!(filter(&the_pod, &cluster, "n1"), (false, vec![]));
    let cycle = Cycle::new(&the_pod, &cluster).unwrap();
    let placement = cycle
        .devices()
        .unwrap()
        .reserve(cluster.node("n1").unwrap())
        .unwrap();
    assert!(placement.claims.is_empty());
    let extended = placement.extended.unwrap();
    let requests: Vec<_> = extended
        .requests
        .iter()
        .map(|r| (r.name.as_str(), &*r.class, r.count))
        .collect();
    assert_eq!(
        requests,
        [
            ("container-1-request-1", "gpu", 2),
            ("container-2-request-0", "gpu", 1)
        ]
    );
    let mappings: Vec<_> = extended
        .mappings
        .iter()
        .map(|m| (&*m.container, &*m.resource, m.request.as_str()))
        .collect();
    assert_eq!(
        mappings,
        [
            (
                "b",
                "deviceclass.resource.kubernetes.io/gpu",
                "container-2-request-0"
            ),
            ("a", "example.com/gpu", "container-1-request-1"),
            // The init container is over before `a` starts and uses its devices.
            ("init", "example.com/gpu", "container-1-request-1"),
        ]
    );
    let allocated: Vec<_> = extended
        .allocation
        .devices
        .results
        .iter()
        .map(|r| (r.request.as_str(), r.device.as_str()))
        .collect();
    assert_eq!(
        allocated,
        [
            ("container-1-request-1", "gpu-0"),
            ("container-1-request-1", "gpu-1"),
            ("container-2-request-0", "gpu-2"),
        ]
    );

    // A claim left by an earlier attempt has to go first.
    let stale = claim(
        "pod-extended-resources-x",
        json!({
            "annotations": {"resource.kubernetes.io/extended-resource-claim": "true"},
            "ownerReferences": [{
                "apiVersion": "v1", "kind": "Pod", "name": "pod", "uid": "default/pod",
                "controller": true,
            }],
        }),
        json!({}),
    );
    cluster.devices.set(stale.0, &object(&stale.1)).unwrap();
    assert_eq!(
        filter(&the_pod, &cluster, "n1"),
        rejected("cannot schedule extended resource claim")
    );
    let cycle = Cycle::new(&the_pod, &cluster).unwrap();
    assert!(cycle.devices().unwrap().stale_extended().is_some());
}

#[test]
fn devices_that_stand_in_for_a_resource_count_when_nodes_are_scored() {
    let selector = json!({"cel": {"expression": "device.driver == 'gpu.example.com'"}});
    let class = json!({
        "metadata": {"name": "gpu"},
        "spec": {"extendedResourceName": "example.com/gpu", "selectors": [selector]},
    });
    let mut others = slice("n2", gpus(&["other"]));
    others.1["metadata"]["name"] = json!("others");
    others.1["spec"]["driver"] = json!("other.example.com");
    let objects = [
        (Resource::Class, class),
        slice("n1", gpus(&["gpu-0", "gpu-1", "gpu-2", "gpu-3"])),
        slice("n2", gpus(&["gpu-0"])),
        others,
        claim("theirs", json!({}), allocated_on("n1", "gpu-0")),
    ];
    let mut cluster = cluster(&["n1", "n2"], &objects);
    let own = json!({"cpu": "8", "memory": "16Gi", "pods": "110", "example.com/gpu": "10"});
    let with_own = node("n3", json!({}), json!({}), own);
    cluster.nodes.push(Arc::new(with_own));
    let strategy = json!({
        "type": "MostAllocated", "resources": [{"name": "example.com/gpu", "weight": 1}],
    });
    cluster.profile = scoring_by("NodeResourcesFit", &json!({"scoringStrategy": strategy}));
    let spec = requests(json!({"example.com/gpu": "1"}));
    let the_pod = full_pod("default", "pod", json!({}), spec, json!({}));
    let cycle = Cycle::new(&the_pod, &cluster).unwrap();
    let nodes: Vec<_> = cluster.nodes.iter().map(|node| &**node).collect();
    // The second of four devices, the only one, and one of the node's own ten.
    assert_eq!(scores(&cycle, &nodes), [50, 100, 10]);
}

#[test]
fn a_node_that_has_the_resource_itself_serves_it_itself() {
    let class = (
        Resource::Class,
        json!({"metadata": {"name": "gpu"}, "spec": {"extendedResourceName": "example.com/gpu"}}),
    );
    let mut cluster = cluster(&[], &[class]);
    let allocatable = json!({"cpu": "8", "memory": "16Gi", "pods": "110", "example.com/gpu": "1"});
    cluster.nodes = vec![Arc::new(crate::support::node(
        "n1",
        json!({}),
        json!({}),
        allocatable,
    ))];
    let one = full_pod(
        "default",
        "pod",
        json!({}),
        requests(json!({"example.com/gpu": "1"})),
        json!({}),
    );
    assert_eq!(filter(&one, &cluster, "n1"), (false, vec![]));
    let cycle = Cycle::new(&one, &cluster).unwrap();
    let placement = cycle
        .devices()
        .unwrap()
        .reserve(cluster.node("n1").unwrap())
        .unwrap();
    assert!(placement.extended.is_none());
    let two = full_pod(
        "default",
        "pod",
        json!({}),
        requests(json!({"example.com/gpu": "2"})),
        json!({}),
    );
    assert_eq!(
        filter(&two, &cluster, "n1"),
        (true, vec!["Insufficient example.com/gpu".to_owned()])
    );
}

fn resident_kib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

/// What the scheduler keeps of ResourceSlices: 100 nodes with 1,000 devices each, of
/// four attributes and one capacity.
#[test]
fn slices_are_kept_compactly() {
    const NODES: usize = 100;
    const DEVICES: usize = 1000;
    let encoded: Vec<_> = (0..NODES)
        .map(|node| {
            let devices: Value = (0..DEVICES)
                .map(|device| {
                    json!({
                        "name": format!("gpu-{device}"),
                        "attributes": {
                            "model": {"string": "a100"},
                            "uuid": {"string": format!("GPU-{node:04}-{device:08}")},
                            "index": {"int": device},
                            "driverVersion": {"version": "1.2.3"},
                        },
                        "capacity": {"memory": {"value": "40Gi"}},
                    })
                })
                .collect();
            object(&slice(&format!("node-{node}"), devices).1)
        })
        .collect();
    let before = resident_kib();
    let slices: Vec<Slice> = encoded.iter().map(|o| Slice::decode(o).unwrap()).collect();
    let used = resident_kib().saturating_sub(before);
    let per_thousand = used * 1024 / NODES;
    println!("{per_thousand} bytes per 1,000 devices");
    assert_eq!(slices.len(), NODES);
    assert!(
        per_thousand < 1_000_000,
        "{per_thousand} bytes per 1,000 devices"
    );
}
