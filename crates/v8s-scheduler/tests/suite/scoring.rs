use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::json;
use v8s_scheduler::framework::{Cycle, Decision, Rng, feasible_nodes, place, scores};
use v8s_scheduler::model::{NodeInfo, Pod};
use v8s_scheduler::plugins::image_locality;

use crate::support::{node, object, plain_node, pod, requests, snapshot, with_pods};

fn placed(pod: &Pod, cluster: &v8s_scheduler::model::Snapshot, seed: u64) -> String {
    match place(pod, cluster, &mut Rng::new(seed)) {
        Decision::Node(node) => node.name().to_owned(),
        Decision::Unschedulable(no_fit) => panic!("{}", no_fit.error),
    }
}

#[test]
fn the_emptier_node_wins() {
    let load = pod(
        "load",
        json!({}),
        requests(json!({"cpu": "6", "memory": "12Gi"})),
    );
    let cluster = snapshot(vec![
        with_pods(plain_node("busy", json!({})), &[&load]),
        plain_node("idle", json!({})),
    ]);
    let wanted = pod(
        "p",
        json!({}),
        requests(json!({"cpu": "1", "memory": "2Gi"})),
    );
    for seed in 0..8 {
        assert_eq!(placed(&wanted, &cluster, seed), "idle");
    }
}

#[test]
fn ties_are_broken_by_the_seed_alone() {
    let cluster = snapshot(
        (0..6)
            .map(|i| plain_node(&format!("n{i}"), json!({})))
            .collect(),
    );
    let wanted = pod("p", json!({}), requests(json!({"cpu": "1"})));
    let chosen: BTreeSet<String> = (0..64)
        .map(|seed| placed(&wanted, &cluster, seed))
        .collect();
    assert!(chosen.len() > 1, "different seeds spread over equal nodes");
    for seed in 0..8 {
        assert_eq!(
            placed(&wanted, &cluster, seed),
            placed(&wanted, &cluster, seed)
        );
    }
}

#[test]
fn soft_taints_outweigh_free_resources() {
    let load = pod("load", json!({}), requests(json!({"cpu": "2"})));
    let cluster = snapshot(vec![
        with_pods(plain_node("clean", json!({})), &[&load]),
        node(
            "soft-tainted",
            json!({}),
            json!({"taints": [{"key": "k", "effect": "PreferNoSchedule"}]}),
            json!({"cpu": "8", "memory": "16Gi", "pods": "110"}),
        ),
    ]);
    assert_eq!(
        placed(
            &pod("p", json!({}), requests(json!({"cpu": "1"}))),
            &cluster,
            3
        ),
        "clean"
    );
}

#[test]
fn preferred_node_affinity_steers() {
    let cluster = snapshot(vec![
        plain_node("a", json!({})),
        plain_node("b", json!({"disk": "ssd"})),
    ]);
    let wanted = pod(
        "p",
        json!({}),
        json!({"affinity": {"nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
            {"weight": 1, "preference": {"matchExpressions": [{"key": "disk", "operator": "In", "values": ["ssd"]}]}},
        ]}}}),
    );
    for seed in 0..8 {
        assert_eq!(placed(&wanted, &cluster, seed), "b");
    }
}

#[test]
fn replicas_of_one_controller_spread_over_nodes_by_default() {
    let replica = |name: &str| {
        pod(
            name,
            json!({"app": "web"}),
            requests(json!({"cpu": "100m"})),
        )
    };
    let first = replica("web-1");
    let cluster = snapshot(vec![
        with_pods(
            plain_node("a", json!({"kubernetes.io/hostname": "a"})),
            &[&first],
        ),
        plain_node("b", json!({"kubernetes.io/hostname": "b"})),
    ]);
    let mut second = replica("web-2");
    second.default_spread_selector = Some(v8s_api::selector::labels::Selector::from_set([(
        "app", "web",
    )]));
    for seed in 0..8 {
        assert_eq!(placed(&second, &cluster, seed), "b");
    }
}

#[test]
fn image_locality_scores_by_size_and_spread() {
    let with_image = |name: &str, images: serde_json::Value| {
        NodeInfo::decode(&object(&json!({
            "metadata": {"name": name},
            "status": {"allocatable": {"pods": "10"}, "images": images},
        })))
        .unwrap()
    };
    let mb = 1024 * 1024;
    let cluster = snapshot(vec![
        with_image(
            "a",
            json!([{"names": ["registry:5000/app:v1", "registry:5000/app@sha256:abc"], "sizeBytes": 500 * mb}]),
        ),
        with_image(
            "b",
            json!([{"names": ["other:latest"], "sizeBytes": 900 * mb}]),
        ),
    ]);
    let wanted = pod(
        "p",
        json!({}),
        json!({"containers": [{"name": "c", "image": "registry:5000/app:v1"}]}),
    );
    // One of two nodes has the 500 MB image: it counts as 250 MB between 23 MB and 1000 MB.
    assert_eq!(
        image_locality::score(&wanted, &cluster.nodes[0], &cluster),
        100 * (250 - 23) / (1000 - 23)
    );
    assert_eq!(
        image_locality::score(&wanted, &cluster.nodes[1], &cluster),
        0
    );

    // An image without a tag means latest; a registry port is not a tag.
    let untagged = pod(
        "q",
        json!({}),
        json!({"containers": [{"name": "c", "image": "other"}]}),
    );
    assert!(image_locality::score(&untagged, &cluster.nodes[1], &cluster) > 0);
    assert_eq!(
        &*pod(
            "r",
            json!({}),
            json!({"containers": [{"name": "c", "image": "registry:5000/app"}]})
        )
        .images[0],
        "registry:5000/app:latest"
    );
}

#[test]
fn a_nominated_node_is_taken_when_it_still_fits() {
    let cluster = snapshot(vec![plain_node("a", json!({})), plain_node("b", json!({}))]);
    let nominated = crate::support::full_pod(
        "default",
        "p",
        json!({}),
        requests(json!({"cpu": "1"})),
        json!({"nominatedNodeName": "b"}),
    );
    for seed in 0..8 {
        assert_eq!(placed(&nominated, &cluster, seed), "b");
    }
}

#[test]
fn room_nominated_to_a_more_important_pod_is_taken() {
    let waiting = pod(
        "waiting",
        json!({}),
        json!({
            "priority": 100,
            "containers": [{"name": "c", "resources": {"requests": {"cpu": "3"}}}],
        }),
    );
    let mut cluster = snapshot(vec![node(
        "a",
        json!({}),
        json!({}),
        json!({"cpu": "4", "pods": "10"}),
    )]);
    cluster
        .nominated
        .insert("a".into(), vec![Arc::clone(&waiting.info)]);

    let lesser = pod("lesser", json!({}), requests(json!({"cpu": "2"})));
    let cycle = Cycle::new(&lesser, &cluster).unwrap();
    let error = feasible_nodes(&cycle).unwrap_err();
    assert_eq!(
        error.to_string(),
        "0/1 nodes are available: 1 Insufficient cpu."
    );

    let greater = pod(
        "greater",
        json!({}),
        json!({
            "priority": 200,
            "containers": [{"name": "c", "resources": {"requests": {"cpu": "2"}}}],
        }),
    );
    let cycle = Cycle::new(&greater, &cluster).unwrap();
    assert_eq!(feasible_nodes(&cycle).unwrap().len(), 1);

    // The nominated pod itself is not in its own way.
    let cycle = Cycle::new(&waiting, &cluster).unwrap();
    assert_eq!(feasible_nodes(&cycle).unwrap().len(), 1);
}

#[test]
fn scores_are_summed_per_feasible_node() {
    let cluster = snapshot(vec![plain_node("a", json!({})), plain_node("b", json!({}))]);
    let wanted = pod(
        "p",
        json!({}),
        requests(json!({"cpu": "4", "memory": "8Gi"})),
    );
    let feasible: Vec<&NodeInfo> = cluster.nodes.iter().map(|n| &**n).collect();
    // Taints 100 × 3, least allocated 50, balanced allocation 75 (as even as before), no
    // images.
    let cycle = Cycle::new(&wanted, &cluster).unwrap();
    assert_eq!(scores(&cycle, &feasible), [425, 425]);
}
