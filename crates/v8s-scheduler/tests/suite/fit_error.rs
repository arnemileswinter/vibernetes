use serde_json::json;
use v8s_scheduler::framework::{Cycle, Decision, FitError, Rng, feasible_nodes, place};
use v8s_scheduler::plugins::{Plugin, Rejection};
use v8s_scheduler::volumes::Resource;

use crate::support::{node, plain_node, pod, requests, snapshot, storage, with_pods};

fn rejection(reason: &'static str) -> Rejection {
    Rejection {
        plugin: Plugin::NodeResourcesFit,
        unresolvable: false,
        failed: false,
        reasons: vec![reason.into()],
    }
}

#[test]
fn message_counts_reasons_over_nodes() {
    let mut error = FitError {
        nodes: 3,
        ..FitError::default()
    };
    for name in ["1", "2", "3"] {
        error.rejections.insert(
            name.into(),
            rejection("Node(s) failed Filter plugin FalseFilter-1"),
        );
    }
    assert_eq!(
        error.to_string(),
        "0/3 nodes are available: 3 Node(s) failed Filter plugin FalseFilter-1."
    );

    error.post_filter = "Error running PostFilter plugin FailedPostFilter".to_owned();
    assert_eq!(
        error.to_string(),
        "0/3 nodes are available: 3 Node(s) failed Filter plugin FalseFilter-1. \
         Error running PostFilter plugin FailedPostFilter"
    );

    error.post_filter.clear();
    error.rejections.insert(
        "3".into(),
        rejection("Node failed Filter plugin FalseFilter-2"),
    );
    assert_eq!(
        error.to_string(),
        "0/3 nodes are available: 1 Node failed Filter plugin FalseFilter-2, \
         2 Node(s) failed Filter plugin FalseFilter-1."
    );
}

#[test]
fn message_of_a_pre_filter_rejection_and_of_absent_nodes() {
    let error = FitError {
        nodes: 3,
        pre_filter: Some(rejection("Node(s) failed PreFilter plugin FalsePreFilter")),
        ..FitError::default()
    };
    assert_eq!(
        error.to_string(),
        "0/3 nodes are available: Node(s) failed PreFilter plugin FalsePreFilter."
    );

    let mut error = FitError {
        nodes: 3,
        absent: Some(rejection("node(s) didn't satisfy plugin(s) [NodeAffinity]")),
        ..FitError::default()
    };
    error
        .rejections
        .insert("1".into(), rejection("Insufficient cpu"));
    assert_eq!(
        error.to_string(),
        "0/3 nodes are available: 1 Insufficient cpu, 2 node(s) didn't satisfy plugin(s) [NodeAffinity]."
    );

    assert_eq!(
        FitError::default().to_string(),
        "no nodes available to schedule pods"
    );
}

#[test]
fn one_node_can_have_several_reasons() {
    let existing = pod(
        "e",
        json!({}),
        requests(json!({"cpu": "1", "memory": "1Gi"})),
    );
    let cluster = snapshot(vec![
        with_pods(
            node(
                "a",
                json!({}),
                json!({}),
                json!({"cpu": "1", "memory": "1Gi", "pods": "10"}),
            ),
            &[&existing],
        ),
        node(
            "b",
            json!({}),
            json!({"taints": [{"key": "k", "effect": "NoSchedule"}]}),
            json!({"cpu": "4", "pods": "10"}),
        ),
        node(
            "c",
            json!({}),
            json!({"unschedulable": true}),
            json!({"cpu": "4", "pods": "10"}),
        ),
    ]);
    let wanted = pod(
        "p",
        json!({}),
        requests(json!({"cpu": "1", "memory": "1Gi"})),
    );
    let cycle = Cycle::new(&wanted, &cluster).unwrap();
    let error = feasible_nodes(&cycle).unwrap_err();
    assert_eq!(
        error.to_string(),
        "0/3 nodes are available: 1 Insufficient cpu, 1 Insufficient memory, \
         1 node(s) had untolerated taint(s), 1 node(s) were unschedulable."
    );
    assert_eq!(
        error.plugins().into_iter().collect::<Vec<_>>(),
        [
            Plugin::NodeResourcesFit,
            Plugin::NodeUnschedulable,
            Plugin::TaintToleration
        ]
    );
}

#[test]
fn pods_pinned_by_node_name_fields_look_at_those_nodes_only() {
    let cluster = snapshot(vec![
        node("a", json!({}), json!({}), json!({"cpu": "1", "pods": "10"})),
        plain_node("b", json!({})),
        plain_node("c", json!({})),
    ]);
    let pinned = pod(
        "p",
        json!({}),
        json!({
            "containers": [{"name": "c", "resources": {"requests": {"cpu": "2"}}}],
            "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
                {"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["a"]}]},
            ]}}},
        }),
    );
    let Decision::Unschedulable(no_fit) = place(&pinned, &cluster, &mut Rng::new(1)) else {
        panic!("the pod must not fit");
    };
    assert_eq!(
        no_fit.error.to_string(),
        "0/3 nodes are available: 1 Insufficient cpu, 2 node(s) didn't satisfy plugin(s) [NodeAffinity]."
    );
}

#[test]
fn claims_and_empty_clusters_reject_before_any_node() {
    let cluster = snapshot(vec![plain_node("a", json!({}))]);
    let mounting = pod(
        "p",
        json!({}),
        json!({"volumes": [
            {"name": "data", "persistentVolumeClaim": {"claimName": "claim"}},
            {"name": "scratch", "ephemeral": {"volumeClaimTemplate": {}}},
        ]}),
    );
    let claim = |name: &str, extra: serde_json::Value| {
        let mut claim = json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {
                "name": name,
                "namespace": "default",
                "uid": name,
                "annotations": {"pv.kubernetes.io/bind-completed": "yes"},
                "ownerReferences": [{
                    "apiVersion": "v1", "kind": "Pod", "name": "p", "uid": "default/p",
                    "controller": true,
                }],
            },
            "spec": {"volumeName": "pv"},
        });
        for (key, value) in extra.as_object().unwrap() {
            claim["metadata"][key] = value.clone();
        }
        (Resource::Claim, claim)
    };
    let volume = (
        Resource::Volume,
        json!({"apiVersion": "v1", "kind": "PersistentVolume", "metadata": {"name": "pv"}}),
    );
    let message = |objects: &[(Resource, serde_json::Value)]| {
        let mut cluster = cluster.clone();
        cluster.volumes = storage(objects);
        match place(&mounting, &cluster, &mut Rng::new(1)) {
            Decision::Node(_) => "fits".to_owned(),
            Decision::Unschedulable(no_fit) => no_fit.error.to_string(),
        }
    };
    let bound = json!({});
    let unbound = json!({"annotations": {}});
    assert_eq!(
        message(&[
            claim("claim", bound.clone()),
            claim("p-scratch", bound.clone()),
            volume.clone()
        ]),
        "fits"
    );
    assert_eq!(
        message(&[
            claim("claim", bound.clone()),
            claim("p-scratch", bound.clone())
        ]),
        "0/1 nodes are available: persistentvolume \"pv\" not found."
    );
    assert_eq!(
        message(&[claim("claim", bound.clone()), claim("p-scratch", unbound)]),
        "0/1 nodes are available: pod has unbound immediate PersistentVolumeClaims."
    );
    assert_eq!(
        message(&[claim("p-scratch", bound.clone())]),
        "0/1 nodes are available: persistentvolumeclaim \"claim\" not found."
    );
    assert_eq!(
        message(&[claim("claim", bound.clone())]),
        "0/1 nodes are available: waiting for ephemeral volume controller to create the persistentvolumeclaim \"p-scratch\"."
    );
    assert_eq!(
        message(&[
            claim("claim", bound.clone()),
            claim(
                "p-scratch",
                json!({"deletionTimestamp": "2026-01-01T00:00:00Z"})
            ),
        ]),
        "0/1 nodes are available: persistentvolumeclaim \"p-scratch\" is being deleted."
    );
    assert_eq!(
        message(&[
            claim("claim", bound.clone()),
            claim("p-scratch", json!({"ownerReferences": []}))
        ]),
        "0/1 nodes are available: PVC default/p-scratch was not created for pod default/p (pod is not owner)."
    );

    let empty = snapshot(vec![]);
    let lonely = pod("q", json!({}), json!({}));
    let Decision::Unschedulable(no_fit) = place(&lonely, &empty, &mut Rng::new(1)) else {
        panic!("there is no node");
    };
    assert_eq!(
        no_fit.error.to_string(),
        "no nodes available to schedule pods"
    );
}
