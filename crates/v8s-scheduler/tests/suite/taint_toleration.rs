use serde_json::{Value, json};
use v8s_scheduler::plugins::taint_toleration::{REASON, filter, normalize_scores, score};
use v8s_scheduler::plugins::{node_name, node_unschedulable};

use crate::support::{node, plain_node, pod};

fn tainted(name: &str, taints: Value) -> v8s_scheduler::model::NodeInfo {
    node(
        name,
        json!({}),
        json!({"taints": taints}),
        json!({"pods": "10"}),
    )
}

fn tolerating(tolerations: Value) -> v8s_scheduler::model::Pod {
    pod("p", json!({}), json!({"tolerations": tolerations}))
}

#[test]
fn taints_keep_intolerant_pods_off() {
    let dedicated = json!([{"key": "dedicated", "value": "user1", "effect": "NoSchedule"}]);
    let cases = [
        ("no tolerations", json!([]), dedicated.clone(), false),
        (
            "tolerated by equal value",
            json!([{"key": "dedicated", "value": "user1", "effect": "NoSchedule"}]),
            dedicated.clone(),
            true,
        ),
        (
            "other value",
            json!([{"key": "dedicated", "operator": "Equal", "value": "user2", "effect": "NoSchedule"}]),
            dedicated.clone(),
            false,
        ),
        (
            "exists",
            json!([{"key": "foo", "operator": "Exists", "effect": "NoSchedule"}]),
            json!([{"key": "foo", "value": "bar", "effect": "NoSchedule"}]),
            true,
        ),
        (
            "every taint tolerated",
            json!([
                {"key": "dedicated", "operator": "Equal", "value": "user2", "effect": "NoSchedule"},
                {"key": "foo", "operator": "Exists", "effect": "NoSchedule"},
            ]),
            json!([
                {"key": "dedicated", "value": "user2", "effect": "NoSchedule"},
                {"key": "foo", "value": "bar", "effect": "NoSchedule"},
            ]),
            true,
        ),
        (
            "toleration for another effect",
            json!([{"key": "foo", "operator": "Equal", "value": "bar", "effect": "PreferNoSchedule"}]),
            json!([{"key": "foo", "value": "bar", "effect": "NoSchedule"}]),
            false,
        ),
        (
            "toleration without effect covers all",
            json!([{"key": "foo", "operator": "Equal", "value": "bar"}]),
            json!([{"key": "foo", "value": "bar", "effect": "NoExecute"}]),
            true,
        ),
        (
            "empty key with exists tolerates everything",
            json!([{"operator": "Exists"}]),
            dedicated.clone(),
            true,
        ),
        (
            "soft taints do not filter",
            json!([]),
            json!([{"key": "dedicated", "value": "user1", "effect": "PreferNoSchedule"}]),
            true,
        ),
        (
            "no execute filters too",
            json!([]),
            json!([{"key": "dedicated", "value": "user1", "effect": "NoExecute"}]),
            false,
        ),
    ];
    for (name, tolerations, taints, fits) in cases {
        let result = filter(&tolerating(tolerations), &tainted("n", taints));
        assert_eq!(result.is_ok(), fits, "{name}");
        if let Err(rejection) = result {
            assert!(rejection.unresolvable, "{name}");
            assert_eq!(rejection.reasons, [REASON], "{name}");
        }
    }
}

#[test]
fn fewer_intolerable_soft_taints_score_higher() {
    let pod = tolerating(json!([
        {"key": "cpu-type", "operator": "Equal", "value": "arm64", "effect": "PreferNoSchedule"},
    ]));
    let nodes = [
        tainted("a", json!([])),
        tainted(
            "b",
            json!([{"key": "cpu-type", "value": "arm64", "effect": "PreferNoSchedule"}]),
        ),
        tainted(
            "c",
            json!([{"key": "disk-type", "value": "ssd", "effect": "PreferNoSchedule"}]),
        ),
        tainted(
            "d",
            json!([
                {"key": "disk-type", "value": "ssd", "effect": "PreferNoSchedule"},
                {"key": "zone", "value": "x", "effect": "PreferNoSchedule"},
            ]),
        ),
    ];
    let mut scores: Vec<i64> = nodes.iter().map(|n| score(&pod, n)).collect();
    assert_eq!(scores, [0, 0, 1, 2]);
    normalize_scores(&mut scores);
    assert_eq!(scores, [100, 100, 50, 0]);
}

#[test]
fn without_soft_taints_every_node_scores_full() {
    let mut scores = vec![0, 0];
    normalize_scores(&mut scores);
    assert_eq!(scores, [100, 100]);
}

#[test]
fn cordoned_nodes_take_only_pods_that_tolerate_it() {
    let cordoned = node("n", json!({}), json!({"unschedulable": true}), json!({}));
    let rejection = node_unschedulable::filter(&tolerating(json!([])), &cordoned).unwrap_err();
    assert!(rejection.unresolvable);
    assert_eq!(rejection.reasons, [node_unschedulable::REASON]);
    for toleration in [
        json!({"key": "node.kubernetes.io/unschedulable", "operator": "Exists", "effect": "NoSchedule"}),
        json!({"operator": "Exists"}),
    ] {
        assert!(node_unschedulable::filter(&tolerating(json!([toleration])), &cordoned).is_ok());
    }
    assert!(
        node_unschedulable::filter(&tolerating(json!([])), &plain_node("m", json!({}))).is_ok()
    );
}

#[test]
fn a_requested_node_name_admits_only_that_node() {
    let named = pod("p", json!({}), json!({"nodeName": "a"}));
    assert!(node_name::filter(&named, &plain_node("a", json!({}))).is_ok());
    let rejection = node_name::filter(&named, &plain_node("b", json!({}))).unwrap_err();
    assert!(rejection.unresolvable);
    assert_eq!(rejection.reasons, [node_name::REASON]);
    assert!(
        node_name::filter(&pod("q", json!({}), json!({})), &plain_node("b", json!({}))).is_ok()
    );
}
