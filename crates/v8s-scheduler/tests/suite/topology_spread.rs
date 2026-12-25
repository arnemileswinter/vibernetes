use serde_json::{Value, json};
use v8s_scheduler::model::NodeInfo;
use v8s_scheduler::plugins::topology_spread::{
    REASON, REASON_MISSING_LABEL, ScoreState, normalize_scores,
};

use crate::support::{filter, node, plain_node, pod, reasons, snapshot, with_pods};

fn constraint(max_skew: i32, key: &str, extra: Value) -> Value {
    let mut constraint = json!({
        "maxSkew": max_skew,
        "topologyKey": key,
        "whenUnsatisfiable": "DoNotSchedule",
        "labelSelector": {"matchLabels": {"foo": "bar"}},
    });
    for (name, value) in extra.as_object().unwrap() {
        constraint[name] = value.clone();
    }
    constraint
}

fn spreading(constraints: Value) -> v8s_scheduler::model::Pod {
    pod(
        "p",
        json!({"foo": "bar"}),
        json!({"topologySpreadConstraints": constraints}),
    )
}

fn zoned(name: &str, zone: &str, matching_pods: usize) -> NodeInfo {
    let pods: Vec<_> = (0..matching_pods)
        .map(|i| pod(&format!("{name}-{i}"), json!({"foo": "bar"}), json!({})))
        .collect();
    let pods: Vec<&v8s_scheduler::model::Pod> = pods.iter().collect();
    with_pods(plain_node(name, json!({"zone": zone, "node": name})), &pods)
}

#[test]
fn hard_constraints_bound_the_skew() {
    // Zone 1 holds 2 + 1 matching pods, zone 2 holds 1.
    let cluster = snapshot(vec![
        zoned("a", "zone1", 2),
        zoned("b", "zone1", 1),
        zoned("x", "zone2", 1),
    ]);
    let by_zone = spreading(json!([constraint(1, "zone", json!({}))]));
    assert_eq!(
        reasons(filter(&by_zone, &cluster, "a")),
        (false, vec![REASON.to_owned()])
    );
    assert_eq!(reasons(filter(&by_zone, &cluster, "b")).1, [REASON]);
    assert!(filter(&by_zone, &cluster, "x").is_ok());

    let loose = spreading(json!([constraint(3, "zone", json!({}))]));
    assert!(filter(&loose, &cluster, "a").is_ok());

    // By node: a=2, b=1, x=1; only the two emptier nodes keep the skew at one.
    let by_node = spreading(json!([constraint(1, "node", json!({}))]));
    assert!(filter(&by_node, &cluster, "a").is_err());
    assert!(filter(&by_node, &cluster, "b").is_ok());
    assert!(filter(&by_node, &cluster, "x").is_ok());

    let both = spreading(json!([
        constraint(1, "zone", json!({})),
        constraint(1, "node", json!({}))
    ]));
    assert!(filter(&both, &cluster, "b").is_err());
    assert!(filter(&both, &cluster, "x").is_ok());
}

#[test]
fn an_only_node_takes_every_replica_and_an_empty_one_the_next() {
    let next = spreading(json!([constraint(1, "node", json!({}))]));
    let alone = snapshot(vec![zoned("a", "zone1", 2)]);
    assert!(filter(&next, &alone, "a").is_ok());

    let joined = snapshot(vec![zoned("a", "zone1", 1), zoned("b", "zone1", 0)]);
    assert!(filter(&next, &joined, "a").is_err());
    assert!(filter(&next, &joined, "b").is_ok());
}

#[test]
fn a_pod_its_own_selector_misses_does_not_count_itself() {
    let cluster = snapshot(vec![zoned("a", "zone1", 1), zoned("x", "zone2", 0)]);
    let outsider = pod(
        "p",
        json!({"foo": "other"}),
        json!({"topologySpreadConstraints": [constraint(1, "zone", json!({}))]}),
    );
    assert!(filter(&outsider, &cluster, "a").is_ok());
}

#[test]
fn nodes_without_the_label_are_out() {
    let cluster = snapshot(vec![zoned("a", "zone1", 0), plain_node("bare", json!({}))]);
    let by_zone = spreading(json!([constraint(1, "zone", json!({}))]));
    assert_eq!(
        reasons(filter(&by_zone, &cluster, "bare")),
        (true, vec![REASON_MISSING_LABEL.to_owned()])
    );
    assert!(filter(&by_zone, &cluster, "a").is_ok());
}

#[test]
fn pods_of_other_namespaces_and_terminating_pods_do_not_count() {
    let foreign = crate::support::pod_in("other", "f", json!({"foo": "bar"}), json!({}));
    let leaving = v8s_scheduler::model::Pod::decode(&crate::support::object(&json!({
        "metadata": {
            "name": "l", "namespace": "default", "uid": "l", "labels": {"foo": "bar"},
            "deletionTimestamp": "2026-01-01T00:00:00Z",
        },
        "spec": {"nodeName": "a"},
    })))
    .unwrap();
    let cluster = snapshot(vec![
        with_pods(
            plain_node("a", json!({"zone": "zone1"})),
            &[&foreign, &leaving],
        ),
        plain_node("x", json!({"zone": "zone2"})),
    ]);
    let by_zone = spreading(json!([constraint(1, "zone", json!({}))]));
    assert!(filter(&by_zone, &cluster, "a").is_ok());
}

#[test]
fn min_domains_counts_missing_domains_as_empty() {
    let cluster = snapshot(vec![zoned("a", "zone1", 1), zoned("x", "zone2", 1)]);
    let two_suffice = spreading(json!([constraint(1, "zone", json!({"minDomains": 2}))]));
    assert!(filter(&two_suffice, &cluster, "a").is_ok());
    let wants_three = spreading(json!([constraint(1, "zone", json!({"minDomains": 3}))]));
    assert!(filter(&wants_three, &cluster, "a").is_err());
}

#[test]
fn node_inclusion_policies_decide_which_nodes_count() {
    let tainted = with_pods(
        node(
            "t",
            json!({"zone": "zone2"}),
            json!({"taints": [{"key": "k", "effect": "NoSchedule"}]}),
            json!({"pods": "10"}),
        ),
        &[],
    );
    let cluster = snapshot(vec![zoned("a", "zone1", 1), tainted]);
    // The tainted, empty zone counts by default, so zone1 would be one too many ahead.
    let by_zone = spreading(json!([constraint(1, "zone", json!({}))]));
    assert!(filter(&by_zone, &cluster, "a").is_err());
    let honoring_taints = spreading(json!([constraint(
        1,
        "zone",
        json!({"nodeTaintsPolicy": "Honor"})
    )]));
    assert!(filter(&honoring_taints, &cluster, "a").is_ok());

    // A zone the pod's node selector excludes does not count, unless told to ignore that.
    let cluster = snapshot(vec![
        with_pods(
            plain_node("a", json!({"zone": "zone1", "pool": "x"})),
            &[&pod("e", json!({"foo": "bar"}), json!({}))],
        ),
        plain_node("b", json!({"zone": "zone2"})),
    ]);
    let pinned = |extra: Value| {
        pod(
            "p",
            json!({"foo": "bar"}),
            json!({"nodeSelector": {"pool": "x"}, "topologySpreadConstraints": [constraint(1, "zone", extra)]}),
        )
    };
    assert!(filter(&pinned(json!({})), &cluster, "a").is_ok());
    assert!(
        filter(
            &pinned(json!({"nodeAffinityPolicy": "Ignore"})),
            &cluster,
            "a"
        )
        .is_err()
    );
}

#[test]
fn match_label_keys_narrow_the_selector_to_the_pods_own_revision() {
    let old = pod("old", json!({"foo": "bar", "rev": "1"}), json!({}));
    let cluster = snapshot(vec![
        with_pods(plain_node("a", json!({"zone": "zone1"})), &[&old, &old]),
        plain_node("x", json!({"zone": "zone2"})),
    ]);
    let new = pod(
        "p",
        json!({"foo": "bar", "rev": "2"}),
        json!({"topologySpreadConstraints": [constraint(1, "zone", json!({"matchLabelKeys": ["rev"]}))]}),
    );
    assert!(filter(&new, &cluster, "a").is_ok());
}

#[test]
fn soft_constraints_prefer_the_emptier_domain() {
    let cluster = snapshot(vec![
        zoned("a", "zone1", 2),
        zoned("b", "zone1", 0),
        zoned("x", "zone2", 0),
    ]);
    let soft = pod(
        "p",
        json!({"foo": "bar"}),
        json!({"topologySpreadConstraints": [{
            "maxSkew": 1, "topologyKey": "zone", "whenUnsatisfiable": "ScheduleAnyway",
            "labelSelector": {"matchLabels": {"foo": "bar"}},
        }]}),
    );
    let feasible: Vec<&NodeInfo> = cluster.nodes.iter().map(|n| &**n).collect();
    let state = ScoreState::new(&soft, &cluster, &feasible).unwrap();
    let raw: Vec<Option<i64>> = feasible.iter().map(|n| state.score(n)).collect();
    let scores = normalize_scores(&raw);
    assert_eq!(scores[0], scores[1], "nodes of one zone score alike");
    assert!(scores[2] > scores[0]);
    assert_eq!(scores[2], 100);

    assert!(ScoreState::new(&pod("q", json!({}), json!({})), &cluster, &feasible).is_none());
}
