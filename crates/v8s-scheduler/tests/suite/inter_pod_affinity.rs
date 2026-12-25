use serde_json::{Value, json};
use v8s_api::meta::StringMap;
use v8s_scheduler::model::{Pod, Snapshot};
use v8s_scheduler::plugins::inter_pod_affinity::{
    REASON_AFFINITY, REASON_ANTI_AFFINITY, REASON_EXISTING_ANTI_AFFINITY, ScoreState,
};

use crate::support::{filter, plain_node, pod, pod_in, reasons, snapshot, with_pods};

fn term(key: &str, operator: &str, values: &[&str], topology_key: &str) -> Value {
    json!({
        "labelSelector": {"matchExpressions": [{"key": key, "operator": operator, "values": values}]},
        "topologyKey": topology_key,
    })
}

fn affinity(terms: Value) -> Value {
    json!({"affinity": {"podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": terms}}})
}

fn anti_affinity(terms: Value) -> Value {
    json!({"affinity": {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": terms}}})
}

/// Name, incoming pod, pods on the node, and the expected rejection if any: whether it is
/// final and its reason.
type Case = (&'static str, Pod, Vec<Pod>, Option<(bool, &'static str)>);

fn one_node(existing: &[&Pod]) -> Snapshot {
    snapshot(vec![with_pods(
        plain_node("node1", json!({"region": "r1", "zone": "z11"})),
        existing,
    )])
}

#[test]
fn required_terms_on_a_single_node() {
    let security = json!({"service": "securityscan"});
    let cases: Vec<Case> = vec![
        ("no affinity", pod("p", json!({}), json!({})), vec![], None),
        (
            "affinity matched by In",
            pod(
                "p",
                json!({}),
                affinity(json!([term(
                    "service",
                    "In",
                    &["securityscan", "value2"],
                    "region"
                )])),
            ),
            vec![pod("e", security.clone(), json!({}))],
            None,
        ),
        (
            "affinity matched by NotIn",
            pod(
                "p",
                json!({}),
                affinity(json!([term(
                    "service",
                    "NotIn",
                    &["securityscan3", "value3"],
                    "region"
                )])),
            ),
            vec![pod("e", security.clone(), json!({}))],
            None,
        ),
        (
            "the existing pod is in another namespace",
            pod(
                "p",
                json!({}),
                affinity(json!([term("service", "In", &["securityscan"], "region")])),
            ),
            vec![pod_in("ns", "e", security.clone(), json!({}))],
            Some((true, REASON_AFFINITY)),
        ),
        (
            "the term names the other namespace",
            pod(
                "p",
                json!({}),
                affinity(json!([{
                    "labelSelector": {"matchLabels": {"service": "securityscan"}},
                    "namespaces": ["ns"],
                    "topologyKey": "region",
                }])),
            ),
            vec![pod_in("ns", "e", security.clone(), json!({}))],
            None,
        ),
        (
            "no pod matches the affinity",
            pod(
                "p",
                json!({}),
                affinity(json!([term(
                    "service",
                    "In",
                    &["antivirusscan", "value2"],
                    "region"
                )])),
            ),
            vec![pod("e", security.clone(), json!({}))],
            Some((true, REASON_AFFINITY)),
        ),
        (
            "every affinity term must match the same pod",
            pod(
                "p",
                json!({}),
                affinity(json!([
                    term("service", "Exists", &[], "region"),
                    term("wrongkey", "DoesNotExist", &[], "region"),
                    term("service", "In", &["WrongValue"], "region"),
                ])),
            ),
            vec![pod("e", security.clone(), json!({}))],
            Some((true, REASON_AFFINITY)),
        ),
        (
            "the node lacks the topology label",
            pod(
                "p",
                json!({}),
                affinity(json!([term("service", "In", &["securityscan"], "rack")])),
            ),
            vec![pod("e", security.clone(), json!({}))],
            Some((true, REASON_AFFINITY)),
        ),
        (
            "the first pod of a group may match itself",
            pod(
                "p",
                security.clone(),
                affinity(json!([term("service", "In", &["securityscan"], "region")])),
            ),
            vec![],
            None,
        ),
        (
            "a pod that matches nobody, not even itself",
            pod(
                "p",
                json!({"service": "other"}),
                affinity(json!([term("service", "In", &["securityscan"], "region")])),
            ),
            vec![],
            Some((true, REASON_AFFINITY)),
        ),
        (
            "anti-affinity against an existing pod",
            pod(
                "p",
                json!({}),
                anti_affinity(json!([term("service", "In", &["securityscan"], "zone")])),
            ),
            vec![pod("e", security.clone(), json!({}))],
            Some((false, REASON_ANTI_AFFINITY)),
        ),
        (
            "anti-affinity nobody matches",
            pod(
                "p",
                json!({}),
                anti_affinity(json!([term("service", "In", &["antivirusscan"], "zone")])),
            ),
            vec![pod("e", security.clone(), json!({}))],
            None,
        ),
        (
            "an existing pod's anti-affinity against the incoming pod",
            pod("p", security.clone(), json!({})),
            vec![pod(
                "e",
                json!({}),
                anti_affinity(json!([term("service", "In", &["securityscan"], "zone")])),
            )],
            Some((false, REASON_EXISTING_ANTI_AFFINITY)),
        ),
        (
            "an existing pod's anti-affinity that does not concern the incoming pod",
            pod("p", json!({"service": "other"}), json!({})),
            vec![pod(
                "e",
                json!({}),
                anti_affinity(json!([term("service", "In", &["securityscan"], "zone")])),
            )],
            None,
        ),
        (
            "affinity satisfied, anti-affinity violated",
            pod(
                "p",
                json!({}),
                json!({"affinity": {
                    "podAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [term("service", "In", &["securityscan"], "region")]},
                    "podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [term("service", "In", &["securityscan"], "zone")]},
                }}),
            ),
            vec![pod("e", security.clone(), json!({}))],
            Some((false, REASON_ANTI_AFFINITY)),
        ),
        (
            "a term without a selector matches nothing",
            pod(
                "p",
                json!({}),
                anti_affinity(json!([{"topologyKey": "zone"}])),
            ),
            vec![pod("e", security.clone(), json!({}))],
            None,
        ),
    ];
    for (name, incoming, existing, want) in cases {
        let existing: Vec<&Pod> = existing.iter().collect();
        let snapshot = one_node(&existing);
        let (unresolvable, got) = reasons(filter(&incoming, &snapshot, "node1"));
        match want {
            None => assert!(got.is_empty(), "{name}: {got:?}"),
            Some((want_unresolvable, reason)) => {
                assert_eq!(got, [reason], "{name}");
                assert_eq!(unresolvable, want_unresolvable, "{name}");
            }
        }
    }
}

#[test]
fn required_terms_reach_across_the_topology() {
    let existing = pod("e", json!({"foo": "bar"}), json!({}));
    let cluster = snapshot(vec![
        with_pods(
            plain_node("a", json!({"region": "r1", "zone": "z1", "hostname": "a"})),
            &[&existing],
        ),
        plain_node("b", json!({"region": "r1", "zone": "z2", "hostname": "b"})),
        plain_node("c", json!({"region": "r2", "zone": "z3", "hostname": "c"})),
        plain_node("d", json!({})),
    ]);
    let together = pod(
        "p",
        json!({}),
        affinity(json!([term("foo", "In", &["bar"], "region")])),
    );
    assert!(filter(&together, &cluster, "a").is_ok());
    assert!(filter(&together, &cluster, "b").is_ok());
    assert_eq!(
        reasons(filter(&together, &cluster, "c")).1,
        [REASON_AFFINITY]
    );
    assert_eq!(
        reasons(filter(&together, &cluster, "d")).1,
        [REASON_AFFINITY]
    );

    let apart = pod(
        "p",
        json!({}),
        anti_affinity(json!([term("foo", "In", &["bar"], "region")])),
    );
    assert_eq!(
        reasons(filter(&apart, &cluster, "a")).1,
        [REASON_ANTI_AFFINITY]
    );
    assert_eq!(
        reasons(filter(&apart, &cluster, "b")).1,
        [REASON_ANTI_AFFINITY]
    );
    assert!(filter(&apart, &cluster, "c").is_ok());
    assert!(
        filter(&apart, &cluster, "d").is_ok(),
        "a node outside the topology is unaffected"
    );

    let apart_by_host = pod(
        "p",
        json!({}),
        anti_affinity(json!([term("foo", "In", &["bar"], "hostname")])),
    );
    assert!(filter(&apart_by_host, &cluster, "a").is_err());
    assert!(filter(&apart_by_host, &cluster, "b").is_ok());
}

#[test]
fn existing_anti_affinity_reaches_across_the_topology() {
    let guarded = pod(
        "e",
        json!({}),
        anti_affinity(json!([term("foo", "In", &["bar"], "zone")])),
    );
    let cluster = snapshot(vec![
        with_pods(plain_node("a", json!({"zone": "z1"})), &[&guarded]),
        plain_node("b", json!({"zone": "z1"})),
        plain_node("c", json!({"zone": "z2"})),
    ]);
    let incoming = pod("p", json!({"foo": "bar"}), json!({}));
    assert_eq!(
        reasons(filter(&incoming, &cluster, "a")).1,
        [REASON_EXISTING_ANTI_AFFINITY]
    );
    assert_eq!(
        reasons(filter(&incoming, &cluster, "b")).1,
        [REASON_EXISTING_ANTI_AFFINITY]
    );
    assert!(filter(&incoming, &cluster, "c").is_ok());
}

#[test]
fn namespace_selectors_go_by_namespace_labels() {
    let existing = pod_in("team-a", "e", json!({"foo": "bar"}), json!({}));
    let mut cluster = snapshot(vec![with_pods(
        plain_node("a", json!({"zone": "z1"})),
        &[&existing],
    )]);
    cluster.namespace_labels.insert(
        "team-a".into(),
        [("team", "a")].into_iter().collect::<StringMap>(),
    );
    let apart_from = |team: &str| {
        pod(
            "p",
            json!({}),
            anti_affinity(json!([{
                "labelSelector": {"matchLabels": {"foo": "bar"}},
                "namespaceSelector": {"matchLabels": {"team": team}},
                "topologyKey": "zone",
            }])),
        )
    };
    assert!(filter(&apart_from("a"), &cluster, "a").is_err());
    assert!(filter(&apart_from("b"), &cluster, "a").is_ok());
    let every_namespace = pod(
        "p",
        json!({}),
        anti_affinity(json!([{
            "labelSelector": {"matchLabels": {"foo": "bar"}},
            "namespaceSelector": {},
            "topologyKey": "zone",
        }])),
    );
    assert!(filter(&every_namespace, &cluster, "a").is_err());
}

#[test]
fn preferences_score_topology_domains() {
    let weighted = |weight: i32, value: &str| json!({"weight": weight, "podAffinityTerm": term("security", "In", &[value], "region")});
    let s1 = pod("s1", json!({"security": "S1"}), json!({}));
    let s2 = pod("s2", json!({"security": "S2"}), json!({}));
    let cluster = snapshot(vec![
        with_pods(plain_node("a", json!({"region": "china"})), &[&s1]),
        with_pods(plain_node("b", json!({"region": "india"})), &[&s2]),
        plain_node("c", json!({"region": "china"})),
        plain_node("d", json!({"region": "nowhere"})),
    ]);
    let incoming = pod(
        "p",
        json!({}),
        json!({"affinity": {
            "podAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [weighted(5, "S1")]},
            "podAntiAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [weighted(3, "S2")]},
        }}),
    );
    let state = ScoreState::new(&incoming.info, &cluster).unwrap();
    let mut scores: Vec<i64> = cluster.nodes.iter().map(|n| state.score(n)).collect();
    assert_eq!(scores, [5, -3, 5, 0]);
    state.normalize_scores(&mut scores);
    assert_eq!(scores, [100, 0, 100, 37]);

    assert!(ScoreState::new(&pod("q", json!({}), json!({})).info, &cluster).is_none());
}

#[test]
fn existing_pods_attract_and_repel_too() {
    let wants_company = pod(
        "e1",
        json!({}),
        affinity(json!([term("app", "In", &["web"], "zone")])),
    );
    let dislikes = pod(
        "e2",
        json!({}),
        json!({"affinity": {"podAntiAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
            {"weight": 4, "podAffinityTerm": term("app", "In", &["web"], "zone")},
        ]}}}),
    );
    let cluster = snapshot(vec![
        with_pods(plain_node("a", json!({"zone": "z1"})), &[&wants_company]),
        with_pods(plain_node("b", json!({"zone": "z2"})), &[&dislikes]),
    ]);
    let incoming = pod("p", json!({"app": "web"}), json!({}));
    let state = ScoreState::new(&incoming.info, &cluster).unwrap();
    let scores: Vec<i64> = cluster.nodes.iter().map(|n| state.score(n)).collect();
    assert_eq!(scores, [1, -4]);
}
