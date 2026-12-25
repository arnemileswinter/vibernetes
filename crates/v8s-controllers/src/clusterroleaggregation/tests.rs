use serde_json::{Value, json};

use super::*;
use crate::framework::testing::Harness;

fn hammer() -> Vec<Value> {
    vec![
        json!({"verbs": ["hammer"], "resources": ["nails"]}),
        json!({"verbs": ["hammer"], "resources": ["wedges"]}),
    ]
}

fn chisel() -> Vec<Value> {
    vec![json!({"verbs": ["chisel"], "resources": ["mortises"]})]
}

fn saw() -> Vec<Value> {
    vec![json!({"verbs": ["saw"], "resources": ["boards"]})]
}

fn role(name: &str, foo: &str, rules: &[Value]) -> Value {
    json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
        "metadata": {"name": name, "labels": {"foo": foo}},
        "rules": rules,
    })
}

fn combined(selectors: &[&str], rules: &[Value]) -> Value {
    let selectors: Vec<Value> = selectors
        .iter()
        .map(|foo| json!({"matchLabels": {"foo": foo}}))
        .collect();
    json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
        "metadata": {"name": "combined"},
        "aggregationRule": {"clusterRoleSelectors": selectors},
        "rules": rules,
    })
}

async fn rules_of(h: &Harness, name: &str) -> Value {
    let role: Value = h.get(&CLUSTER_ROLES, "", name).await;
    role["rules"].clone()
}

#[test]
fn rules_are_the_same_whether_a_list_is_empty_or_missing() {
    let full = json!({"verbs": ["get"], "apiGroups": [""], "resources": ["pods"]});
    assert!(same_rule(&full, &full.clone()));
    assert!(same_rule(
        &json!({"verbs": ["get"], "resourceNames": [], "nonResourceURLs": null}),
        &json!({"verbs": ["get"]})
    ));
    assert!(!same_rule(
        &full,
        &json!({"verbs": ["get"], "apiGroups": [""]})
    ));
    assert!(!same_rule(
        &json!({"verbs": ["get", "list"]}),
        &json!({"verbs": ["list", "get"]})
    ));
    assert!(!same_rule(
        &json!({"verbs": ["get"]}),
        &json!({"verbs": ["get"], "futureField": "x"})
    ));
    assert!(same_rules(&[], &[]));
    assert!(!same_rules(&hammer(), &hammer()[..1]));
}

#[test]
fn rules_are_added_by_role_name_once_and_never_from_the_role_itself() {
    let mut rules = saw();
    add_rules(
        &mut rules,
        "combined",
        vec![
            ("hammer".into(), hammer()),
            ("combined".into(), vec![json!({"verbs": ["own"]})]),
            ("chisel".into(), chisel()),
            ("another-saw".into(), saw()),
        ],
    );
    let expected: Vec<Value> = [saw(), chisel(), hammer()].concat();
    assert_eq!(rules, expected);
}

#[tokio::test(start_paused = true)]
async fn sync_table() {
    struct Case {
        name: &'static str,
        roles: Vec<Value>,
        expected: Vec<Value>,
        writes: bool,
    }
    let cases = [
        Case {
            name: "remove dead rules",
            roles: vec![role("hammer", "bar", &hammer()), combined(&["bar"], &saw())],
            expected: hammer(),
            writes: true,
        },
        Case {
            name: "strip rules",
            roles: vec![
                role("hammer", "not-bar", &hammer()),
                combined(&["bar"], &hammer()),
            ],
            expected: vec![],
            writes: true,
        },
        Case {
            name: "select properly and put in order",
            roles: vec![
                role("hammer", "bar", &hammer()),
                role("chisel", "bar", &chisel()),
                role("saw", "not-bar", &saw()),
                combined(&["bar"], &[]),
            ],
            expected: [chisel(), hammer()].concat(),
            writes: true,
        },
        Case {
            name: "select properly with multiple selectors",
            roles: vec![
                role("hammer", "bar", &hammer()),
                role("chisel", "bar", &chisel()),
                role("saw", "not-bar", &saw()),
                combined(&["bar", "not-bar"], &[]),
            ],
            expected: [chisel(), hammer(), saw()].concat(),
            writes: true,
        },
        Case {
            name: "select properly remove duplicates",
            roles: vec![
                role("hammer", "bar", &hammer()),
                role("chisel", "bar", &chisel()),
                role("saw", "bar", &saw()),
                role("other-saw", "not-bar", &saw()),
                combined(&["bar", "not-bar"], &[]),
            ],
            expected: [chisel(), hammer(), saw()].concat(),
            writes: true,
        },
        Case {
            name: "no diff skip",
            roles: vec![
                role("hammer", "bar", &hammer()),
                combined(&["bar"], &hammer()),
            ],
            expected: hammer(),
            writes: false,
        },
    ];
    for case in cases {
        let mut h = Harness::new();
        for role in &case.roles {
            h.create(&CLUSTER_ROLES, "", role).await;
        }
        let revision = h.client.revision();
        h.start(ClusterRoleAggregationController::new(&h.ctx));
        h.settle().await;
        assert_eq!(
            rules_of(&h, "combined").await,
            Value::Array(case.expected),
            "{}",
            case.name
        );
        assert_eq!(
            h.client.revision() - revision,
            u64::from(case.writes),
            "{}",
            case.name
        );
        h.stop().await;
    }
}

#[tokio::test(start_paused = true)]
async fn aggregated_rules_follow_the_selected_roles() {
    let mut h = Harness::new();
    h.start(ClusterRoleAggregationController::new(&h.ctx));
    h.create(&CLUSTER_ROLES, "", &combined(&["bar"], &[])).await;
    h.settle().await;
    assert_eq!(rules_of(&h, "combined").await, json!([]));

    // A rule with a field unknown to this controller is carried over as it is.
    let future = json!({"verbs": ["plane"], "resources": ["boards"], "futureField": ["x"]});
    h.create(
        &CLUSTER_ROLES,
        "",
        &role("plane", "bar", std::slice::from_ref(&future)),
    )
    .await;
    h.create(&CLUSTER_ROLES, "", &role("hammer", "bar", &hammer()))
        .await;
    h.settle().await;
    let expected: Vec<Value> = [hammer(), vec![future]].concat();
    assert_eq!(rules_of(&h, "combined").await, Value::Array(expected));

    // Losing the label takes the rules away; so does deletion.
    h.patch(
        &CLUSTER_ROLES,
        "",
        "plane",
        &json!({"metadata": {"labels": {"foo": "not-bar"}}}),
    )
    .await;
    h.settle().await;
    assert_eq!(rules_of(&h, "combined").await, Value::Array(hammer()));
    h.delete(&CLUSTER_ROLES, "", "hammer").await;
    h.settle().await;
    assert_eq!(rules_of(&h, "combined").await, json!([]));

    // Rules written by hand into an aggregated role do not stay.
    h.patch(&CLUSTER_ROLES, "", "combined", &json!({"rules": saw()}))
        .await;
    h.settle().await;
    assert_eq!(rules_of(&h, "combined").await, json!([]));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_role_without_aggregation_rule_keeps_its_rules() {
    let mut h = Harness::new();
    h.start(ClusterRoleAggregationController::new(&h.ctx));
    h.create(&CLUSTER_ROLES, "", &role("hammer", "bar", &hammer()))
        .await;
    let revision = h.client.revision();
    h.settle().await;
    assert_eq!(h.client.revision(), revision);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_aggregation_rule_without_selectors_selects_nothing_and_an_empty_selector_everything() {
    let mut h = Harness::new();
    h.start(ClusterRoleAggregationController::new(&h.ctx));
    h.create(&CLUSTER_ROLES, "", &role("hammer", "bar", &hammer()))
        .await;
    let mut none = combined(&[], &saw());
    none["metadata"]["name"] = json!("none");
    h.create(&CLUSTER_ROLES, "", &none).await;
    let mut all = combined(&[], &[]);
    all["metadata"]["name"] = json!("all");
    all["aggregationRule"]["clusterRoleSelectors"] = json!([{}]);
    h.create(&CLUSTER_ROLES, "", &all).await;
    h.settle().await;
    assert_eq!(rules_of(&h, "none").await, json!([]));
    assert_eq!(rules_of(&h, "all").await, Value::Array(hammer()));
    h.stop().await;
}
