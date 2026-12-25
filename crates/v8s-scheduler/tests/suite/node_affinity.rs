use serde_json::{Value, json};
use v8s_scheduler::plugins::node_affinity::{
    REASON, REASON_CONFLICT, candidate_nodes, filter, normalize_scores, score,
};

use crate::support::{plain_node, pod};

fn required(terms: Value) -> Value {
    json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": terms}}})
}

fn expression(key: &str, operator: &str, values: &[&str]) -> Value {
    json!({"key": key, "operator": operator, "values": values})
}

#[test]
fn node_selector_and_required_terms() {
    let cases = [
        ("no selector", json!({}), json!({}), true),
        (
            "selector the node lacks",
            json!({"nodeSelector": {"foo": "bar"}}),
            json!({}),
            false,
        ),
        (
            "selector matches",
            json!({"nodeSelector": {"foo": "bar"}}),
            json!({"foo": "bar"}),
            true,
        ),
        (
            "selector matches among more labels",
            json!({"nodeSelector": {"foo": "bar"}}),
            json!({"foo": "bar", "baz": "blah"}),
            true,
        ),
        (
            "selector with a label the node lacks",
            json!({"nodeSelector": {"foo": "bar", "baz": "blah"}}),
            json!({"foo": "bar"}),
            false,
        ),
        (
            "In",
            json!({"affinity": required(json!([{"matchExpressions": [expression("foo", "In", &["bar", "value2"])]}]))}),
            json!({"foo": "bar"}),
            true,
        ),
        (
            "Gt",
            json!({"affinity": required(json!([{"matchExpressions": [expression("kernel-version", "Gt", &["0204"])]}]))}),
            json!({"kernel-version": "0206"}),
            true,
        ),
        (
            "Gt not satisfied",
            json!({"affinity": required(json!([{"matchExpressions": [expression("kernel-version", "Gt", &["0206"])]}]))}),
            json!({"kernel-version": "0206"}),
            false,
        ),
        (
            "Lt",
            json!({"affinity": required(json!([{"matchExpressions": [expression("gpu-count", "Lt", &["4"])]}]))}),
            json!({"gpu-count": "2"}),
            true,
        ),
        (
            "Gt on a label that is no number",
            json!({"affinity": required(json!([{"matchExpressions": [expression("gpu", "Gt", &["1"])]}]))}),
            json!({"gpu": "many"}),
            false,
        ),
        (
            "NotIn",
            json!({"affinity": required(json!([{"matchExpressions": [expression("mem-type", "NotIn", &["DDR", "DDR2"])]}]))}),
            json!({"mem-type": "DDR3"}),
            true,
        ),
        (
            "NotIn on a missing label",
            json!({"affinity": required(json!([{"matchExpressions": [expression("mem-type", "NotIn", &["DDR"])]}]))}),
            json!({}),
            true,
        ),
        (
            "Exists",
            json!({"affinity": required(json!([{"matchExpressions": [expression("GPU", "Exists", &[])]}]))}),
            json!({"GPU": "NVIDIA-GRID-K1"}),
            true,
        ),
        (
            "DoesNotExist on a present label",
            json!({"affinity": required(json!([{"matchExpressions": [expression("GPU", "DoesNotExist", &[])]}]))}),
            json!({"GPU": "NVIDIA-GRID-K1"}),
            false,
        ),
        (
            "value mismatch",
            json!({"affinity": required(json!([{"matchExpressions": [expression("foo", "In", &["value1", "value2"])]}]))}),
            json!({"foo": "bar"}),
            false,
        ),
        (
            "no terms match nothing",
            json!({"affinity": required(json!([]))}),
            json!({"foo": "bar"}),
            false,
        ),
        (
            "an empty term matches nothing",
            json!({"affinity": required(json!([{}]))}),
            json!({"foo": "bar"}),
            false,
        ),
        (
            "a term with no expressions matches nothing",
            json!({"affinity": required(json!([{"matchExpressions": []}]))}),
            json!({"foo": "bar"}),
            false,
        ),
        (
            "affinity without required terms",
            json!({"affinity": {"nodeAffinity": {}}}),
            json!({"foo": "bar"}),
            true,
        ),
        (
            "expressions of one term must all match",
            json!({"affinity": required(json!([{"matchExpressions": [
                expression("GPU", "Exists", &[]), expression("GPU", "NotIn", &["AMD", "INTER"]),
            ]}]))}),
            json!({"GPU": "NVIDIA-GRID-K1"}),
            true,
        ),
        (
            "one failing expression fails the term",
            json!({"affinity": required(json!([{"matchExpressions": [
                expression("GPU", "Exists", &[]), expression("GPU", "In", &["AMD", "INTER"]),
            ]}]))}),
            json!({"GPU": "NVIDIA-GRID-K1"}),
            false,
        ),
        (
            "terms are alternatives",
            json!({"affinity": required(json!([
                {"matchExpressions": [expression("foo", "In", &["bar", "value2"])]},
                {"matchExpressions": [expression("diffkey", "In", &["wrong", "value2"])]},
            ]))}),
            json!({"foo": "bar"}),
            true,
        ),
        (
            "selector and affinity must both match",
            json!({
                "nodeSelector": {"foo": "bar"},
                "affinity": required(json!([{"matchExpressions": [expression("foo", "Exists", &[])]}])),
            }),
            json!({"foo": "bar"}),
            true,
        ),
        (
            "selector fails although affinity matches",
            json!({
                "nodeSelector": {"foo": "bar"},
                "affinity": required(json!([{"matchExpressions": [expression("foo", "Exists", &[])]}])),
            }),
            json!({"foo": "barrrrrr"}),
            false,
        ),
        (
            "an invalid expression spoils its term",
            json!({"affinity": required(json!([{"matchExpressions": [expression("foo", "NotIn", &[])]}]))}),
            json!({"foo": "bar"}),
            false,
        ),
        (
            "field names this node",
            json!({"affinity": required(json!([{"matchFields": [expression("metadata.name", "In", &["node1"])]}]))}),
            json!({}),
            true,
        ),
        (
            "field names another node",
            json!({"affinity": required(json!([{"matchFields": [expression("metadata.name", "In", &["node2"])]}]))}),
            json!({}),
            false,
        ),
        (
            "field excludes this node",
            json!({"affinity": required(json!([{"matchFields": [expression("metadata.name", "NotIn", &["node1"])]}]))}),
            json!({}),
            false,
        ),
        (
            "field in one term, expression in another",
            json!({"affinity": required(json!([
                {"matchFields": [expression("metadata.name", "In", &["node2"])]},
                {"matchExpressions": [expression("foo", "In", &["bar"])]},
            ]))}),
            json!({"foo": "bar"}),
            true,
        ),
        (
            "field and expression in one term",
            json!({"affinity": required(json!([{
                "matchFields": [expression("metadata.name", "In", &["node2"])],
                "matchExpressions": [expression("foo", "In", &["bar"])],
            }]))}),
            json!({"foo": "bar"}),
            false,
        ),
        (
            "both of one term match",
            json!({"affinity": required(json!([{
                "matchFields": [expression("metadata.name", "In", &["node1"])],
                "matchExpressions": [expression("foo", "In", &["bar"])],
            }]))}),
            json!({"foo": "bar"}),
            true,
        ),
        (
            "a field other than the name is invalid",
            json!({"affinity": required(json!([{"matchFields": [expression("metadata.namespace", "In", &["x"])]}]))}),
            json!({}),
            false,
        ),
    ];
    for (name, spec, labels, fits) in cases {
        let result = filter(&pod("p", json!({}), spec), &plain_node("node1", labels));
        assert_eq!(result.is_ok(), fits, "{name}");
        if let Err(rejection) = result {
            assert!(rejection.unresolvable, "{name}");
            assert_eq!(rejection.reasons, [REASON], "{name}");
        }
    }
}

#[test]
fn terms_that_name_nodes_narrow_the_search() {
    let names = |terms: Value| {
        candidate_nodes(&pod("p", json!({}), json!({"affinity": required(terms)})))
            .map(|names| names.map(|n| n.iter().map(ToString::to_string).collect::<Vec<_>>()))
    };
    let field = |values: &[&str]| expression("metadata.name", "In", values);
    assert_eq!(
        names(json!([{"matchFields": [field(&["node1"])]}])).unwrap(),
        Some(vec!["node1".to_owned()])
    );
    assert_eq!(
        names(json!([{"matchFields": [field(&["node1"])]}, {"matchFields": [field(&["node2"])]}]))
            .unwrap(),
        Some(vec!["node1".to_owned(), "node2".to_owned()]),
    );
    assert_eq!(
        names(json!([{"matchFields": [field(&["node2"]), field(&["node2"])]}])).unwrap(),
        Some(vec!["node2".to_owned()]),
    );
    assert_eq!(
        names(json!([
            {"matchFields": [field(&["node1"])]},
            {"matchExpressions": [expression("foo", "In", &["bar"])]},
        ]))
        .unwrap(),
        None,
    );
    assert_eq!(
        names(json!([{"matchExpressions": [expression("foo", "In", &["bar"])]}])).unwrap(),
        None
    );
    let conflict =
        names(json!([{"matchFields": [field(&["node1"]), field(&["node2"])]}])).unwrap_err();
    assert!(conflict.unresolvable);
    assert_eq!(conflict.reasons, [REASON_CONFLICT]);
    assert_eq!(
        candidate_nodes(&pod("p", json!({}), json!({}))).unwrap(),
        None
    );
}

#[test]
fn preferred_terms_add_their_weights() {
    let preferring = pod(
        "p",
        json!({}),
        json!({"affinity": {"nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
            {"weight": 2, "preference": {"matchExpressions": [expression("foo", "In", &["bar"])]}},
            {"weight": 4, "preference": {"matchExpressions": [expression("key", "In", &["value"])]}},
            {"weight": 5, "preference": {"matchExpressions": [
                expression("foo", "In", &["bar"]),
                expression("key", "In", &["value"]),
                expression("az", "In", &["az1"]),
            ]}},
            {"weight": 7, "preference": {}},
        ]}}}),
    );
    let nodes = [
        plain_node("node1", json!({"foo": "bar"})),
        plain_node("node2", json!({"key": "value", "az": "az1"})),
        plain_node("node5", json!({"foo": "bar", "key": "value", "az": "az1"})),
        plain_node("node6", json!({})),
    ];
    let mut scores: Vec<i64> = nodes.iter().map(|n| score(&preferring, n)).collect();
    assert_eq!(scores, [2, 4, 11, 0]);
    normalize_scores(&mut scores);
    assert_eq!(scores, [18, 36, 100, 0]);
}
