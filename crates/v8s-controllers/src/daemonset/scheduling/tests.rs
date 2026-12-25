use serde_json::{Value, json};

use super::*;

fn labels(pairs: &[(&str, &str)]) -> StringMap {
    pairs.iter().copied().collect()
}

fn wrap(key: &str, value: Value) -> Value {
    Value::Object(std::iter::once((key.to_owned(), value)).collect())
}

fn selector(terms: Value) -> NodeSelector {
    serde_json::from_value(wrap("nodeSelectorTerms", terms)).unwrap()
}

fn expressions(requirements: Value) -> Value {
    wrap("matchExpressions", requirements)
}

type Filter = fn(&Taint) -> bool;
type TaintCase = (&'static str, Vec<Toleration>, Vec<Taint>, Filter, bool);

fn name_in(names: &[&str]) -> Value {
    json!({"key": "metadata.name", "operator": "In", "values": names})
}

fn requirement(key: &str, operator: &str, values: &[&str]) -> Value {
    if values.is_empty() {
        json!({"key": key, "operator": operator})
    } else {
        json!({"key": key, "operator": operator, "values": values})
    }
}

#[test]
fn node_selector_terms_match_fields_and_labels() {
    let both = json!([{
        "matchExpressions": [requirement("label_1", "In", &["label_1_val"])],
        "matchFields": [name_in(&["host_1"])],
    }]);
    let cases = [
        (
            "malformed terms match nothing",
            json!([
                {"matchFields": [name_in(&["host_1", "host_2"])]},
                {"matchExpressions": [requirement("invalid key", "In", &["label_value"])]},
            ]),
            labels(&[]),
            false,
        ),
        (
            "a well-formed term next to malformed ones still matches",
            json!([
                {"matchFields": [name_in(&["host_1", "host_2"])]},
                {"matchFields": [name_in(&["host_1"])]},
            ]),
            labels(&[]),
            true,
        ),
        (
            "node matches field selector, but not labels",
            both.clone(),
            labels(&[]),
            false,
        ),
        (
            "node matches field selector and label selector",
            both,
            labels(&[("label_1", "label_1_val")]),
            true,
        ),
        (
            "second term matches",
            json!([
                expressions(json!([requirement("label_1", "In", &["label_1_val"])])),
                {"matchFields": [name_in(&["host_1"])]},
            ]),
            labels(&[]),
            true,
        ),
    ];
    for (name, terms, node_labels, want) in cases {
        let affinity = RequiredNodeAffinity::new(None, Some(&selector(terms)));
        assert_eq!(affinity.matches("host_1", &node_labels), want, "{name}");
    }
}

#[test]
fn field_requirements_compare_the_node_name() {
    let not_in = json!([{"matchFields": [
        {"key": "metadata.name", "operator": "NotIn", "values": ["host_1"]},
    ]}]);
    let affinity = RequiredNodeAffinity::new(None, Some(&selector(not_in)));
    assert!(!affinity.matches("host_1", &labels(&[])));
    assert!(affinity.matches("host_2", &labels(&[])));

    let unknown_operator = json!([{"matchFields": [
        {"key": "metadata.name", "operator": "Exists"},
    ]}]);
    let affinity = RequiredNodeAffinity::new(None, Some(&selector(unknown_operator)));
    assert!(!affinity.matches("host_1", &labels(&[])));

    let other_field = json!([{"matchFields": [
        {"key": "metadata.uid", "operator": "In", "values": ["host_1"]},
    ]}]);
    let affinity = RequiredNodeAffinity::new(None, Some(&selector(other_field)));
    assert!(!affinity.matches("host_1", &labels(&[])));
}

#[test]
fn pod_matches_node_selector_and_affinity_terms() {
    struct Case {
        name: &'static str,
        node_selector: &'static [(&'static str, &'static str)],
        terms: Option<Value>,
        labels: &'static [(&'static str, &'static str)],
        node_name: &'static str,
        want: bool,
    }
    let case = |name, node_selector, terms, labels, node_name, want| Case {
        name,
        node_selector,
        terms,
        labels,
        node_name,
        want,
    };
    let foo_bar: &[(&str, &str)] = &[("foo", "bar")];
    let cases = [
        case("no selector", &[], None, &[], "", true),
        case("missing labels", foo_bar, None, &[], "", false),
        case("same labels", foo_bar, None, foo_bar, "", true),
        case(
            "node labels are superset",
            foo_bar,
            None,
            &[("foo", "bar"), ("baz", "blah")],
            "",
            true,
        ),
        case(
            "node labels are subset",
            &[("foo", "bar"), ("baz", "blah")],
            None,
            foo_bar,
            "",
            false,
        ),
        case(
            "In operator that matches the node",
            &[],
            Some(json!([expressions(json!([requirement(
                "foo",
                "In",
                &["bar", "value2"]
            )]))])),
            foo_bar,
            "",
            true,
        ),
        case(
            "Gt operator that matches the node",
            &[],
            Some(json!([expressions(json!([requirement(
                "kernel-version",
                "Gt",
                &["0204"]
            )]))])),
            &[("kernel-version", "0206")],
            "",
            true,
        ),
        case(
            "Lt operator that does not match the node",
            &[],
            Some(json!([expressions(json!([requirement(
                "kernel-version",
                "Lt",
                &["0204"]
            )]))])),
            &[("kernel-version", "0206")],
            "",
            false,
        ),
        case(
            "NotIn operator that matches the node",
            &[],
            Some(json!([expressions(json!([requirement(
                "mem-type",
                "NotIn",
                &["DDR", "DDR2"]
            )]))])),
            &[("mem-type", "DDR3")],
            "",
            true,
        ),
        case(
            "Exists operator that matches the node",
            &[],
            Some(json!([expressions(json!([requirement(
                "GPU",
                "Exists",
                &[]
            )]))])),
            &[("GPU", "NVIDIA-GRID-K1")],
            "",
            true,
        ),
        case(
            "DoesNotExist operator that does not match the node",
            &[],
            Some(json!([expressions(json!([requirement(
                "GPU",
                "DoesNotExist",
                &[]
            )]))])),
            &[("GPU", "NVIDIA-GRID-K1")],
            "",
            false,
        ),
        case(
            "affinity that does not match the node's labels",
            &[],
            Some(json!([expressions(json!([requirement(
                "foo",
                "In",
                &["value1", "value2"]
            )]))])),
            foo_bar,
            "",
            false,
        ),
        case(
            "no terms match no node",
            &[],
            Some(json!([])),
            foo_bar,
            "",
            false,
        ),
        case(
            "an empty term matches no node",
            &[],
            Some(json!([{}])),
            foo_bar,
            "",
            false,
        ),
        case(
            "empty matchExpressions match no node",
            &[],
            Some(json!([{"matchExpressions": []}])),
            foo_bar,
            "",
            false,
        ),
        case(
            "multiple matchExpressions ANDed that match",
            &[],
            Some(json!([expressions(json!([
                requirement("GPU", "Exists", &[]),
                requirement("GPU", "NotIn", &["AMD", "INTER"]),
            ]))])),
            &[("GPU", "NVIDIA-GRID-K1")],
            "",
            true,
        ),
        case(
            "multiple matchExpressions ANDed that do not match",
            &[],
            Some(json!([expressions(json!([
                requirement("GPU", "Exists", &[]),
                requirement("GPU", "In", &["AMD", "INTER"]),
            ]))])),
            &[("GPU", "NVIDIA-GRID-K1")],
            "",
            false,
        ),
        case(
            "multiple terms ORed",
            &[],
            Some(json!([
                expressions(json!([requirement("foo", "In", &["bar", "value2"])])),
                expressions(json!([requirement("diffkey", "In", &["wrong", "value2"])])),
            ])),
            foo_bar,
            "",
            true,
        ),
        case(
            "affinity and node selector both satisfied",
            foo_bar,
            Some(json!([expressions(json!([requirement(
                "foo",
                "Exists",
                &[]
            )]))])),
            foo_bar,
            "",
            true,
        ),
        case(
            "affinity satisfied but node selector not",
            foo_bar,
            Some(json!([expressions(json!([requirement(
                "foo",
                "Exists",
                &[]
            )]))])),
            &[("foo", "barrrrrr")],
            "",
            false,
        ),
        case(
            "an invalid value in a term",
            &[],
            Some(json!([expressions(json!([requirement(
                "foo",
                "NotIn",
                &["invalid value: ___@#$%^"]
            )]))])),
            foo_bar,
            "",
            false,
        ),
        case(
            "an unknown operator in a term",
            &[],
            Some(json!([expressions(json!([requirement(
                "foo",
                "Like",
                &["bar"]
            )]))])),
            foo_bar,
            "",
            false,
        ),
        case(
            "matchFields In that matches the node",
            &[],
            Some(json!([{"matchFields": [name_in(&["node_1"])]}])),
            &[],
            "node_1",
            true,
        ),
        case(
            "matchFields In that does not match the node",
            &[],
            Some(json!([{"matchFields": [name_in(&["node_1"])]}])),
            &[],
            "node_2",
            false,
        ),
        case(
            "two terms: matchFields does not match, matchExpressions does",
            &[],
            Some(json!([
                {"matchFields": [name_in(&["node_1"])]},
                expressions(json!([requirement("foo", "In", &["bar"])])),
            ])),
            foo_bar,
            "node_2",
            true,
        ),
        case(
            "one term: matchFields does not match, matchExpressions does",
            &[],
            Some(json!([{
                "matchFields": [name_in(&["node_1"])],
                "matchExpressions": [requirement("foo", "In", &["bar"])],
            }])),
            foo_bar,
            "node_2",
            false,
        ),
        case(
            "one term: matchFields and matchExpressions match",
            &[],
            Some(json!([{
                "matchFields": [name_in(&["node_1"])],
                "matchExpressions": [requirement("foo", "In", &["bar"])],
            }])),
            foo_bar,
            "node_1",
            true,
        ),
        case(
            "two terms: neither matches",
            &[],
            Some(json!([
                {"matchFields": [name_in(&["node_1"])]},
                expressions(json!([requirement("foo", "In", &["not-match-to-bar"])])),
            ])),
            foo_bar,
            "node_2",
            false,
        ),
    ];
    for case in cases {
        let node_selector: BTreeMap<String, String> = case
            .node_selector
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let required = case.terms.map(selector);
        let affinity = RequiredNodeAffinity::new(Some(&node_selector), required.as_ref());
        assert_eq!(
            affinity.matches(case.node_name, &labels(case.labels)),
            case.want,
            "{}",
            case.name
        );
    }
}

fn toleration(key: &str, operator: &str, value: &str, effect: &str) -> Toleration {
    serde_json::from_value(json!({
        "key": key, "operator": operator, "value": value, "effect": effect,
    }))
    .unwrap()
}

fn taint(key: &str, value: &str, effect: &str) -> Taint {
    serde_json::from_value(json!({"key": key, "value": value, "effect": effect})).unwrap()
}

#[test]
fn a_toleration_tolerates_by_effect_key_and_operator() {
    let cases = [
        (
            "exists, same effect",
            toleration("foo", "Exists", "", "NoSchedule"),
            true,
        ),
        (
            "exists, other effect",
            toleration("foo", "Exists", "", "NoExecute"),
            false,
        ),
        (
            "exists, any effect",
            toleration("foo", "Exists", "", ""),
            true,
        ),
        ("exists, any key", toleration("", "Exists", "", ""), true),
        (
            "exists, other key",
            toleration("bar", "Exists", "", "NoSchedule"),
            false,
        ),
        (
            "equal, same value",
            toleration("foo", "Equal", "v", "NoSchedule"),
            true,
        ),
        (
            "no operator means equal",
            toleration("foo", "", "v", "NoSchedule"),
            true,
        ),
        (
            "equal, other value",
            toleration("foo", "Equal", "w", "NoSchedule"),
            false,
        ),
        (
            "unknown operator",
            toleration("foo", "Like", "v", "NoSchedule"),
            false,
        ),
        (
            "Gt is off",
            toleration("foo", "Gt", "0", "NoSchedule"),
            false,
        ),
        (
            "Lt is off",
            toleration("foo", "Lt", "9", "NoSchedule"),
            false,
        ),
    ];
    let taint = taint("foo", "v", "NoSchedule");
    for (name, toleration, want) in cases {
        assert_eq!(tolerates(&toleration, &taint), want, "{name}");
    }
}

#[test]
fn untolerated_taints_are_found_among_those_the_filter_picks() {
    let all: Filter = |_| true;
    let none: Filter = |_| false;
    let no_execute: Filter = |taint| taint.effect == "NoExecute";
    let foo = toleration("foo", "Exists", "", "NoSchedule");
    let cases: [TaintCase; 8] = [
        (
            "empty tolerations tolerate empty taints",
            vec![],
            vec![],
            all,
            true,
        ),
        (
            "tolerations tolerate empty taints",
            vec![foo.clone()],
            vec![],
            all,
            true,
        ),
        (
            "tolerations match all taints",
            vec![foo.clone()],
            vec![taint("foo", "", "NoSchedule")],
            all,
            true,
        ),
        (
            "no taint passes the filter",
            vec![foo.clone()],
            vec![taint("bar", "", "NoSchedule")],
            none,
            true,
        ),
        (
            "tolerations do not match the taints",
            vec![foo],
            vec![taint("bar", "", "NoSchedule")],
            all,
            false,
        ),
        (
            "only filtered taints need a toleration",
            vec![toleration("foo", "Exists", "", "NoExecute")],
            vec![
                taint("foo", "", "NoExecute"),
                taint("bar", "", "NoSchedule"),
            ],
            no_execute,
            true,
        ),
        (
            "Gt tolerates nothing while its feature is off",
            vec![toleration(
                "node.kubernetes.io/sla",
                "Gt",
                "750",
                "NoSchedule",
            )],
            vec![taint("node.kubernetes.io/sla", "950", "NoSchedule")],
            all,
            false,
        ),
        (
            "Lt tolerates nothing while its feature is off",
            vec![toleration(
                "node.kubernetes.io/sla",
                "Lt",
                "800",
                "NoSchedule",
            )],
            vec![taint("node.kubernetes.io/sla", "750", "NoSchedule")],
            all,
            false,
        ),
    ];
    for (name, tolerations, taints, filter, tolerated) in cases {
        let found = find_untolerated_taint(&taints, &tolerations, filter);
        assert_eq!(found.is_none(), tolerated, "{name}");
    }
}
