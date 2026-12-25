use serde_json::json;

use super::*;

fn pod(value: Value) -> Pod {
    serde_json::from_value(value).unwrap()
}

#[test]
fn a_pod_is_updated_when_its_hash_or_generation_label_matches() {
    let hash = "55555";
    let both = json!({"pod-template-generation": "12345", "controller-revision-hash": hash});
    let no_hash = json!({"pod-template-generation": "12345"});
    let cases = [
        (
            "generation and hash match",
            Some(12345),
            both.clone(),
            hash,
            true,
        ),
        (
            "generation matches, hash does not",
            Some(12345),
            both.clone(),
            "55555123",
            true,
        ),
        (
            "generation matches, no hash label",
            Some(12345),
            no_hash.clone(),
            hash,
            true,
        ),
        (
            "generation matches, no hash label, no hash",
            Some(12345),
            no_hash,
            "",
            true,
        ),
        (
            "generation matches, hash label, no hash",
            Some(12345),
            both.clone(),
            "",
            true,
        ),
        (
            "generation does not match, hash does",
            Some(12350),
            both.clone(),
            hash,
            true,
        ),
        (
            "neither matches",
            Some(12350),
            both.clone(),
            "55555123",
            false,
        ),
        (
            "no generation, hash matches",
            None,
            both.clone(),
            hash,
            true,
        ),
        (
            "no generation, hash does not match",
            None,
            both,
            "55555123",
            false,
        ),
        ("empty labels, no hash", Some(12345), json!({}), "", false),
        ("empty labels", Some(12345), json!({}), hash, false),
        ("no labels", Some(12345), Value::Null, hash, false),
    ];
    for (name, generation, labels, hash, want) in cases {
        let pod = pod(json!({"metadata": {"name": "pod1", "labels": labels}}));
        assert_eq!(is_pod_updated(&pod, hash, generation), want, "{name}");
    }
}

#[test]
fn the_pod_template_carries_revision_labels_and_daemon_tolerations() {
    let empty = json!({});
    let template = pod_template(&empty, Some(1), "");
    assert_eq!(
        template["metadata"]["labels"],
        json!({"pod-template-generation": "1"})
    );
    let template = pod_template(&empty, Some(2), "3242341807");
    assert_eq!(
        template["metadata"]["labels"],
        json!({"pod-template-generation": "2", "controller-revision-hash": "3242341807"})
    );

    let source = json!({
        "metadata": {"labels": {"app": "agent"}},
        "spec": {"containers": [{"name": "c", "image": "i"}], "futureField": 1},
    });
    let template = pod_template(&source, None, "abc");
    assert_eq!(
        template,
        json!({
            "metadata": {"labels": {"app": "agent", "controller-revision-hash": "abc"}},
            "spec": {
                "containers": [{"name": "c", "image": "i"}],
                "futureField": 1,
                "tolerations": [
                    {"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute"},
                    {"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute"},
                    {"key": "node.kubernetes.io/disk-pressure", "operator": "Exists", "effect": "NoSchedule"},
                    {"key": "node.kubernetes.io/memory-pressure", "operator": "Exists", "effect": "NoSchedule"},
                    {"key": "node.kubernetes.io/pid-pressure", "operator": "Exists", "effect": "NoSchedule"},
                    {"key": "node.kubernetes.io/unschedulable", "operator": "Exists", "effect": "NoSchedule"},
                ],
            },
        })
    );
}

#[test]
fn daemon_tolerations_join_the_template_s_own() {
    let own =
        json!({"key": "dedicated", "operator": "Equal", "value": "gpu", "effect": "NoSchedule"});
    let limited = json!({
        "key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute",
        "tolerationSeconds": 300,
    });
    let present = json!({
        "key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute",
    });
    // Says something else than the daemon toleration for the same taint, so both stay.
    let other_operator = json!({
        "key": "node.kubernetes.io/disk-pressure", "operator": "Equal", "effect": "NoSchedule",
    });
    let source = json!({"spec": {
        "hostNetwork": true,
        "tolerations": [own, limited, present, other_operator],
    }});
    let template = pod_template(&source, None, "");
    assert_eq!(
        template["spec"]["tolerations"],
        json!([
            own,
            {"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute"},
            present,
            other_operator,
            {"key": "node.kubernetes.io/disk-pressure", "operator": "Exists", "effect": "NoSchedule"},
            {"key": "node.kubernetes.io/memory-pressure", "operator": "Exists", "effect": "NoSchedule"},
            {"key": "node.kubernetes.io/pid-pressure", "operator": "Exists", "effect": "NoSchedule"},
            {"key": "node.kubernetes.io/unschedulable", "operator": "Exists", "effect": "NoSchedule"},
            {"key": "node.kubernetes.io/network-unavailable", "operator": "Exists", "effect": "NoSchedule"},
        ])
    );
}

fn pinned(node: &str) -> Value {
    json!([{"matchFields": [{"key": "metadata.name", "operator": "In", "values": [node]}]}])
}

#[test]
fn pinning_replaces_the_required_node_affinity_and_keeps_the_rest() {
    let preferred = json!([{
        "weight": 1,
        "preference": {"matchExpressions": [{"key": "hostname", "operator": "In", "values": ["host_1"]}]},
    }]);
    let required = |terms: Value| json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": terms}}});
    let cases = [
        ("no affinity", json!({}), required(pinned("host_1"))),
        (
            "null affinity",
            json!({"affinity": null}),
            required(pinned("host_1")),
        ),
        (
            "no node affinity",
            json!({"affinity": {"podAntiAffinity": {"x": 1}}}),
            json!({
                "podAntiAffinity": {"x": 1},
                "nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": pinned("host_1")}},
            }),
        ),
        (
            "only preferred terms",
            json!({"affinity": {"nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": preferred}}}),
            json!({"nodeAffinity": {
                "preferredDuringSchedulingIgnoredDuringExecution": preferred,
                "requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": pinned("host_1")},
            }}),
        ),
        (
            "required matchExpressions",
            json!({"affinity": required(json!([
                {"matchExpressions": [{"key": "not-host-label", "operator": "In", "values": ["label_value_1", "label_value_2"]}]},
            ]))}),
            required(pinned("host_1")),
        ),
        (
            "required matchFields on another node",
            json!({"affinity": required(pinned("host_2"))}),
            required(pinned("host_1")),
        ),
        (
            "required matchFields with other operator and several terms",
            json!({"affinity": required(json!([
                {"matchFields": [{"key": "metadata.name", "operator": "NotIn", "values": ["host_1"]}]},
                {"matchExpressions": [{"key": "hostname", "operator": "Exists"}]},
            ]))}),
            required(pinned("host_1")),
        ),
        (
            "empty required selector",
            json!({"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {}}}}),
            required(pinned("host_1")),
        ),
    ];
    for (name, mut spec, want) in cases {
        pin_to_node(&mut spec, "host_1");
        assert_eq!(spec["affinity"], want, "{name}");
    }
}

#[test]
fn the_target_node_is_the_bound_or_the_pinned_one() {
    let affinity = |values: Value| {
        json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
            {"matchFields": [{"key": "metadata.name", "operator": "In", "values": values}]},
        ]}}})
    };
    let cases = [
        ("bound", json!({"nodeName": "node-1"}), Some("node-1")),
        (
            "bound wins over pinned",
            json!({"nodeName": "node-1", "affinity": affinity(json!(["node-2"]))}),
            Some("node-1"),
        ),
        (
            "pinned",
            json!({"affinity": affinity(json!(["node-1"]))}),
            Some("node-1"),
        ),
        (
            "pinned to two nodes",
            json!({"affinity": affinity(json!(["node-1", "node-2"]))}),
            None,
        ),
        ("neither", json!({}), None),
        (
            "no terms",
            json!({"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": []}}}}),
            None,
        ),
        (
            "only label terms",
            json!({"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
                {"matchExpressions": [{"key": "metadata.name", "operator": "In", "values": ["node-1"]}]},
            ]}}}}),
            None,
        ),
    ];
    for (name, spec, want) in cases {
        let pod = pod(json!({"metadata": {"name": "pod1", "namespace": "default"}, "spec": spec}));
        assert_eq!(target_node_name(&pod), want, "{name}");
    }
    let mut spec = json!({"containers": []});
    pin_to_node(&mut spec, "node-9");
    assert_eq!(
        target_node_name(&pod(json!({"spec": spec}))),
        Some("node-9")
    );
}

fn node(labels: &[(&str, &str)], taints: Value) -> Node {
    Node {
        name: "node".into(),
        labels: labels.iter().copied().collect(),
        taints: serde_json::from_value(taints).unwrap(),
    }
}

fn wrap(key: &str, value: Value) -> Value {
    Value::Object(std::iter::once((key.to_owned(), value)).collect())
}

fn required(terms: Value) -> Value {
    let selector = wrap("nodeSelectorTerms", terms);
    wrap(
        "nodeAffinity",
        wrap("requiredDuringSchedulingIgnoredDuringExecution", selector),
    )
}

/// The placement of a template as written, without the daemon tolerations.
#[test]
fn node_should_run_daemon_pod_with_the_template_s_own_tolerations() {
    let gpu_no_schedule = json!({"key": "dedicated", "value": "gpu", "effect": "NoSchedule"});
    let gpu_no_execute = json!({"key": "dedicated", "value": "gpu", "effect": "NoExecute"});
    let tier_no_execute = json!({"key": "tier", "value": "5", "effect": "NoExecute"});
    let tier_gt_3 = json!({"key": "tier", "operator": "Gt", "value": "3"});
    let not_ready = json!({"key": "node.kubernetes.io/not-ready", "effect": "NoExecute"});
    let pool = |value: &'static str| -> Vec<(&'static str, &'static str)> { vec![("pool", value)] };
    let cases = [
        ("no constraints", json!({}), vec![], json!([]), (true, true)),
        (
            "node name matches",
            json!({"nodeName": "node"}),
            vec![],
            json!([]),
            (true, true),
        ),
        (
            "node name does not match",
            json!({"nodeName": "other-node"}),
            vec![],
            json!([]),
            (false, false),
        ),
        (
            "node selector matches",
            json!({"nodeSelector": {"pool": "a"}}),
            pool("a"),
            json!([]),
            (true, true),
        ),
        (
            "node selector does not match",
            json!({"nodeSelector": {"pool": "a"}}),
            pool("b"),
            json!([]),
            (false, false),
        ),
        (
            "affinity matchExpressions match",
            json!({"affinity": required(json!([{"matchExpressions": [
                {"key": "pool", "operator": "In", "values": ["a", "b"]},
            ]}]))}),
            pool("b"),
            json!([]),
            (true, true),
        ),
        (
            "affinity matchExpressions do not match",
            json!({"affinity": required(json!([{"matchExpressions": [
                {"key": "pool", "operator": "NotIn", "values": ["a"]},
            ]}]))}),
            pool("a"),
            json!([]),
            (false, false),
        ),
        (
            "affinity matchFields on node name match",
            json!({"affinity": required(pinned("node"))}),
            vec![],
            json!([]),
            (true, true),
        ),
        (
            "affinity matchFields on node name do not match",
            json!({"affinity": required(pinned("other-node"))}),
            vec![],
            json!([]),
            (false, false),
        ),
        (
            "node selector and affinity both have to match",
            json!({
                "nodeSelector": {"pool": "a"},
                "affinity": required(json!([{"matchExpressions": [{"key": "zone", "operator": "Exists"}]}])),
            }),
            pool("a"),
            json!([]),
            (false, false),
        ),
        (
            "untolerated NoSchedule taint keeps running pods",
            json!({}),
            vec![],
            json!([gpu_no_schedule]),
            (false, true),
        ),
        (
            "untolerated NoExecute taint evicts running pods",
            json!({}),
            vec![],
            json!([gpu_no_execute]),
            (false, false),
        ),
        (
            "tolerated NoExecute taint",
            json!({"tolerations": [{"key": "dedicated", "operator": "Exists"}]}),
            vec![],
            json!([gpu_no_execute]),
            (true, true),
        ),
        (
            "untolerated NoSchedule taint with tolerated NoExecute taint keeps running pods",
            json!({"tolerations": [{"key": "dedicated", "operator": "Exists", "effect": "NoExecute"}]}),
            vec![],
            json!([gpu_no_schedule, gpu_no_execute]),
            (false, true),
        ),
        (
            "PreferNoSchedule taint is ignored",
            json!({}),
            vec![],
            json!([{"key": "dedicated", "value": "gpu", "effect": "PreferNoSchedule"}]),
            (true, true),
        ),
        (
            "not-ready taint without the daemon tolerations",
            json!({}),
            vec![],
            json!([not_ready]),
            (false, false),
        ),
        (
            "not-ready taint with its toleration",
            json!({"tolerations": [
                {"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute"},
            ]}),
            vec![],
            json!([not_ready]),
            (true, true),
        ),
        (
            "Gt toleration tolerates nothing",
            json!({"tolerations": [tier_gt_3]}),
            vec![],
            json!([tier_no_execute]),
            (false, false),
        ),
        (
            "Gt toleration does not keep running pods",
            json!({"tolerations": [tier_gt_3]}),
            vec![],
            json!([gpu_no_schedule, tier_no_execute]),
            (false, false),
        ),
    ];
    for (name, spec, labels, taints, want) in cases {
        let placement = Placement::of(&json!({"spec": spec})).unwrap();
        assert_eq!(
            placement.node_should_run(&node(&labels, taints)),
            want,
            "{name}"
        );
    }
}

/// The placement of the template daemon pods are created from.
#[test]
fn node_should_run_daemon_pod() {
    let type_in = |value: &str| {
        json!({"affinity": required(json!([{"matchExpressions": [
            {"key": "type", "operator": "In", "values": [value]},
        ]}]))})
    };
    let node_labels = vec![("type", "production")];
    let taint = |key: &str, effect: &str| json!({"key": key, "effect": effect});
    let cases = [
        ("should run", json!({}), json!([]), (true, true)),
        (
            "resource requests are the scheduler's business",
            json!({"containers": [{"name": "c", "resources": {"requests": {"memory": "200M", "cpu": "200m"}}}]}),
            json!([]),
            (true, true),
        ),
        (
            "host ports are the scheduler's business",
            json!({"containers": [{"name": "c", "ports": [{"hostPort": 666}]}]}),
            json!([]),
            (true, true),
        ),
        (
            "other node name",
            json!({"nodeName": "other-node"}),
            json!([]),
            (false, false),
        ),
        (
            "node selector does not match",
            json!({"nodeSelector": {"type": "test"}}),
            json!([]),
            (false, false),
        ),
        (
            "node selector matches",
            json!({"nodeSelector": {"type": "production"}}),
            json!([]),
            (true, true),
        ),
        (
            "node affinity does not match",
            type_in("test"),
            json!([]),
            (false, false),
        ),
        (
            "node affinity matches",
            type_in("production"),
            json!([]),
            (true, true),
        ),
        (
            "unschedulable node",
            json!({}),
            json!([taint("node.kubernetes.io/unschedulable", "NoSchedule")]),
            (true, true),
        ),
        (
            "node in trouble",
            json!({}),
            json!([
                taint("node.kubernetes.io/not-ready", "NoExecute"),
                taint("node.kubernetes.io/unreachable", "NoExecute"),
                taint("node.kubernetes.io/disk-pressure", "NoSchedule"),
                taint("node.kubernetes.io/memory-pressure", "NoSchedule"),
                taint("node.kubernetes.io/pid-pressure", "NoSchedule"),
            ]),
            (true, true),
        ),
        (
            "not-ready node that does not schedule",
            json!({}),
            json!([taint("node.kubernetes.io/not-ready", "NoSchedule")]),
            (false, true),
        ),
        (
            "network unavailable, pod network",
            json!({}),
            json!([taint(
                "node.kubernetes.io/network-unavailable",
                "NoSchedule"
            )]),
            (false, true),
        ),
        (
            "network unavailable, host network",
            json!({"hostNetwork": true}),
            json!([taint(
                "node.kubernetes.io/network-unavailable",
                "NoSchedule"
            )]),
            (true, true),
        ),
        (
            "foreign NoExecute taint",
            json!({}),
            json!([taint("dedicated", "NoExecute")]),
            (false, false),
        ),
    ];
    for (name, spec, taints, want) in cases {
        let template = pod_template(&json!({"spec": spec}), None, "hash");
        let placement = Placement::of(&template).unwrap();
        assert_eq!(
            placement.node_should_run(&node(&node_labels, taints)),
            want,
            "{name}"
        );
    }
}

#[test]
fn a_node_is_read_without_its_status() {
    let object = |value: Value| Object::from_bytes(value.to_string().into()).unwrap();
    let bare = Node::of(&object(json!({"metadata": {"name": "n1"}}))).unwrap();
    assert_eq!(bare.name, "n1");
    assert!(bare.taints.is_empty() && bare.labels.is_empty());
    let tainted = Node::of(&object(json!({
        "metadata": {"name": "n2", "labels": {"a": "b"}},
        "spec": {"unschedulable": true, "taints": [{"key": "k", "effect": "NoSchedule"}]},
    })))
    .unwrap();
    assert_eq!(tainted.labels.get("a"), Some("b"));
    assert_eq!(tainted.taints[0].key, "k");
}
