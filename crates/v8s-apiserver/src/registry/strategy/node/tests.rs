use serde_json::{Value, json};

use super::super::fixture::{Fixture, causes};
use super::{validate_node, validate_node_update};

fn fields(errors: &v8s_api::status::field::ErrorList) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

fn node(spec: Value, status: Value) -> Value {
    let mut object = json!({"metadata": {"name": "abc"}});
    object["spec"] = spec;
    object["status"] = status;
    object
}

fn with_taints(taints: Value) -> Value {
    let mut object = node(json!({}), json!({}));
    object["spec"]["taints"] = taints;
    object
}

#[test]
fn accepts_valid_nodes() {
    let cases = [
        node(
            json!({}),
            json!({
                "addresses": [{"type": "ExternalIP", "address": "something"}],
                "capacity": {"cpu": "10", "memory": "10G", "my.org/gpu": "10"},
            }),
        ),
        with_taints(json!([
            {"key": "GPU", "value": "true", "effect": "NoSchedule"},
            {"key": "dedicated", "value": "special-user-1", "effect": "NoSchedule"},
            {"key": "dedicated", "value": "special-user-2", "effect": "NoExecute"},
        ])),
        json!({"metadata": {"name": "abc", "annotations": {
            "scheduler.alpha.kubernetes.io/preferAvoidPods": r#"{"preferAvoidPods": [{
                "podSignature": {"podController": {"apiVersion": "v1",
                    "kind": "ReplicationController", "name": "foo", "uid": "abcdef123456",
                    "controller": true}},
                "reason": "some reason", "message": "some message"}]}"#,
        }}}),
        node(json!({"podCIDRs": ["192.168.0.0/16"]}), json!({})),
    ];
    for case in cases {
        assert_eq!(
            fields(&validate_node(&case)),
            Vec::<String>::new(),
            "{case}"
        );
    }
}

#[test]
fn rejects_bad_taints() {
    let label_key = "name part must consist of alphanumeric characters, '-', '_' or '.', and \
        must start and end with an alphanumeric character (e.g. 'MyName',  or 'my.name',  or \
        '123-abc', regex used for validation is '([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]')";
    let cases = [
        (
            json!([{"key": "", "value": "special-user-1", "effect": "NoSchedule"}]),
            format!(
                "metadata.taints[0].key: Invalid value: \"\": name part must be non-empty; \
                 metadata.taints[0].key: Invalid value: \"\": {label_key}"
            ),
        ),
        (
            json!([{"key": "NoUppercaseOrSpecialCharsLike=Equals", "value": "special-user-1",
                    "effect": "NoSchedule"}]),
            format!(
                "metadata.taints[0].key: Invalid value: \
                 \"NoUppercaseOrSpecialCharsLike=Equals\": {label_key}"
            ),
        ),
        (
            json!([{"key": "dedicated", "value": "some\\bad\\value", "effect": "NoSchedule"}]),
            "metadata.taints[0].value: Invalid value: \"some\\\\bad\\\\value\": a valid label \
             must be an empty string or consist of alphanumeric characters, '-', '_' or '.', \
             and must start and end with an alphanumeric character (e.g. 'MyValue',  or \
             'my_value',  or '12345', regex used for validation is \
             '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')"
                .to_owned(),
        ),
        (
            json!([{"key": "dedicated", "value": "special-user-3", "effect": ""}]),
            "metadata.taints[0].effect: Required value".to_owned(),
        ),
        (
            json!([{"key": "dedicated", "value": "special-user-3",
                    "effect": "NoScheduleNoAdmit"}]),
            "metadata.taints[0].effect: Unsupported value: \"NoScheduleNoAdmit\": supported \
             values: \"NoSchedule\", \"PreferNoSchedule\", \"NoExecute\""
                .to_owned(),
        ),
        (
            json!([
                {"key": "dedicated", "value": "special-user-1", "effect": "NoSchedule"},
                {"key": "dedicated", "value": "special-user-2", "effect": "NoSchedule"},
            ]),
            "metadata.taints[1]: Duplicate value: {\"Key\":\"dedicated\",\
             \"Value\":\"special-user-2\",\"Effect\":\"NoSchedule\",\"TimeAdded\":null}: \
             taints must be unique by key and effect pair"
                .to_owned(),
        ),
    ];
    for (taints, expected) in cases {
        assert_eq!(
            fields(&validate_node(&with_taints(taints))).join("; "),
            expected
        );
    }
}

#[test]
fn rejects_bad_annotations() {
    let annotated = |key: &str, value: &str| json!({"metadata": {"name": "abc-123", "annotations": {key: value}}});
    let avoid = "scheduler.alpha.kubernetes.io/preferAvoidPods";
    let cases = [
        (
            annotated(
                avoid,
                r#"{"preferAvoidPods": [{"reason": "some reason", "message": "some message"}]}"#,
            ),
            "metadata.annotations.scheduler.alpha.kubernetes.io/preferAvoidPods[0].PodSignature: \
             Required value",
        ),
        (
            annotated(
                avoid,
                r#"{"preferAvoidPods": [{"podSignature": {"podController": {"apiVersion": "v1",
                    "kind": "ReplicationController", "name": "foo", "uid": "abcdef123456",
                    "controller": false}}}]}"#,
            ),
            "metadata.annotations.scheduler.alpha.kubernetes.io/preferAvoidPods[0].PodSignature.\
             PodController.Controller: Invalid value: false: must point to a controller",
        ),
        (
            annotated(
                "scheduler.alpha.kubernetes.io/taints",
                r#"[{"key": "a", "effect": "Never"}]"#,
            ),
            "metadata.annotations.scheduler.alpha.kubernetes.io/taints[0].effect: Unsupported \
             value: \"Never\": supported values: \"NoSchedule\", \"PreferNoSchedule\", \
             \"NoExecute\"",
        ),
    ];
    for (object, expected) in cases {
        assert_eq!(fields(&validate_node(&object)), [expected]);
    }
}

#[test]
fn pod_cidrs_are_one_per_family() {
    let valid: [&[&str]; 5] = [
        &[],
        &["192.168.0.0/16"],
        &["2000::/10"],
        &["2000::/10", "192.168.0.0/16"],
        &["192.168.0.0/16", "2000::/10"],
    ];
    for cidrs in valid {
        let errors = validate_node(&node(json!({"podCIDRs": cidrs}), json!({})));
        assert!(errors.is_empty(), "{cidrs:?}: {errors:?}");
    }
    let invalid: [&[&str]; 9] = [
        &["this-is-not-a-valid-cidr"],
        &["192.168.0.0"],
        &["192.168.000.000/16"],
        &["10.0.0.1/16", "10.0.0.1/16"],
        &["2000::/10", "2000::/10"],
        &["2000::/10", "3000::/10"],
        &["10.0.0.0/16", "10.1.0.0/16"],
        &["2000::/10", "10.0.0.0/16", "3000::/10"],
        &["10.0.0.0/16", "3000::/10", "10.1.0.0/16"],
    ];
    for cidrs in invalid {
        let errors = validate_node(&node(json!({"podCIDRs": cidrs}), json!({})));
        assert!(!errors.is_empty(), "{cidrs:?}");
    }
    assert_eq!(
        fields(&validate_node(&node(
            json!({"podCIDRs": ["10.0.0.0/16", "10.1.0.0/16"]}),
            json!({})
        ))),
        [
            "spec.podCIDRs: Invalid value: [\"10.0.0.0/16\",\"10.1.0.0/16\"]: may specify no more \
          than one CIDR for each IP family"
        ]
    );
}

#[test]
fn declared_features_are_sorted_names() {
    let check = |features: &[&str]| {
        fields(&validate_node(&node(
            json!({}),
            json!({"declaredFeatures": features}),
        )))
    };
    assert!(check(&[]).is_empty());
    assert!(check(&["AnotherFeature", "MyFeature", "MyFeature/SubFeature"]).is_empty());
    assert_eq!(
        check(&["MyFeature", "MyFeature"]),
        ["status.declaredFeatures[1]: Duplicate value: \"MyFeature\""]
    );
    assert_eq!(
        check(&["MyFeature", "AnotherFeature"]),
        [
            "status.declaredFeatures[1]: Invalid value: \"AnotherFeature\": list must be sorted \
          alphabetically"
        ]
    );
    assert_eq!(check(&["AnotherFeature", "invalid", "MyFeature"]).len(), 2);
    for name in [
        "myFeature",
        "Feature-name",
        "FeatureA/",
        "/Feature",
        "A//b",
        "A/1b",
    ] {
        let errors = check(&[name]);
        assert_eq!(errors.len(), 1, "{name}");
        assert!(errors[0].contains("invalid feature name"), "{errors:?}");
    }
    let long = "A".repeat(254);
    assert!(check(&[&long])[0].ends_with("must be no more than 253 characters"));
}

#[test]
fn resources_and_swap() {
    let errors = validate_node(&node(
        json!({}),
        json!({
            "capacity": {"cpu": "-1", "pods": "1.5"},
            "allocatable": {"memory": "-1Gi"},
            "nodeInfo": {"swap": {"capacity": 0}},
        }),
    ));
    assert_eq!(
        fields(&errors),
        [
            "status.capacity.cpu: Invalid value: \"-1\": must be greater than or equal to 0",
            "status.capacity.pods: Invalid value: \"1500m\": must be an integer",
            "status.allocatable.memory: Invalid value: \"-1Gi\": must be greater than or equal \
             to 0",
            "metadata.nodeSwapStatus.capacity: Invalid value: 0: must be greater than zero",
        ]
    );
}

#[test]
fn preemption_policy_keys() {
    let check = |keys: Vec<String>| {
        fields(&validate_node(&node(
            json!({"podPreemptionPolicy": {"disableResizePreemption": keys}}),
            json!({}),
        )))
    };
    assert!(check(vec!["a".into(), "example.com/b".into()]).is_empty());
    assert_eq!(
        check(vec!["a".into(), "b".into(), "a".into()]),
        ["spec.podPreemptionPolicy.disableResizePreemption[2]: Duplicate value: \"a\""]
    );
    assert_eq!(
        check((0..21).map(|i| format!("k{i}")).collect()),
        [
            "spec.podPreemptionPolicy.disableResizePreemption: Too many: 21: must have at most 20 \
          items"
        ]
    );
    assert_eq!(check(vec!["bad key".into()]).len(), 1);
}

#[test]
fn update_rules() {
    let old = |spec: Value| node(spec, json!({}));
    let cases = [
        (
            old(json!({})),
            node(json!({"podCIDRs": ["10.0.0.0/24"]}), json!({})),
            vec![],
        ),
        (
            old(json!({"podCIDRs": ["10.0.0.0/24"]})),
            old(json!({})),
            vec!["spec.podCIDRs: Invalid value: null: field cannot be cleared once set"],
        ),
        (
            old(json!({"podCIDRs": ["10.0.0.0/24"]})),
            old(json!({"podCIDRs": ["10.0.1.0/24"]})),
            vec![
                "spec.podCIDRs: Forbidden: node updates may not change podCIDR except from \
                 \"\" to valid",
            ],
        ),
        (old(json!({})), old(json!({"providerID": "a"})), vec![]),
        (
            old(json!({"providerID": "a"})),
            old(json!({"providerID": "b"})),
            vec!["spec.providerID: Invalid value: null: field cannot be modified once set"],
        ),
        (
            old(json!({"providerID": "a"})),
            old(json!({})),
            vec!["spec.providerID: Invalid value: null: field cannot be cleared once set"],
        ),
        (
            old(json!({"externalID": "a"})),
            old(json!({"externalID": "b"})),
            vec!["spec.externalID: Forbidden: may not be updated"],
        ),
        (
            old(json!({})),
            old(json!({"unschedulable": true, "taints": [{"key": "a", "effect": "NoExecute"}]})),
            vec![],
        ),
        (
            old(json!({})),
            node(
                json!({}),
                json!({"addresses": [
                    {"type": "InternalIP", "address": "1.1.1.1"},
                    {"type": "ExternalIP", "address": "1.1.1.1"},
                    {"type": "InternalIP", "address": "1.1.1.1"},
                ]}),
            ),
            vec![
                "status.addresses[2]: Duplicate value: {\"Type\":\"InternalIP\",\
                 \"Address\":\"1.1.1.1\"}",
            ],
        ),
        (
            old(json!({})),
            old(json!({"configSource": {}})),
            vec![
                "spec.configSource: Invalid value: {}: exactly one reference subfield must be \
                 non-nil",
            ],
        ),
        (
            old(json!({})),
            old(json!({"configSource": {"configMap": {
                "name": "baz", "namespace": "bar", "kubeletConfigKey": "kubelet",
                "uid": "foo", "resourceVersion": "1",
            }}})),
            vec![
                "spec.configSource.configMap.uid: Forbidden: uid must not be set in spec",
                "spec.configSource.configMap.resourceVersion: Forbidden: resourceVersion must \
                 not be set in spec",
            ],
        ),
        (
            old(json!({})),
            old(json!({"configSource": {"configMap": {"name": "Baz", "kubeletConfigKey": ".."}}})),
            vec![
                "spec.configSource.configMap.namespace: Required value",
                "spec.configSource.configMap.name: Invalid value: \"Baz\": a lowercase RFC 1123 \
                 subdomain must consist of lower case alphanumeric characters, '-' or '.', and \
                 must start and end with an alphanumeric character (e.g. 'example.com', regex \
                 used for validation is \
                 '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')",
                "spec.configSource.configMap.kubeletConfigKey: Invalid value: \"..\": must not \
                 be '..'",
            ],
        ),
        (
            old(json!({})),
            node(
                json!({}),
                json!({"config": {"active": {"configMap": {
                    "name": "baz", "namespace": "bar", "kubeletConfigKey": "kubelet",
                }}}}),
            ),
            vec![
                "status.config.active.configMap.uid: Required value",
                "status.config.active.configMap.resourceVersion: Required value",
            ],
        ),
    ];
    for (old, new, expected) in cases {
        assert_eq!(fields(&validate_node_update(&new, &old)), expected, "{new}");
    }
}

#[tokio::test]
async fn spec_and_status_are_written_separately() {
    let f = Fixture::new("", "nodes").await;
    let created = f
        .create(json!({
            "metadata": {"name": "n1"},
            "spec": {"podCIDR": "10.0.0.0/24", "configSource": {"configMap": {}}},
            "status": {"capacity": {"cpu": "2"}, "config": {}},
        }))
        .await
        .unwrap();
    assert_eq!(
        created["spec"],
        json!({"podCIDR": "10.0.0.0/24", "podCIDRs": ["10.0.0.0/24"]})
    );
    assert_eq!(
        created["status"],
        json!({"capacity": {"cpu": "2"}, "allocatable": {"cpu": "2"}})
    );

    let mut changed = created.clone();
    changed["spec"]["unschedulable"] = true.into();
    changed["status"]["capacity"]["cpu"] = "4".into();
    let updated = f.update(None, &changed).await.unwrap();
    assert_eq!(updated["spec"]["unschedulable"], true);
    assert_eq!(updated["status"]["capacity"]["cpu"], "2");

    let mut changed = updated.clone();
    changed["spec"]["unschedulable"] = false.into();
    changed["status"]["capacity"]["cpu"] = "4".into();
    changed["status"]["config"] = json!({"error": "x"});
    let updated = f.update(Some("status"), &changed).await.unwrap();
    assert_eq!(updated["spec"]["unschedulable"], true);
    assert_eq!(updated["status"]["capacity"]["cpu"], "4");
    assert_eq!(updated["status"].get("config"), None);

    let mut changed = updated.clone();
    changed["spec"]["podCIDRs"] = json!(["10.0.1.0/24"]);
    changed["spec"]["podCIDR"] = "10.0.1.0/24".into();
    let refused = f.update(None, &changed).await.unwrap_err();
    assert_eq!(
        causes(&refused),
        ["spec.podCIDRs: Forbidden: node updates may not change podCIDR except from \"\" to valid"]
    );
}

#[tokio::test]
async fn table_cells() {
    use crate::registry::strategy::Strategy;
    let object = json!({
        "metadata": {"name": "n1", "labels": {
            "node-role.kubernetes.io/control-plane": "", "kubernetes.io/role": "worker"}},
        "spec": {"unschedulable": true},
        "status": {
            "conditions": [{"type": "Ready", "status": "True"}],
            "addresses": [{"type": "InternalIP", "address": "10.0.0.1"}],
            "nodeInfo": {"kubeletVersion": "v1.38.0", "kernelVersion": "6.1",
                "architecture": "arm64"},
        },
    });
    assert_eq!(
        super::Node.cells(&object),
        [
            "Ready,SchedulingDisabled",
            "control-plane,worker",
            "v1.38.0",
            "10.0.0.1",
            "<none>",
            "<unknown>",
            "6.1 (arm64)",
            "<unknown>",
        ]
    );
    assert_eq!(super::Node.field(&object, "spec.unschedulable"), "true");
    assert_eq!(super::Node.field(&json!({}), "spec.unschedulable"), "false");
}
