use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_store::{Config, Memory, Store};

use super::*;
use crate::registry::{Registry, UserInfo, WriteOptions};

static JOBS: GroupVersionResource = GroupVersionResource::from_static("batch", "v1", "jobs");

fn pod_template(labels: &Value, restart_policy: &str) -> Value {
    json!({
        "metadata": {"labels": labels},
        "spec": {
            "restartPolicy": restart_policy,
            "dnsPolicy": "ClusterFirst",
            "terminationGracePeriodSeconds": 30,
            "containers": [{
                "name": "ctr",
                "image": "image",
                "imagePullPolicy": "IfNotPresent",
                "terminationMessagePolicy": "File",
            }],
            "initContainers": [{
                "name": "def",
                "image": "image",
                "imagePullPolicy": "IfNotPresent",
                "terminationMessagePolicy": "File",
            }],
        },
    })
}

fn generated_labels() -> Value {
    json!({
        CONTROLLER_UID_LABEL: "1a2b3c",
        LEGACY_CONTROLLER_UID_LABEL: "1a2b3c",
        JOB_NAME_LABEL: "myjob",
        LEGACY_JOB_NAME_LABEL: "myjob",
    })
}

/// A job as it is stored: defaulted, with a generated selector.
fn generated_job(restart_policy: &str) -> Value {
    json!({
        "metadata": {"name": "myjob", "namespace": "default", "uid": "1a2b3c"},
        "spec": {
            "selector": {"matchLabels": generated_labels()},
            "template": pod_template(&generated_labels(), restart_policy),
        },
    })
}

fn manual_job() -> Value {
    json!({
        "metadata": {"name": "myjob", "namespace": "default", "uid": "1a2b3c"},
        "spec": {
            "manualSelector": true,
            "selector": {"matchLabels": {"a": "b"}},
            "template": pod_template(&json!({"a": "b"}), "OnFailure"),
        },
    })
}

fn texts(errors: &ErrorList) -> Vec<String> {
    errors.iter().map(ToString::to_string).collect()
}

fn with(mut job: Value, pointer: &str, value: Value) -> Value {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    let key = key.replace("~1", "/");
    let parent = job.pointer_mut(parent).unwrap();
    if value.is_null() {
        parent.as_object_mut().unwrap().remove(&key);
    } else {
        parent[key] = value;
    }
    job
}

#[expect(clippy::needless_pass_by_value, reason = "keeps the tables readable")]
fn with_spec(job: Value, fields: Value) -> Value {
    fields
        .as_object()
        .unwrap()
        .iter()
        .fold(job, |job, (key, value)| {
            with(job, &format!("/spec/{key}"), value.clone())
        })
}

#[expect(clippy::needless_pass_by_value, reason = "keeps the tables readable")]
fn exit_codes(operator: &str, values: Value) -> Value {
    json!({"rules": [{"action": "FailJob", "onExitCodes": {"operator": operator, "values": values}}]})
}

#[test]
fn create_accepts() {
    let never = || generated_job("Never");
    let cases = [
        ("generated selector", generated_job("OnFailure")),
        ("manual selector", manual_job()),
        (
            "success policy",
            with_spec(
                never(),
                json!({
                    "completionMode": "Indexed",
                    "completions": 10,
                    "successPolicy": {"rules": [
                        {"succeededCount": 1, "succeededIndexes": "0,2,4"},
                        {"succeededIndexes": "1,3,5-9"},
                    ]},
                }),
            ),
        ),
        (
            "pod failure policy with negative exit codes",
            with_spec(
                never(),
                json!({"podFailurePolicy": exit_codes("In", json!([-1_073_741_819, 1, 12]))}),
            ),
        ),
        (
            "pod failure policy",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [
                    {"action": "FailJob", "onExitCodes": {
                        "containerName": "ctr", "operator": "In", "values": [1, 2, 3]}},
                    {"action": "Ignore", "onExitCodes": {
                        "containerName": "def", "operator": "In", "values": [4]}},
                    {"action": "Count", "onExitCodes": {"operator": "NotIn", "values": [5, 6, 7]}},
                    {"action": "Ignore", "onPodConditions": [
                        {"type": "DisruptionTarget", "status": "True"}]},
                ]}}),
            ),
        ),
        (
            "pod failure policy with FailIndex",
            with_spec(
                never(),
                json!({
                    "completionMode": "Indexed",
                    "completions": 2,
                    "backoffLimitPerIndex": 1,
                    "podFailurePolicy": {"rules": [{
                        "action": "FailIndex",
                        "onExitCodes": {"operator": "In", "values": [10]},
                    }]},
                }),
            ),
        ),
        (
            "pod replacement",
            with_spec(
                never(),
                json!({"podReplacementPolicy": "TerminatingOrFailed"}),
            ),
        ),
        (
            "pod replacement with failed",
            with_spec(never(), json!({"podReplacementPolicy": "Failed"})),
        ),
        (
            "NonIndexed completion mode",
            with_spec(never(), json!({"completionMode": "NonIndexed"})),
        ),
        (
            "Indexed completion mode",
            with_spec(
                never(),
                json!({"completionMode": "Indexed", "completions": 2, "parallelism": 100_000}),
            ),
        ),
        (
            "parallelism and maxFailedIndexes for high completions with backoffLimitPerIndex",
            with_spec(
                never(),
                json!({
                    "completionMode": "Indexed",
                    "completions": 100_000,
                    "parallelism": 100_000,
                    "maxFailedIndexes": 100_000,
                    "backoffLimitPerIndex": 1,
                }),
            ),
        ),
        (
            "parallelism and maxFailedIndexes for unlimited completions with backoffLimitPerIndex",
            with_spec(
                never(),
                json!({
                    "completionMode": "Indexed",
                    "completions": 1_000_000_000,
                    "parallelism": 10_000,
                    "maxFailedIndexes": 10_000,
                    "backoffLimitPerIndex": 1,
                }),
            ),
        ),
        (
            "managedBy",
            with_spec(never(), json!({"managedBy": "example.com/foo"})),
        ),
    ];
    for (name, job) in cases {
        let errors = validate_create(&job);
        assert!(errors.is_empty(), "{name}: {:?}", texts(&errors));
    }
}

#[test]
fn create_rejects() {
    let never = || generated_job("Never");
    let indexed = |fields: Value| {
        with_spec(
            with_spec(never(), json!({"completionMode": "Indexed"})),
            fields,
        )
    };
    let many_rules: Vec<Value> = (0..21)
        .map(|_| json!({"action": "FailJob", "onExitCodes": {"operator": "In", "values": [1]}}))
        .collect();
    let many_patterns: Vec<Value> = (0..21)
        .map(|i| json!({"type": format!("example.com/c{i}"), "status": "True"}))
        .collect();
    let many_success_rules: Vec<Value> = (0..21).map(|_| json!({"succeededCount": 5})).collect();
    let cases = [
        (
            "spec.managedBy: Too long: may not be more than 63 bytes",
            with_spec(
                never(),
                json!({"managedBy": format!("example.com/{}", "x".repeat(60))}),
            ),
        ),
        (
            "spec.managedBy: Invalid value: \"invalid custom controller name\": must be a \
             domain-prefixed path (such as \"acme.io/foo\")",
            with_spec(
                never(),
                json!({"managedBy": "invalid custom controller name"}),
            ),
        ),
        (
            "spec.successPolicy: Invalid value: {\"rules\":[{\"succeededCount\":1}]}: requires \
             indexed completion mode",
            with_spec(
                never(),
                json!({"successPolicy": {"rules": [{"succeededCount": 1}]}}),
            ),
        ),
        (
            "spec.successPolicy.rules: Required value: at least one rules must be specified when \
             the successPolicy is specified",
            indexed(json!({"completions": 5, "successPolicy": {}})),
        ),
        (
            "spec.successPolicy.rules[0]: Required value: at least one of succeededCount or \
             succeededIndexes must be specified",
            indexed(json!({"completions": 5, "successPolicy": {"rules": [{}]}})),
        ),
        (
            "spec.successPolicy.rules[0].succeededIndexes: Invalid value: \"invalid-format\": \
             error parsing succeededIndexes: cannot convert string to integer for index: \
             \"invalid\"",
            indexed(json!({
                "completions": 5,
                "successPolicy": {"rules": [{"succeededIndexes": "invalid-format"}]},
            })),
        ),
        (
            "spec.successPolicy.rules[0].succeededIndexes: Too long: may not be more than 65536 \
             bytes",
            indexed(json!({
                "completions": 5,
                "successPolicy": {"rules": [{"succeededIndexes": "1".repeat(65_537)}]},
            })),
        ),
        (
            "spec.successPolicy.rules[0].succeededCount: Invalid value: -1: must be greater than \
             or equal to 0",
            indexed(json!({
                "completions": 5,
                "successPolicy": {"rules": [{"succeededCount": -1}]},
            })),
        ),
        (
            "spec.successPolicy.rules[0].succeededCount: Invalid value: 6: must be less than or \
             equal to 5 (the number of specified completions)",
            indexed(json!({
                "completions": 5,
                "successPolicy": {"rules": [{"succeededCount": 6}]},
            })),
        ),
        (
            "spec.successPolicy.rules[0].succeededCount: Invalid value: 4: must be less than or \
             equal to 3 (the number of indexes in the specified succeededIndexes field)",
            indexed(json!({
                "completions": 5,
                "successPolicy": {"rules": [{"succeededCount": 4, "succeededIndexes": "0-2"}]},
            })),
        ),
        (
            "spec.successPolicy.rules: Too many: 21: must have at most 20 items",
            indexed(json!({"completions": 5, "successPolicy": {"rules": many_success_rules}})),
        ),
        (
            "spec.podFailurePolicy.rules[0]: Invalid value: specifying one of OnExitCodes and \
             OnPodConditions is required",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [{"action": "FailJob"}]}}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onExitCodes.values[1]: Duplicate value: 11",
            with_spec(
                never(),
                json!({"podFailurePolicy": exit_codes("In", json!([11, 11]))}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onExitCodes.values: Too many: 256: must have at most \
             255 items",
            with_spec(
                never(),
                json!({"podFailurePolicy": exit_codes("In", (1..=256).collect())}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules: Too many: 21: must have at most 20 items",
            with_spec(never(), json!({"podFailurePolicy": {"rules": many_rules}})),
        ),
        (
            "spec.podFailurePolicy.rules[0].onPodConditions: Too many: 21: must have at most 20 \
             items",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [
                    {"action": "FailJob", "onPodConditions": many_patterns}]}}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onExitCodes.values[2]: Duplicate value: 13",
            with_spec(
                never(),
                json!({"podFailurePolicy": exit_codes("In", json!([12, 13, 13, 13]))}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onExitCodes.values: Invalid value: [19,11]: must be \
             ordered",
            with_spec(
                never(),
                json!({"podFailurePolicy": exit_codes("In", json!([19, 11]))}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onExitCodes.values: Invalid value: []: at least one \
             value is required",
            with_spec(
                never(),
                json!({"podFailurePolicy": exit_codes("In", json!([]))}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].action: Required value: valid values: [\"Count\" \
             \"FailIndex\" \"FailJob\" \"Ignore\"]",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [
                    {"action": "", "onExitCodes": {"operator": "In", "values": [1]}}]}}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onExitCodes.operator: Required value: valid values: \
             [\"In\" \"NotIn\"]",
            with_spec(
                never(),
                json!({"podFailurePolicy": exit_codes("", json!([1]))}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0]: Invalid value: specifying both OnExitCodes and \
             OnPodConditions is not supported",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [{
                    "action": "FailJob",
                    "onExitCodes": {"containerName": "ctr", "operator": "In", "values": [11]},
                    "onPodConditions": [{"type": "DisruptionTarget", "status": "True"}],
                }]}}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onExitCodes.values[1]: Invalid value: 0: must not be \
             0 for the In operator",
            with_spec(
                never(),
                json!({"podFailurePolicy": exit_codes("In", json!([1, 0]))}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[1].onExitCodes.containerName: Invalid value: \"xyz\": \
             must be one of the container or initContainer names in the pod template",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [
                    {"action": "Ignore", "onExitCodes": {
                        "containerName": "ctr", "operator": "In", "values": [1]}},
                    {"action": "FailJob", "onExitCodes": {
                        "containerName": "xyz", "operator": "In", "values": [5, 6, 7]}},
                ]}}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].action: Unsupported value: \"UnknownAction\": \
             supported values: \"Count\", \"FailIndex\", \"FailJob\", \"Ignore\"",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [{
                    "action": "UnknownAction",
                    "onExitCodes": {"operator": "In", "values": [1]},
                }]}}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onExitCodes.operator: Unsupported value: \
             \"UnknownOperator\": supported values: \"In\", \"NotIn\"",
            with_spec(
                never(),
                json!({"podFailurePolicy": exit_codes("UnknownOperator", json!([1]))}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onPodConditions[0].status: Required value: valid \
             values: [\"False\" \"True\" \"Unknown\"]",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [
                    {"action": "Ignore", "onPodConditions": [{"type": "DisruptionTarget"}]}]}}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onPodConditions[0].status: Unsupported value: \
             \"UnknownStatus\": supported values: \"False\", \"True\", \"Unknown\"",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [{"action": "Ignore", "onPodConditions": [
                    {"type": "DisruptionTarget", "status": "UnknownStatus"}]}]}}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].onPodConditions[0].type: Invalid value: \"\": name \
             part must be non-empty",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [
                    {"action": "Ignore", "onPodConditions": [{"status": "True"}]}]}}),
            ),
        ),
        (
            "spec.podFailurePolicy.rules[0].action: Invalid value: \"FailIndex\": requires the \
             backoffLimitPerIndex to be set",
            with_spec(
                never(),
                json!({"podFailurePolicy": {"rules": [{
                    "action": "FailIndex",
                    "onExitCodes": {"operator": "In", "values": [1]},
                }]}}),
            ),
        ),
        (
            "spec.template.spec.restartPolicy: Invalid value: \"OnFailure\": only \"Never\" is \
             supported when podFailurePolicy is specified",
            with_spec(
                generated_job("OnFailure"),
                json!({"podFailurePolicy": exit_codes("In", json!([1]))}),
            ),
        ),
        (
            "spec.podReplacementPolicy: Unsupported value: \"TerminatingOrFailed\": supported \
             values: \"Failed\"",
            with_spec(
                never(),
                json!({
                    "podReplacementPolicy": "TerminatingOrFailed",
                    "podFailurePolicy": exit_codes("In", json!([1])),
                }),
            ),
        ),
        (
            "spec.podReplacementPolicy: Unsupported value: \"\": supported values: \"Failed\", \
             \"TerminatingOrFailed\"",
            with_spec(never(), json!({"podReplacementPolicy": ""})),
        ),
        (
            "spec.parallelism: Invalid value: -1: must be greater than or equal to 0",
            with_spec(never(), json!({"parallelism": -1})),
        ),
        (
            "spec.backoffLimit: Invalid value: -1: must be greater than or equal to 0",
            with_spec(never(), json!({"backoffLimit": -1})),
        ),
        (
            "spec.backoffLimitPerIndex: Invalid value: 1: requires indexed completion mode",
            with_spec(never(), json!({"backoffLimitPerIndex": 1})),
        ),
        (
            "spec.backoffLimitPerIndex: Invalid value: -1: must be greater than or equal to 0",
            indexed(json!({"completions": 2, "backoffLimitPerIndex": -1})),
        ),
        (
            "spec.maxFailedIndexes: Invalid value: 11: must be less than or equal to completions",
            indexed(json!({"completions": 10, "backoffLimitPerIndex": 1, "maxFailedIndexes": 11})),
        ),
        (
            "spec.maxFailedIndexes: Required value: must be specified when completions is above \
             100000",
            indexed(json!({"completions": 100_001, "backoffLimitPerIndex": 1})),
        ),
        (
            "spec.parallelism: Invalid value: 50000: must be less than or equal to 10000 when \
             completions are above 100000 and used with backoff limit per index",
            indexed(json!({
                "completions": 100_001,
                "parallelism": 50_000,
                "backoffLimitPerIndex": 1,
                "maxFailedIndexes": 1,
            })),
        ),
        (
            "spec.maxFailedIndexes: Invalid value: 100001: must be less than or equal to 100000",
            indexed(json!({
                "completions": 100_001,
                "backoffLimitPerIndex": 1,
                "maxFailedIndexes": 100_001,
            })),
        ),
        (
            "spec.maxFailedIndexes: Invalid value: 50000: must be less than or equal to 10000 \
             when completions are above 100000 and used with backoff limit per index",
            indexed(json!({
                "completions": 100_001,
                "backoffLimitPerIndex": 1,
                "maxFailedIndexes": 50_000,
            })),
        ),
        (
            "spec.maxFailedIndexes: Invalid value: -1: must be greater than or equal to 0",
            indexed(json!({"completions": 2, "backoffLimitPerIndex": 1, "maxFailedIndexes": -1})),
        ),
        (
            "spec.backoffLimitPerIndex: Required value: when maxFailedIndexes is specified",
            indexed(json!({"completions": 2, "maxFailedIndexes": 1})),
        ),
        (
            "spec.completions: Invalid value: -1: must be greater than or equal to 0",
            with_spec(never(), json!({"completions": -1})),
        ),
        (
            "spec.activeDeadlineSeconds: Invalid value: -1: must be greater than or equal to 0",
            with_spec(never(), json!({"activeDeadlineSeconds": -1})),
        ),
        (
            "spec.selector: Required value",
            with(never(), "/spec/selector", Value::Null),
        ),
        (
            "spec.template.metadata.labels: Invalid value: {\"y\":\"z\"}: `selector` does not \
             match template `labels`",
            with(
                manual_job(),
                "/spec/template/metadata/labels",
                json!({"y": "z"}),
            ),
        ),
        (
            "spec.template.spec.restartPolicy: Required value: valid values: \"OnFailure\", \
             \"Never\"",
            generated_job("Always"),
        ),
        (
            "spec.template.spec.restartPolicy: Unsupported value: \"Invalid\": supported values: \
             \"OnFailure\", \"Never\"",
            generated_job("Invalid"),
        ),
        (
            "spec.ttlSecondsAfterFinished: Invalid value: -1: must be greater than or equal to 0",
            with_spec(never(), json!({"ttlSecondsAfterFinished": -1})),
        ),
        (
            "spec.completions: Required value: when completion mode is Indexed",
            indexed(json!({})),
        ),
        (
            "spec.parallelism: Invalid value: 100001: must be less than or equal to 100000 when \
             completion mode is Indexed",
            indexed(json!({"completions": 2, "parallelism": 100_001})),
        ),
        (
            "spec.completionMode: Unsupported value: \"Other\": supported values: \
             \"NonIndexed\", \"Indexed\"",
            with_spec(never(), json!({"completionMode": "Other"})),
        ),
        (
            "spec.template.metadata.labels[controller-uid]: Required value: must be '1a2b3c'",
            with(
                never(),
                "/spec/template/metadata/labels/controller-uid",
                Value::Null,
            ),
        ),
        (
            "spec.template.metadata.labels[job-name]: Invalid value: ",
            with(
                never(),
                "/spec/template/metadata/labels/job-name",
                json!("other"),
            ),
        ),
        (
            "metadata.uid: Required value",
            with(never(), "/metadata/uid", Value::Null),
        ),
        (
            "spec.template.metadata.labels[batch.kubernetes.io/controller-uid]: Required value: \
             must be '1a2b3c'",
            with(
                never(),
                "/spec/template/metadata/labels/batch.kubernetes.io~1controller-uid",
                Value::Null,
            ),
        ),
        (
            "spec.selector: Invalid value: {\"matchLabels\":{\"a\":\"b\"}}: `selector` not \
             auto-generated",
            with(
                with(never(), "/spec/template/metadata/labels/a", json!("b")),
                "/spec/selector",
                json!({"matchLabels": {"a": "b"}}),
            ),
        ),
        (
            "metadata.annotations[scheduling.k8s.io/group-template-name]: Required value: must \
             be set to a non-empty value when scheduling.k8s.io/workload-name or \
             scheduling.k8s.io/group-template-name is set",
            with(
                never(),
                "/metadata/annotations",
                json!({WORKLOAD_NAME_ANNOTATION: "w"}),
            ),
        ),
    ];
    for (expected, job) in cases {
        let found = texts(&validate_create(&job));
        assert!(
            found.iter().any(|text| text.contains(expected)),
            "{expected}\n  got {found:?}"
        );
    }
}

#[test]
fn name_must_leave_room_for_the_completion_index() {
    let name = "a".repeat(60);
    let mut job = with_spec(
        generated_job("Never"),
        json!({"completionMode": "Indexed", "completions": 100_000, "parallelism": 1}),
    );
    job["metadata"]["name"] = name.clone().into();
    for key in [JOB_NAME_LABEL, LEGACY_JOB_NAME_LABEL] {
        job["spec"]["template"]["metadata"]["labels"][key] = name.clone().into();
        job["spec"]["selector"]["matchLabels"][key] = name.clone().into();
    }
    assert_eq!(
        texts(&validate_create(&job)),
        [format!(
            "metadata.name: Invalid value: {name:?}: will not able to create pod with invalid \
             DNS label: {name}-99999"
        )]
    );
    job["spec"]["completions"] = 100.into();
    assert!(validate_create(&job).is_empty());
}

fn suspended(mut job: Value) -> Value {
    job["spec"]["suspend"] = true.into();
    job
}

fn update_errors(job: &Value, old: &Value) -> Vec<String> {
    validate_update(job, old)
        .iter()
        .map(|error| format!("{}: {}", error.field, error.error_type.text()))
        .collect()
}

#[test]
fn update_accepts() {
    let never = || generated_job("Never");
    let template_spec = |job: Value, key: &str, value: Value| {
        with(job, &format!("/spec/template/spec/{key}"), value)
    };
    let node_affinity = |key: &str| {
        json!({"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
            "nodeSelectorTerms": [{"matchExpressions": [
                {"key": key, "operator": "In", "values": ["bar"]}]}]}}})
    };
    let resources = |cpu: &str| json!({"requests": {"cpu": cpu}});
    let indexed = |completions: i64, parallelism: i64| {
        with_spec(
            never(),
            json!({
                "completionMode": "Indexed",
                "completions": completions,
                "parallelism": parallelism,
            }),
        )
    };
    let cases = [
        (
            "mutable fields",
            never(),
            with_spec(
                never(),
                json!({
                    "parallelism": 2,
                    "activeDeadlineSeconds": 3,
                    "ttlSecondsAfterFinished": 1,
                    "backoffLimit": 9,
                    "manualSelector": false,
                    "suspend": true,
                }),
            ),
        ),
        (
            "set max failed indexes",
            with_spec(indexed(3, 1), json!({"backoffLimitPerIndex": 1})),
            with_spec(
                indexed(3, 1),
                json!({"backoffLimitPerIndex": 1, "maxFailedIndexes": 1}),
            ),
        ),
        (
            "unset max failed indexes",
            with_spec(
                indexed(3, 1),
                json!({"backoffLimitPerIndex": 1, "maxFailedIndexes": 1}),
            ),
            with_spec(indexed(3, 1), json!({"backoffLimitPerIndex": 1})),
        ),
        (
            "add node affinity",
            suspended(never()),
            template_spec(suspended(never()), "affinity", node_affinity("foo")),
        ),
        (
            "update node affinity",
            template_spec(suspended(never()), "affinity", node_affinity("foo")),
            template_spec(suspended(never()), "affinity", node_affinity("foo2")),
        ),
        (
            "remove node affinity",
            template_spec(suspended(never()), "affinity", node_affinity("foo")),
            template_spec(suspended(never()), "affinity", json!({})),
        ),
        (
            "remove affinity",
            template_spec(suspended(never()), "affinity", node_affinity("foo")),
            suspended(never()),
        ),
        (
            "mutable tolerations",
            suspended(never()),
            template_spec(
                suspended(never()),
                "tolerations",
                json!([{"key": "foo", "operator": "Equal", "value": "bar", "effect": "NoSchedule"}]),
            ),
        ),
        (
            "mutable node selector",
            suspended(never()),
            template_spec(suspended(never()), "nodeSelector", json!({"foo": "bar"})),
        ),
        (
            "mutable annotations",
            suspended(never()),
            with(
                suspended(never()),
                "/spec/template/metadata/annotations",
                json!({"foo": "baz"}),
            ),
        ),
        (
            "mutable labels",
            suspended(never()),
            with(
                suspended(never()),
                "/spec/template/metadata/labels/foo",
                json!("baz"),
            ),
        ),
        (
            "mutable schedulingGates",
            suspended(never()),
            template_spec(
                suspended(never()),
                "schedulingGates",
                json!([{"name": "gate"}]),
            ),
        ),
        (
            "update completions and parallelism to same value",
            indexed(1, 1),
            indexed(2, 2),
        ),
        (
            "previous parallelism != previous completions, new parallelism == new completions",
            indexed(1, 2),
            indexed(3, 3),
        ),
        (
            "completions unchanged, parallelism reduced",
            indexed(2, 2),
            indexed(2, 1),
        ),
        (
            "completions unchanged, parallelism increased",
            indexed(2, 2),
            indexed(2, 3),
        ),
        (
            "container resource updates only",
            with(
                suspended(never()),
                "/spec/template/spec/containers/0/resources",
                resources("100m"),
            ),
            with(
                suspended(never()),
                "/spec/template/spec/containers/0/resources",
                resources("200m"),
            ),
        ),
        (
            "init container resource updates only",
            with(
                suspended(never()),
                "/spec/template/spec/initContainers/0/resources",
                resources("100m"),
            ),
            with(
                suspended(never()),
                "/spec/template/spec/initContainers/0/resources",
                resources("0.2"),
            ),
        ),
        (
            "equal quantities written differently",
            with(
                never(),
                "/spec/template/spec/containers/0/resources",
                resources("1000m"),
            ),
            with(
                never(),
                "/spec/template/spec/containers/0/resources",
                resources("1"),
            ),
        ),
    ];
    for (name, old, new) in cases {
        let errors = validate_update(&new, &old);
        assert!(errors.is_empty(), "{name}: {:?}", texts(&errors));
    }
}

#[test]
fn update_rejects() {
    let never = || generated_job("Never");
    let template_spec = |job: Value, key: &str, value: Value| {
        with(job, &format!("/spec/template/spec/{key}"), value)
    };
    let indexed = |fields: Value| {
        with_spec(
            with_spec(
                never(),
                json!({"completionMode": "Indexed", "completions": 3}),
            ),
            fields,
        )
    };
    let failure_policy = |action: &str| json!({"rules": [{"action": action, "onExitCodes": {"operator": "In", "values": [1]}}]});
    let success_policy = |count: i64| json!({"rules": [{"succeededCount": count}]});
    let node_selector = |value: &str| json!({"foo": value});
    let container = never()["spec"]["template"]["spec"]["containers"][0].clone();
    let init_container = never()["spec"]["template"]["spec"]["initContainers"][0].clone();
    let other_container = json!({
        "name": "other",
        "image": "image",
        "imagePullPolicy": "IfNotPresent",
        "terminationMessagePolicy": "File",
    });
    let cases = [
        (
            "set managedBy",
            never(),
            with_spec(never(), json!({"managedBy": "example.com/custom"})),
            "spec.managedBy: Invalid value",
        ),
        (
            "update managedBy",
            with_spec(never(), json!({"managedBy": "example.com/custom"})),
            with_spec(never(), json!({"managedBy": "example.com/other"})),
            "spec.managedBy: Invalid value",
        ),
        (
            "immutable completions for non-indexed jobs",
            with_spec(never(), json!({"completions": 1})),
            with_spec(never(), json!({"completions": 2})),
            "spec.completions: Invalid value",
        ),
        (
            "immutable selector",
            manual_job(),
            with(
                manual_job(),
                "/spec/selector/matchExpressions",
                json!([{"key": "a", "operator": "Exists"}]),
            ),
            "spec.selector: Invalid value",
        ),
        (
            "add success policy",
            indexed(json!({})),
            indexed(json!({"successPolicy": success_policy(2)})),
            "spec.successPolicy: Invalid value",
        ),
        (
            "update success policy",
            indexed(json!({"successPolicy": success_policy(2)})),
            indexed(json!({"successPolicy": success_policy(3)})),
            "spec.successPolicy: Invalid value",
        ),
        (
            "remove success policy",
            indexed(json!({"successPolicy": success_policy(2)})),
            indexed(json!({})),
            "spec.successPolicy: Invalid value",
        ),
        (
            "add pod failure policy",
            never(),
            with_spec(
                never(),
                json!({"podFailurePolicy": failure_policy("Ignore")}),
            ),
            "spec.podFailurePolicy: Invalid value",
        ),
        (
            "update pod failure policy",
            with_spec(
                never(),
                json!({"podFailurePolicy": failure_policy("Ignore")}),
            ),
            with_spec(
                never(),
                json!({"podFailurePolicy": failure_policy("Count")}),
            ),
            "spec.podFailurePolicy: Invalid value",
        ),
        (
            "remove pod failure policy",
            with_spec(
                never(),
                json!({"podFailurePolicy": failure_policy("Ignore")}),
            ),
            never(),
            "spec.podFailurePolicy: Invalid value",
        ),
        (
            "set backoff limit per index",
            indexed(json!({})),
            indexed(json!({"backoffLimitPerIndex": 1})),
            "spec.backoffLimitPerIndex: Invalid value",
        ),
        (
            "unset backoff limit per index",
            indexed(json!({"backoffLimitPerIndex": 1})),
            indexed(json!({})),
            "spec.backoffLimitPerIndex: Invalid value",
        ),
        (
            "update backoff limit per index",
            indexed(json!({"backoffLimitPerIndex": 1})),
            indexed(json!({"backoffLimitPerIndex": 2})),
            "spec.backoffLimitPerIndex: Invalid value",
        ),
        (
            "immutable pod template",
            never(),
            with(never(), "/spec/template/spec/dnsPolicy", json!("Default")),
            "spec.template: Invalid value",
        ),
        (
            "immutable completion mode",
            with_spec(
                never(),
                json!({"completionMode": "NonIndexed", "completions": 2}),
            ),
            with_spec(
                never(),
                json!({"completionMode": "Indexed", "completions": 2}),
            ),
            "spec.completionMode: Invalid value",
        ),
        (
            "immutable node selector",
            template_spec(never(), "nodeSelector", node_selector("bar")),
            template_spec(never(), "nodeSelector", node_selector("baz")),
            "spec.template: Invalid value",
        ),
        (
            "immutable tolerations",
            never(),
            template_spec(
                never(),
                "tolerations",
                json!([{"key": "foo", "operator": "Exists"}]),
            ),
            "spec.template: Invalid value",
        ),
        (
            "immutable annotations",
            never(),
            with(
                never(),
                "/spec/template/metadata/annotations",
                json!({"foo": "baz"}),
            ),
            "spec.template: Invalid value",
        ),
        (
            "immutable labels",
            never(),
            with(never(), "/spec/template/metadata/labels/foo", json!("baz")),
            "spec.template: Invalid value",
        ),
        (
            "immutable schedulingGates",
            never(),
            template_spec(never(), "schedulingGates", json!([{"name": "gate"}])),
            "spec.template: Invalid value",
        ),
        (
            "indexed job updating completions and parallelism to different values",
            indexed(json!({"completions": 1, "parallelism": 1})),
            indexed(json!({"completions": 2, "parallelism": 3})),
            "spec.completions: Invalid value",
        ),
        (
            "indexed job with completions set updated to nil",
            indexed(json!({"completions": 1, "parallelism": 1})),
            indexed(json!({"completions": null, "parallelism": 3})),
            "spec.completions: Required value",
        ),
        (
            "container resource update of a job that is not suspended",
            never(),
            with(
                never(),
                "/spec/template/spec/containers/0/resources",
                json!({"requests": {"cpu": "1"}}),
            ),
            "spec.template: Invalid value",
        ),
        (
            "container resource update with other field changes",
            suspended(never()),
            with(
                with(
                    suspended(never()),
                    "/spec/template/spec/containers/0/resources",
                    json!({"requests": {"cpu": "1"}}),
                ),
                "/spec/template/spec/containers/0/image",
                json!("other"),
            ),
            "spec.template.spec: Invalid value",
        ),
        (
            "non-resource field update of a suspended job",
            suspended(never()),
            with(
                suspended(never()),
                "/spec/template/spec/dnsPolicy",
                json!("Default"),
            ),
            "spec.template.spec: Invalid value",
        ),
        (
            "container count differs",
            suspended(never()),
            template_spec(
                suspended(never()),
                "containers",
                json!([container.clone(), other_container.clone()]),
            ),
            "spec.template.spec: Invalid value",
        ),
        (
            "init container count differs",
            suspended(never()),
            template_spec(
                suspended(never()),
                "initContainers",
                json!([init_container, other_container.clone()]),
            ),
            "spec.template.spec: Invalid value",
        ),
        (
            "started job that is suspended again but still has active pods",
            {
                let mut job = suspended(never());
                job["status"] = json!({"startTime": "2026-01-01T00:00:00Z", "active": 1});
                job
            },
            template_spec(suspended(never()), "nodeSelector", node_selector("bar")),
            "spec.template: Invalid value",
        ),
        (
            "immutable delegation annotation",
            never(),
            with(
                never(),
                "/metadata/annotations",
                json!({PARENT_COMPOSITE_POD_GROUP_ANNOTATION: "x"}),
            ),
            "metadata.annotations[scheduling.k8s.io/parent-compositepodgroup]: Invalid value",
        ),
    ];
    for (name, old, new, expected) in cases {
        assert_eq!(update_errors(&new, &old), [expected], "{name}");
    }
}

#[expect(clippy::needless_pass_by_value, reason = "keeps the tables readable")]
fn status_errors(old_status: Value, status: Value, spec: Value) -> Vec<String> {
    let job = |status: Value| {
        let mut job = with_spec(generated_job("Never"), spec.clone());
        job["status"] = status;
        job
    };
    texts(&status::validate_update(&job(status), &job(old_status)))
}

const START: &str = "2026-01-01T00:00:00Z";
const END: &str = "2026-01-01T00:10:00Z";

fn condition(kind: &str) -> Value {
    json!({"type": kind, "status": "True"})
}

#[test]
fn status_update_accepts() {
    let cases = [
        (
            "counts",
            json!({}),
            json!({"active": 2, "succeeded": 3, "failed": 4, "ready": 1, "terminating": 1}),
            json!({}),
        ),
        (
            "no ready and terminating",
            json!({}),
            json!({"active": 1, "succeeded": 2, "failed": 3}),
            json!({}),
        ),
        (
            "complete",
            json!({"startTime": START, "conditions": [condition("SuccessCriteriaMet")]}),
            json!({
                "startTime": START,
                "completionTime": END,
                "succeeded": 1,
                "conditions": [condition("SuccessCriteriaMet"), condition("Complete")],
            }),
            json!({}),
        ),
        (
            "failed",
            json!({"startTime": START, "conditions": [condition("FailureTarget")]}),
            json!({
                "startTime": START,
                "failed": 1,
                "conditions": [condition("FailureTarget"), condition("Failed")],
            }),
            json!({}),
        ),
        (
            "finished without start time when suspended with nothing to do",
            json!({}),
            json!({
                "completionTime": END,
                "conditions": [condition("SuccessCriteriaMet"), condition("Complete")],
            }),
            json!({"suspend": true, "completions": 0}),
        ),
        (
            "start time reset while resuming",
            json!({"startTime": START, "conditions": [condition("Suspended")]}),
            json!({"startTime": END, "conditions": [{"type": "Suspended", "status": "False"}]}),
            json!({}),
        ),
        (
            "start time cleared by suspending",
            json!({"startTime": START}),
            json!({}),
            json!({"suspend": true}),
        ),
        (
            "indexes",
            json!({}),
            json!({"completedIndexes": "0,2-3", "failedIndexes": "1,4"}),
            json!({"completionMode": "Indexed", "completions": 5, "backoffLimitPerIndex": 1}),
        ),
        (
            "succeeded counter of an elastic indexed job goes down",
            json!({"succeeded": 3}),
            json!({"succeeded": 2}),
            json!({"completionMode": "Indexed", "completions": 2, "parallelism": 2}),
        ),
        (
            "what was invalid before and is not touched stays",
            json!({"completedIndexes": "9", "ready": 5, "conditions": [condition("Complete")]}),
            json!({
                "completedIndexes": "9",
                "ready": 5,
                "failed": 1,
                "conditions": [condition("Complete")],
            }),
            json!({}),
        ),
    ];
    for (name, old, new, spec) in cases {
        let errors = status_errors(old, new, spec);
        assert!(errors.is_empty(), "{name}: {errors:?}");
    }
}

#[test]
fn status_update_rejects() {
    let indexed = || json!({"completionMode": "Indexed", "completions": 5});
    let per_index =
        || json!({"completionMode": "Indexed", "completions": 5, "backoffLimitPerIndex": 1});
    let conditions =
        |kinds: &[&str]| -> Value { kinds.iter().map(|kind| condition(kind)).collect() };
    let cases = [
        (
            json!({}),
            json!({"active": -1, "succeeded": -1, "failed": -1, "ready": -1, "terminating": -1}),
            json!({}),
            vec![
                "status.active: Invalid value: -1: must be greater than or equal to 0",
                "status.succeeded: Invalid value: -1: must be greater than or equal to 0",
                "status.failed: Invalid value: -1: must be greater than or equal to 0",
                "status.ready: Invalid value: -1: must be greater than or equal to 0",
                "status.terminating: Invalid value: -1: must be greater than or equal to 0",
                "status.failed: Invalid value: -1: cannot decrease the failed counter",
                "status.succeeded: Invalid value: -1: cannot decrease the succeeded counter",
            ],
        ),
        (
            json!({}),
            json!({"uncountedTerminatedPods": {
                "succeeded": ["a", "b", "c", "a", ""],
                "failed": ["c", "d", "e", "d", ""],
            }}),
            json!({}),
            vec![
                "status.uncountedTerminatedPods.succeeded[3]: Duplicate value: \"a\"",
                "status.uncountedTerminatedPods.succeeded[4]: Invalid value: \"\": must not be \
                 empty",
                "status.uncountedTerminatedPods.failed[0]: Duplicate value: \"c\"",
                "status.uncountedTerminatedPods.failed[3]: Duplicate value: \"d\"",
                "status.uncountedTerminatedPods.failed[4]: Invalid value: \"\": must not be empty",
            ],
        ),
        (
            json!({"startTime": START}),
            json!({"startTime": END}),
            json!({}),
            vec![
                "status.startTime: Invalid value: \"2026-01-01T00:10:00Z\": field is immutable \
                 for unsuspended job once set",
            ],
        ),
        (
            json!({"startTime": START}),
            json!({}),
            json!({}),
            vec![
                "status.startTime: Invalid value: \"\": field is immutable for unsuspended job \
                 once set",
            ],
        ),
        (
            json!({"startTime": START}),
            json!({
                "startTime": START,
                "completionTime": END,
                "conditions": conditions(&["FailureTarget", "Failed", "Complete"]),
            }),
            json!({}),
            vec![
                "status.conditions: Invalid value: cannot set Complete=True and Failed=true \
                 conditions",
                "status.conditions: Invalid value: cannot set Complete=True and \
                 FailureTarget=true conditions",
                "status.conditions: Invalid value: cannot set Complete=True condition without \
                 the SuccessCriteriaMet=true condition",
            ],
        ),
        (
            json!({"startTime": START}),
            json!({"startTime": START, "completionTime": END}),
            json!({}),
            vec![
                "status.completionTime: Invalid value: \"2026-01-01T00:10:00Z\": cannot set \
                 completionTime when there is no Complete=True condition",
            ],
        ),
        (
            json!({"startTime": START, "conditions": conditions(&["SuccessCriteriaMet"])}),
            json!({
                "startTime": START,
                "conditions": conditions(&["SuccessCriteriaMet", "Complete"]),
            }),
            json!({}),
            vec![
                "status.completionTime: Required value: completionTime is required for Complete \
                  jobs",
            ],
        ),
        (
            json!({"startTime": END, "conditions": conditions(&["SuccessCriteriaMet"])}),
            json!({
                "startTime": END,
                "completionTime": START,
                "conditions": conditions(&["SuccessCriteriaMet", "Complete"]),
            }),
            json!({}),
            vec![
                "status.completionTime: Invalid value: \"2026-01-01T00:00:00Z\": must be equal \
                 to or after `startTime`",
            ],
        ),
        (
            json!({"startTime": START}),
            json!({"startTime": START, "conditions": conditions(&["Failed"])}),
            json!({}),
            vec![
                "status.conditions: Invalid value: cannot set Failed=True condition without the \
                 FailureTarget=true condition",
            ],
        ),
        (
            json!({"conditions": conditions(&["FailureTarget"])}),
            json!({
                "active": 1,
                "terminating": 1,
                "uncountedTerminatedPods": {"failed": ["a"]},
                "conditions": conditions(&["FailureTarget", "Failed"]),
            }),
            json!({}),
            vec![
                "status.active: Invalid value: 1: active>0 is invalid for finished job",
                "status.startTime: Required value: startTime is required for finished job",
                "status.uncountedTerminatedPods: Invalid value: {\"failed\":[\"a\"]}: must be \
                 empty for finished job",
                "status.terminating: Invalid value: 1: terminating>0 is invalid for finished job",
            ],
        ),
        (
            json!({}),
            json!({"completedIndexes": "0,1-", "failedIndexes": "7"}),
            per_index(),
            vec![
                "status.completedIndexes: Invalid value: \"0,1-\": error parsing \
                 completedIndexes: cannot convert string to integer for index: \"\"",
                "status.failedIndexes: Invalid value: \"7\": error parsing failedIndexes: too \
                 large index: \"7\"",
            ],
        ),
        (
            json!({}),
            json!({"completedIndexes": "0-2", "failedIndexes": "2-3"}),
            per_index(),
            vec![
                "status.failedIndexes: Invalid value: \"2-3\": failedIndexes and \
                 completedIndexes overlap at index: 2",
            ],
        ),
        (
            json!({}),
            json!({"completedIndexes": "0"}),
            json!({"completions": 5}),
            vec![
                "status.completedIndexes: Invalid value: \"0\": cannot set non-empty \
                 completedIndexes when non-indexed completion mode",
            ],
        ),
        (
            json!({}),
            json!({"failedIndexes": "0"}),
            indexed(),
            vec![
                "status.failedIndexes: Invalid value: \"0\": cannot set non-null failedIndexes \
                 when backoffLimitPerIndex is null",
            ],
        ),
        (
            json!({}),
            json!({"active": 1, "ready": 2}),
            json!({}),
            vec!["status.ready: Invalid value: 2: cannot set more ready pods than active"],
        ),
        (
            json!({}),
            json!({"conditions": conditions(&["SuccessCriteriaMet", "FailureTarget"])}),
            json!({}),
            vec![
                "status.conditions: Invalid value: cannot set SuccessCriteriaMet=True and \
                 FailureTarget=true conditions",
            ],
        ),
        (
            json!({"startTime": START, "conditions": conditions(&["FailureTarget", "Failed"])}),
            json!({"startTime": START}),
            json!({}),
            vec![
                "status.conditions: Invalid value: cannot disable the terminal Failed=True \
                 condition",
                "status.conditions: Invalid value: cannot disable the terminal \
                 FailureTarget=True condition",
            ],
        ),
        (
            json!({"conditions": conditions(&["SuccessCriteriaMet"])}),
            json!({}),
            json!({}),
            vec![
                "status.conditions: Invalid value: cannot disable the SuccessCriteriaMet=True \
                 condition",
            ],
        ),
        (
            json!({
                "startTime": START,
                "completionTime": END,
                "conditions": conditions(&["SuccessCriteriaMet", "Complete"]),
            }),
            json!({
                "startTime": START,
                "completionTime": "2026-01-01T00:20:00Z",
                "conditions": conditions(&["SuccessCriteriaMet", "Complete"]),
            }),
            json!({}),
            vec![
                "status.completionTime: Invalid value: \"2026-01-01T00:20:00Z\": field is \
                  immutable",
            ],
        ),
    ];
    for (old, new, spec, expected) in cases {
        assert_eq!(status_errors(old, new, spec), expected);
    }
}

#[test]
fn indexes() {
    let cases = [
        ("", 6, Ok(0)),
        ("1", 6, Ok(1)),
        ("1-3", 6, Ok(3)),
        ("0,1-3,5,7-10", 12, Ok(9)),
        (
            "0,1-3, 5",
            6,
            Err("cannot convert string to integer for index: \" 5\""),
        ),
        ("0,1-3,5", 5, Err("too large index: \"5\"")),
        (
            "1-3,0,5",
            6,
            Err("non-increasing order, previous: 3, current: 0"),
        ),
        (
            "0,0,5",
            6,
            Err("non-increasing order, previous: 0, current: 0"),
        ),
        (
            "0,1-1,5",
            6,
            Err("non-increasing order, previous: 1, current: 1"),
        ),
        (
            "-1,0",
            6,
            Err("cannot convert string to integer for index: \"\""),
        ),
        (
            "0,1-",
            6,
            Err("cannot convert string to integer for index: \"\""),
        ),
        (
            "0,1--3",
            6,
            Err(
                "the fragment \"1--3\" violates the requirement that an index interval can have \
                 at most two parts separated by '-'",
            ),
        ),
        (
            "0,,1,3",
            6,
            Err("cannot convert string to integer for index: \"\""),
        ),
    ];
    for (indexes, completions, expected) in cases {
        assert_eq!(
            validate_indexes_format(indexes, completions),
            expected.map_err(str::to_owned),
            "{indexes}"
        );
    }
}

#[test]
fn rows() {
    let mut job = generated_job("Never");
    job["spec"]["completions"] = 3.into();
    job["status"] = json!({
        "succeeded": 1,
        "startTime": START,
        "completionTime": END,
        "conditions": [condition("SuccessCriteriaMet"), condition("Complete")],
    });
    assert_eq!(
        Job.cells(&job),
        [
            json!("Complete"),
            json!("1/3"),
            json!("10m"),
            json!("ctr"),
            json!("image"),
            json!(
                "batch.kubernetes.io/controller-uid=1a2b3c,batch.kubernetes.io/job-name=myjob,\
                 controller-uid=1a2b3c,job-name=myjob"
            ),
        ]
    );
    let mut job = generated_job("Never");
    job["spec"]["parallelism"] = 4.into();
    job["status"] = json!({"conditions": [condition("Suspended")]});
    assert_eq!(
        Job.cells(&job)[..3],
        [json!("Suspended"), json!("0/1 of 4"), json!("")]
    );
    assert_eq!(Job.cells(&manual_job())[0], "Running");
    assert_eq!(Job.field(&job, "status.successful"), "0");
}

struct Fixture {
    registry: Registry,
    user: UserInfo,
}

impl Fixture {
    async fn new() -> Self {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        Self {
            registry,
            user: crate::registry::system_user("test"),
        }
    }

    async fn create(&self, body: Value) -> Result<Value, Status> {
        let scope = ResourceScope::namespaced(JOBS.clone(), "default");
        self.registry
            .create(
                &self.user,
                &scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|written| serde_json::from_slice(&written.object).unwrap())
    }

    async fn update(&self, subresource: Option<&str>, body: &Value) -> Result<Value, Status> {
        let name = body["metadata"]["name"].as_str().unwrap();
        let mut target = ResourceRef::namespaced(JOBS.clone(), "default", name);
        if let Some(subresource) = subresource {
            target = target.subresource(subresource);
        }
        self.registry
            .update(
                &self.user,
                &target,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|written| serde_json::from_slice(&written.object).unwrap())
    }
}

fn minimal(name: &str) -> Value {
    json!({
        "metadata": {"name": name},
        "spec": {"template": {"spec": {
            "restartPolicy": "Never",
            "containers": [{"name": "c", "image": "busybox"}],
        }}},
    })
}

#[tokio::test]
async fn create_defaults_and_generates_the_selector() {
    let f = Fixture::new().await;
    let mut body = minimal("pi");
    body["status"] = json!({"succeeded": 9});
    let job = f.create(body).await.unwrap();
    let uid = job["metadata"]["uid"].as_str().unwrap();
    assert_eq!(job["metadata"]["generation"], 1);
    assert_eq!(job["status"], json!({}));
    let spec = &job["spec"];
    assert_eq!(
        spec["selector"],
        json!({"matchLabels": {CONTROLLER_UID_LABEL: uid}})
    );
    assert_eq!(
        spec["template"]["metadata"]["labels"],
        json!({
            CONTROLLER_UID_LABEL: uid,
            LEGACY_CONTROLLER_UID_LABEL: uid,
            JOB_NAME_LABEL: "pi",
            LEGACY_JOB_NAME_LABEL: "pi",
        })
    );
    for (key, expected) in [
        ("completions", json!(1)),
        ("parallelism", json!(1)),
        ("backoffLimit", json!(6)),
        ("completionMode", json!("NonIndexed")),
        ("suspend", json!(false)),
        ("podReplacementPolicy", json!("TerminatingOrFailed")),
        ("manualSelector", json!(false)),
    ] {
        assert_eq!(spec[key], expected, "{key}");
    }
    assert_eq!(spec["template"]["spec"]["dnsPolicy"], "ClusterFirst");

    let mut generated = minimal("");
    generated["metadata"] = json!({"generateName": "pi-"});
    let job = f.create(generated).await.unwrap();
    assert_eq!(
        job["spec"]["template"]["metadata"]["labels"][JOB_NAME_LABEL],
        job["metadata"]["name"]
    );

    let mut manual = minimal("manual");
    manual["spec"]["manualSelector"] = true.into();
    let error = f.create(manual.clone()).await.unwrap_err();
    assert!(
        error.message.contains("spec.selector: Required value"),
        "{}",
        error.message
    );
    manual["spec"]["selector"] = json!({"matchLabels": {"app": "x"}});
    manual["spec"]["template"]["metadata"] = json!({"labels": {"app": "x"}});
    let job = f.create(manual).await.unwrap();
    assert_eq!(
        job["spec"]["selector"],
        json!({"matchLabels": {"app": "x"}})
    );
    assert_eq!(job["metadata"]["labels"], json!({"app": "x"}));

    let mut always = minimal("always");
    always["spec"]["template"]["spec"]["restartPolicy"] = "Always".into();
    let error = f.create(always).await.unwrap_err();
    assert_eq!(error.code, 422);
    assert!(
        error.message.contains(
            "spec.template.spec.restartPolicy: Required value: valid values: \"OnFailure\", \
             \"Never\""
        ),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn updates_keep_the_template_unless_suspended() {
    let f = Fixture::new().await;
    let job = f.create(minimal("pi")).await.unwrap();

    let mut suspended = job.clone();
    suspended["spec"]["suspend"] = true.into();
    suspended["spec"]["parallelism"] = 2.into();
    let suspended = f.update(None, &suspended).await.unwrap();
    assert_eq!(suspended["metadata"]["generation"], 2);

    let mut directed = suspended.clone();
    directed["spec"]["template"]["spec"]["nodeSelector"] = json!({"zone": "a"});
    directed["spec"]["template"]["spec"]["containers"][0]["resources"] =
        json!({"requests": {"cpu": "100m"}});
    let directed = f.update(None, &directed).await.unwrap();
    assert_eq!(directed["metadata"]["generation"], 3);

    let mut image = directed.clone();
    image["spec"]["template"]["spec"]["containers"][0]["image"] = "other".into();
    let error = f.update(None, &image).await.unwrap_err();
    assert!(
        error.message.contains("spec.template.spec: Invalid value"),
        "{}",
        error.message
    );
    assert!(error.message.contains("field is immutable"));

    let mut resumed = directed.clone();
    resumed["spec"]["suspend"] = false.into();
    let resumed = f.update(None, &resumed).await.unwrap();
    let mut late = resumed.clone();
    late["spec"]["template"]["spec"]["nodeSelector"] = json!({"zone": "b"});
    let error = f.update(None, &late).await.unwrap_err();
    assert!(
        error.message.contains("spec.template: Invalid value"),
        "{}",
        error.message
    );

    let mut completions = resumed.clone();
    completions["spec"]["completions"] = 5.into();
    let error = f.update(None, &completions).await.unwrap_err();
    assert!(
        error
            .message
            .contains("spec.completions: Invalid value: 5: field is immutable"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn status_updates_leave_the_spec() {
    let f = Fixture::new().await;
    let job = f.create(minimal("pi")).await.unwrap();

    let mut running = job.clone();
    running["spec"]["parallelism"] = 7.into();
    running["status"] = json!({"startTime": START, "active": 1, "ready": 1});
    let running = f.update(Some("status"), &running).await.unwrap();
    assert_eq!(running["spec"]["parallelism"], 1);
    assert_eq!(running["metadata"]["generation"], 1);
    assert_eq!(running["status"]["active"], 1);

    let mut done = running.clone();
    done["status"] = json!({
        "startTime": START,
        "completionTime": END,
        "succeeded": 1,
        "conditions": [
            {"type": "SuccessCriteriaMet", "status": "True"},
            {"type": "Complete", "status": "True"},
        ],
    });
    let done = f.update(Some("status"), &done).await.unwrap();
    assert_eq!(Job.cells(&done)[0], "Complete");

    let mut undone = done.clone();
    undone["status"]["conditions"] = json!([{"type": "SuccessCriteriaMet", "status": "True"}]);
    undone["status"]
        .as_object_mut()
        .unwrap()
        .remove("completionTime");
    let error = f.update(Some("status"), &undone).await.unwrap_err();
    assert!(
        error
            .message
            .contains("cannot disable the terminal Complete=True condition"),
        "{}",
        error.message
    );

    let mut spec_change = done.clone();
    spec_change["status"]["succeeded"] = 0.into();
    spec_change["spec"]["suspend"] = true.into();
    let kept = f.update(None, &spec_change).await.unwrap();
    assert_eq!(kept["status"]["succeeded"], 1);
}
