use std::sync::Arc;

use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef};

use super::tests::{CONFIGMAPS, Fixture, GIVEN_UP, PODS, pod};
use super::*;
use crate::authz::{Attributes, Authorization, Authorizer};

static POLICIES: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "mutatingadmissionpolicies",
);
static BINDINGS: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "mutatingadmissionpolicybindings",
);

struct Everything;

impl Authorizer for Everything {
    fn authorize(&self, _: &Attributes<'_>) -> Authorization {
        Authorization::allow("")
    }
}

async fn fixture() -> Fixture {
    Fixture::new(vec![Step::asynchronous(
        MutatingAdmissionPolicy::new(Arc::new(Everything), None).unwrap(),
    )])
    .await
}

async fn bind(f: &Fixture, name: &str, resources: &str, spec: Value) {
    let mut spec = spec;
    spec["matchConstraints"] = json!({"resourceRules": [{
        "operations": ["CREATE", "UPDATE"],
        "apiGroups": [""],
        "apiVersions": ["v1"],
        "resources": [resources],
    }]});
    if spec.get("reinvocationPolicy").is_none() {
        spec["reinvocationPolicy"] = "Never".into();
    }
    f.create(
        &POLICIES,
        None,
        json!({"metadata": {"name": name}, "spec": spec}),
    )
    .await
    .unwrap();
    f.create(
        &BINDINGS,
        None,
        json!({"metadata": {"name": format!("{name}-b")}, "spec": {"policyName": name}}),
    )
    .await
    .unwrap();
}

fn apply(expression: &str) -> Value {
    json!({"patchType": "ApplyConfiguration", "applyConfiguration": {"expression": expression}})
}

fn json_patch(expression: &str) -> Value {
    json!({"patchType": "JSONPatch", "jsonPatch": {"expression": expression}})
}

#[tokio::test]
async fn apply_configurations_merge_into_the_object() {
    let f = fixture().await;
    bind(
        &f,
        "sidecar",
        "pods",
        json!({"mutations": [apply(
            "Object{
                metadata: Object.metadata{labels: {'injected': 'yes'}},
                spec: Object.spec{
                    containers: [Object.spec.containers{name: 'mesh', image: 'mesh:1'}]
                }
            }",
        )]}),
    )
    .await;
    let mut body = pod("a");
    body["metadata"]["labels"] = json!({"own": "kept"});
    let created = f.create(&PODS, Some("default"), body).await.unwrap();
    assert_eq!(
        created["metadata"]["labels"],
        json!({"own": "kept", "injected": "yes"})
    );
    let names: Vec<&str> = created["spec"]["containers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|container| container["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 2);
    assert_eq!(names[1], "mesh");
    // The merge claims no ownership.
    let managers: Vec<&str> = created["metadata"]["managedFields"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| entry["manager"].as_str().unwrap())
        .collect();
    assert!(!managers.contains(&"admission-policy"), "{managers:?}");
}

#[tokio::test]
async fn json_patches_see_the_mutations_before_them() {
    let f = fixture().await;
    bind(
        &f,
        "count",
        "configmaps",
        json!({
            "variables": [{"name": "keys", "expression": "size(object.data)"}],
            "mutations": [
                json_patch(
                    "[JSONPatch{op: 'add', path: '/metadata/annotations/' + jsonpatch.escapeKey('example.com/a-b'), value: 'x'}]",
                ),
                json_patch(
                    "[JSONPatch{op: 'add', path: '/data/keys', value: string(variables.keys)}]",
                ),
            ],
        }),
    )
    .await;
    let created = f
        .create(
            &CONFIGMAPS,
            Some("default"),
            json!({"metadata": {"name": "a", "annotations": {"own": "1"}}, "data": {"one": "1"}}),
        )
        .await
        .unwrap();
    assert_eq!(created["data"], json!({"one": "1", "keys": "1"}));
    assert_eq!(
        created["metadata"]["annotations"],
        json!({"own": "1", "example.com/a-b": "x"})
    );
}

#[tokio::test]
async fn policies_run_in_name_order_and_again_when_needed() {
    let f = fixture().await;
    // "a" copies what "b" writes; it sees it only when it runs again.
    bind(
        &f,
        "a",
        "configmaps",
        json!({
            "reinvocationPolicy": "IfNeeded",
            "mutations": [json_patch(
                "[JSONPatch{op: 'add', path: '/data/seen', value: has(object.data.late) ? 'yes' : 'no'}]",
            )],
        }),
    )
    .await;
    bind(
        &f,
        "b",
        "configmaps",
        json!({"mutations": [json_patch(
            "[JSONPatch{op: 'add', path: '/data/late', value: 'x'}]",
        )]}),
    )
    .await;
    let created = f
        .create(
            &CONFIGMAPS,
            Some("default"),
            json!({"metadata": {"name": "a"}, "data": {}}),
        )
        .await
        .unwrap();
    assert_eq!(created["data"], json!({"late": "x", "seen": "yes"}));
}

#[tokio::test]
async fn failures_refuse_unless_the_policy_ignores_them() {
    for (failure_policy, refused) in [("Fail", true), ("Ignore", false)] {
        let f = fixture().await;
        bind(
            &f,
            "broken",
            "configmaps",
            json!({
                "failurePolicy": failure_policy,
                "mutations": [json_patch(
                    "[JSONPatch{op: 'remove', path: '/data/absent'}]",
                )],
            }),
        )
        .await;
        let result = f
            .create(
                &CONFIGMAPS,
                Some("default"),
                json!({"metadata": {"name": "a"}, "data": {}}),
            )
            .await;
        match result {
            Err(status) => {
                assert!(refused);
                assert!(
                    status.message.starts_with(
                        "configmaps \"a\" is forbidden: MutatingAdmissionPolicy 'broken' with \
                         binding 'broken-b' denied request: JSON Patch: "
                    ),
                    "{}",
                    status.message
                );
            }
            Ok(_) => assert!(!refused),
        }
    }
}

#[tokio::test]
async fn an_evaluation_that_is_given_up_refuses_whatever_the_failure_policy() {
    let nested = |inner: &str| format!("{}{inner}{}", "[".repeat(70), "]".repeat(70));
    let too_deep = nested("variables.v");
    for expression in [
        format!("{GIVEN_UP} ? [JSONPatch{{op: 'remove', path: '/data'}}] : []"),
        format!("[JSONPatch{{op: 'add', path: '/data', value: {too_deep}}}]"),
    ] {
        let f = fixture().await;
        let spec = json!({
            "failurePolicy": "Ignore",
            "variables": [{"name": "v", "expression": nested("1")}],
            "mutations": [json_patch(&expression)],
        });
        bind(&f, "heavy", "configmaps", spec).await;
        let object = json!({"metadata": {"name": "a"}, "data": {}});
        let refused = f.create(&CONFIGMAPS, Some("default"), object).await;
        let message = refused.unwrap_err().message;
        assert!(message.contains("denied request: "), "{message}");
    }
}

#[tokio::test]
async fn match_conditions_keep_a_policy_away() {
    let f = fixture().await;
    bind(
        &f,
        "marked",
        "configmaps",
        json!({
            "matchConditions": [{"name": "opted-in", "expression": "has(object.data.mark)"}],
            "mutations": [apply("Object{data: {'marked': 'yes'}}")],
        }),
    )
    .await;
    let plain = f
        .create(
            &CONFIGMAPS,
            Some("default"),
            json!({"metadata": {"name": "a"}, "data": {"x": "1"}}),
        )
        .await
        .unwrap();
    assert_eq!(plain["data"], json!({"x": "1"}));
    let marked = f
        .create(
            &CONFIGMAPS,
            Some("default"),
            json!({"metadata": {"name": "b"}, "data": {"mark": "1"}}),
        )
        .await
        .unwrap();
    assert_eq!(marked["data"], json!({"mark": "1", "marked": "yes"}));
}

#[tokio::test]
async fn a_policy_on_another_version_mutates_the_object_in_that_version() {
    static AUTOSCALERS_V1: GroupVersionResource =
        GroupVersionResource::from_static("autoscaling", "v1", "horizontalpodautoscalers");
    let f = fixture().await;
    f.create(
        &POLICIES,
        None,
        json!({"metadata": {"name": "widen"}, "spec": {
            "matchConstraints": {"resourceRules": [{
                "operations": ["CREATE"],
                "apiGroups": ["autoscaling"],
                "apiVersions": ["v2"],
                "resources": ["horizontalpodautoscalers"],
            }]},
            "reinvocationPolicy": "Never",
            "mutations": [json_patch(
                "[JSONPatch{op: 'replace', path: '/spec/maxReplicas', \
                 value: object.apiVersion == 'autoscaling/v2' ? 5 : 1}]",
            )],
        }}),
    )
    .await
    .unwrap();
    f.create(
        &BINDINGS,
        None,
        json!({"metadata": {"name": "widen-b"}, "spec": {"policyName": "widen"}}),
    )
    .await
    .unwrap();
    let created = f
        .create(
            &AUTOSCALERS_V1,
            Some("default"),
            json!({
                "apiVersion": "autoscaling/v1",
                "kind": "HorizontalPodAutoscaler",
                "metadata": {"name": "a"},
                "spec": {
                    "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "d"},
                    "maxReplicas": 3,
                },
            }),
        )
        .await
        .unwrap();
    assert_eq!(created["apiVersion"], "autoscaling/v1");
    assert_eq!(created["spec"]["maxReplicas"], 5);
}

#[tokio::test]
async fn a_policy_mutates_the_options_of_a_connect_request() {
    let f = fixture().await;
    f.create(
        &POLICIES,
        None,
        json!({"metadata": {"name": "shell"}, "spec": {
            "matchConstraints": {"resourceRules": [{
                "operations": ["CONNECT"],
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["pods/exec"],
            }]},
            "reinvocationPolicy": "Never",
            "mutations": [json_patch(
                "[JSONPatch{op: 'replace', path: '/command', value: ['rbash'] + object.command}]",
            )],
        }}),
    )
    .await
    .unwrap();
    f.create(
        &BINDINGS,
        None,
        json!({"metadata": {"name": "shell-b"}, "spec": {"policyName": "shell"}}),
    )
    .await
    .unwrap();
    let target = ResourceRef::namespaced(PODS.clone(), "default", "web").subresource("exec");
    let options = json!({"apiVersion": "v1", "kind": "PodExecOptions", "command": ["date"]});
    let admitted = f
        .registry
        .admit_connect(&f.user, &target, "PodExecOptions", options)
        .await
        .unwrap();
    assert_eq!(admitted["command"], json!(["rbash", "date"]));
}

#[tokio::test]
async fn a_number_a_policy_sets_is_an_integer_or_refused() {
    for (value, stored) in [("80.0", Some(80)), ("80.5", None), ("'80'", None)] {
        let f = fixture().await;
        let patch = format!(
            "[JSONPatch{{op: 'add', path: '/spec/activeDeadlineSeconds', value: {value}}}]"
        );
        bind(
            &f,
            "deadline",
            "pods",
            json!({"mutations": [json_patch(&patch)]}),
        )
        .await;
        let created = f.create(&PODS, Some("default"), pod("p")).await;
        match stored {
            Some(stored) => {
                let created = created.unwrap();
                assert_eq!(created["spec"]["activeDeadlineSeconds"], json!(stored));
            }
            None => assert_eq!(created.unwrap_err().code, 403, "{value}"),
        }
    }
}
