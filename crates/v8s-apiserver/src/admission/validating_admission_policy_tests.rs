use std::sync::Arc;

use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};

use super::manifests::tests::Files;
use super::tests::{CONFIGMAPS, Fixture, GIVEN_UP, PODS};
use super::*;
use crate::authz::{Attributes, Authorization, Authorizer};
use crate::registry::WriteOptions;

static POLICIES: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "validatingadmissionpolicies",
);
static BINDINGS: GroupVersionResource = GroupVersionResource::from_static(
    "admissionregistration.k8s.io",
    "v1",
    "validatingadmissionpolicybindings",
);

/// Allows reading secrets and nothing else.
struct SecretsReader;

impl Authorizer for SecretsReader {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        if attributes.resource == "secrets" && attributes.verb == "get" {
            Authorization::allow("")
        } else {
            Authorization::no_opinion("")
        }
    }
}

async fn fixture() -> Fixture {
    Fixture::new(vec![Step::asynchronous(
        ValidatingAdmissionPolicy::new(Arc::new(SecretsReader), None).unwrap(),
    )])
    .await
}

fn policy(spec: Value) -> Value {
    let mut spec = spec;
    if spec.get("matchConstraints").is_none() {
        spec["matchConstraints"] = json!({"resourceRules": [{
            "operations": ["CREATE", "UPDATE"],
            "apiGroups": [""],
            "apiVersions": ["v1"],
            "resources": ["configmaps"],
        }]});
    }
    json!({"metadata": {"name": "p"}, "spec": spec})
}

fn binding(spec: Value) -> Value {
    let mut spec = spec;
    spec["policyName"] = "p".into();
    if spec.get("validationActions").is_none() {
        spec["validationActions"] = json!(["Deny"]);
    }
    json!({"metadata": {"name": "b"}, "spec": spec})
}

fn map(name: &str, data: Value) -> Value {
    let mut map = json!({"metadata": {"name": name}});
    map["data"] = data;
    map
}

async fn bound(policy_spec: Value, binding_spec: Value) -> Fixture {
    let f = fixture().await;
    f.create(&POLICIES, None, policy(policy_spec))
        .await
        .unwrap();
    f.create(&BINDINGS, None, binding(binding_spec))
        .await
        .unwrap();
    f
}

const DENIED: &str = "configmaps \"a\" is forbidden: ValidatingAdmissionPolicy 'p' with binding 'b' denied request: ";

#[tokio::test]
async fn validations_decide_with_message_reason_and_code() {
    let cases = [
        (
            json!({"expression": "object.data.size == '1'"}),
            "failed expression: object.data.size == '1'",
            422,
        ),
        (
            json!({"expression": "object.data.size == '1'", "message": " too big "}),
            "too big",
            422,
        ),
        (
            json!({
                "expression": "object.data.size == '1'",
                "message": "static",
                "messageExpression": "'size is ' + object.data.size",
                "reason": "Forbidden",
            }),
            "size is 2",
            403,
        ),
        (
            json!({"expression": "object.data.size == '1'", "reason": "RequestEntityTooLarge"}),
            "failed expression: object.data.size == '1'",
            413,
        ),
        (
            json!({"expression": "object.data.absent == '1'"}),
            "expression 'object.data.absent == '1'' resulted in error: no such key: absent",
            422,
        ),
        (
            json!({"expression": "object.data.size =="}),
            "compilation error: ",
            422,
        ),
    ];
    for (validation, message, code) in cases {
        let f = bound(json!({"validations": [validation]}), json!({})).await;
        f.create(
            &CONFIGMAPS,
            Some("default"),
            map("ok", json!({"size": "1"})),
        )
        .await
        .ok();
        let refused = f
            .create(&CONFIGMAPS, Some("default"), map("a", json!({"size": "2"})))
            .await
            .unwrap_err();
        assert_eq!(refused.code, code, "{}", refused.message);
        let expected = format!("{DENIED}{message}");
        assert!(
            refused.message.starts_with(&expected),
            "{}",
            refused.message
        );
        // Other resources and namespaces without a binding are not affected.
        f.create(
            &super::tests::NAMESPACES,
            None,
            json!({"metadata": {"name": "free"}}),
        )
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn the_failure_policy_ignores_errors_but_not_failed_validations() {
    let f = bound(
        json!({
            "failurePolicy": "Ignore",
            "validations": [
                {"expression": "object.data.absent == '1'"},
                {"expression": "object.data.size == '1'"},
            ],
        }),
        json!({}),
    )
    .await;
    f.create(
        &CONFIGMAPS,
        Some("default"),
        map("ok", json!({"size": "1"})),
    )
    .await
    .unwrap();
    let refused = f
        .create(&CONFIGMAPS, Some("default"), map("a", json!({"size": "2"})))
        .await
        .unwrap_err();
    assert!(
        refused
            .message
            .ends_with("failed expression: object.data.size == '1'")
    );
}

#[tokio::test]
async fn an_evaluation_that_is_given_up_refuses_whatever_the_failure_policy() {
    for spec in [
        json!({"validations": [{"expression": GIVEN_UP}]}),
        json!({
            "matchConditions": [{"name": "c", "expression": GIVEN_UP}],
            "validations": [{"expression": "false"}],
        }),
    ] {
        let mut spec = spec;
        spec["failurePolicy"] = "Ignore".into();
        let f = bound(spec, json!({})).await;
        let refused = f
            .create(&CONFIGMAPS, Some("default"), map("a", json!({})))
            .await
            .unwrap_err();
        assert!(refused.message.starts_with(DENIED), "{}", refused.message);
    }
}

#[tokio::test]
async fn warn_and_audit_actions_do_not_refuse() {
    let f = bound(
        json!({
            "validations": [{"expression": "false", "message": "never"}],
            "auditAnnotations": [
                {"key": "who", "valueExpression": "'by ' + request.userInfo.username"},
                {"key": "none", "valueExpression": "null"},
            ],
        }),
        json!({"validationActions": ["Warn", "Audit"]}),
    )
    .await;
    let scope = ResourceScope {
        gvr: CONFIGMAPS.clone(),
        namespace: Some("default".into()),
    };
    let written = f
        .registry
        .create(
            &f.user,
            &scope,
            map("a", json!({})).to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        written.warnings,
        ["Validation failed for ValidatingAdmissionPolicy 'p' with binding 'b': never"]
    );
    let annotation = |key: &str| {
        written
            .audit_annotations
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(annotation("p/who"), Some(format!("by {}", f.user.name)));
    assert_eq!(annotation("p/none"), None);
    let failures: Value = serde_json::from_str(
        &annotation("validation.policy.admission.k8s.io/validation_failure").unwrap(),
    )
    .unwrap();
    assert_eq!(
        failures,
        json!([{
            "message": "never",
            "policy": "p",
            "binding": "b",
            "expressionIndex": 0,
            "validationActions": ["Warn", "Audit"],
        }])
    );
}

#[tokio::test]
async fn variables_match_conditions_namespace_and_authorizer_are_available() {
    let f = bound(
        json!({
            "matchConditions": [{"name": "labelled", "expression": "has(object.metadata.labels)"}],
            "variables": [
                {"name": "size", "expression": "int(object.data.size)"},
                {"name": "double", "expression": "variables.size * 2"},
            ],
            "validations": [
                {"expression": "variables.double <= 4", "messageExpression": "'double is ' + string(variables.double)"},
                {"expression": "namespaceObject.metadata.name == 'default'"},
                {"expression": "authorizer.group('').resource('secrets').check('get').allowed()"},
                {"expression": "!authorizer.group('').resource('secrets').check('delete').allowed()"},
                {"expression": "request.operation == 'CREATE' && oldObject == null"},
            ],
        }),
        json!({}),
    )
    .await;
    let labelled = |name: &str, size: &str| {
        let mut body = map(name, json!({"size": size}));
        body["metadata"]["labels"] = json!({"x": "y"});
        body
    };
    f.create(&CONFIGMAPS, Some("default"), labelled("ok", "2"))
        .await
        .unwrap();
    let refused = f
        .create(&CONFIGMAPS, Some("default"), labelled("a", "3"))
        .await
        .unwrap_err();
    assert_eq!(refused.message, format!("{DENIED}double is 6"));
    // Without labels the match condition keeps the policy away.
    f.create(&CONFIGMAPS, Some("default"), map("b", json!({"size": "3"})))
        .await
        .unwrap();
}

#[tokio::test]
async fn parameters_come_from_the_bound_objects() {
    let policy_spec = json!({
        "paramKind": {"apiVersion": "v1", "kind": "ConfigMap"},
        "matchConstraints": {
            "resourceRules": [{
                "operations": ["CREATE"],
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["configmaps"],
            }],
            "objectSelector": {"matchLabels": {"checked": "yes"}},
        },
        "validations": [{
            "expression": "int(object.data.size) <= int(params.data.max)",
            "messageExpression": "'max is ' + params.data.max",
        }],
    });
    let checked = |name: &str, size: &str| {
        let mut body = map(name, json!({"size": size}));
        body["metadata"]["labels"] = json!({"checked": "yes"});
        body
    };

    let f = bound(
        policy_spec.clone(),
        json!({"paramRef": {"name": "limits", "namespace": "kube-system", "parameterNotFoundAction": "Deny"}}),
    )
    .await;
    let refused = f
        .create(&CONFIGMAPS, Some("default"), checked("a", "1"))
        .await
        .unwrap_err();
    assert_eq!(
        refused.message,
        format!(
            "{DENIED}failed to configure binding: no params found for policy binding with `Deny` \
             parameterNotFoundAction"
        )
    );
    f.create(
        &CONFIGMAPS,
        Some("kube-system"),
        map("limits", json!({"max": "5"})),
    )
    .await
    .unwrap();
    f.create(&CONFIGMAPS, Some("default"), checked("ok", "5"))
        .await
        .unwrap();
    let refused = f
        .create(&CONFIGMAPS, Some("default"), checked("a", "6"))
        .await
        .unwrap_err();
    assert_eq!(refused.message, format!("{DENIED}max is 5"));

    // By selector every selected object is a parameter; none found and allowed means
    // nothing is evaluated.
    let f = bound(
        policy_spec,
        json!({"paramRef": {"selector": {"matchLabels": {"limit": "yes"}}, "parameterNotFoundAction": "Allow"}}),
    )
    .await;
    f.create(&CONFIGMAPS, Some("default"), checked("free", "100"))
        .await
        .unwrap();
    for (name, max) in [("l1", "9"), ("l2", "3")] {
        let mut limit = map(name, json!({"max": max}));
        limit["metadata"]["labels"] = json!({"limit": "yes"});
        f.create(&CONFIGMAPS, Some("default"), limit).await.unwrap();
    }
    let refused = f
        .create(&CONFIGMAPS, Some("default"), checked("a", "4"))
        .await
        .unwrap_err();
    assert_eq!(refused.message, format!("{DENIED}max is 3"));
}

#[tokio::test]
async fn bindings_narrow_and_unbound_policies_do_nothing() {
    let f = fixture().await;
    f.create(
        &POLICIES,
        None,
        policy(json!({"validations": [{"expression": "false"}]})),
    )
    .await
    .unwrap();
    f.create(&CONFIGMAPS, Some("default"), map("unbound", json!({})))
        .await
        .unwrap();
    f.create(
        &BINDINGS,
        None,
        binding(json!({"matchResources": {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
        }})),
    )
    .await
    .unwrap();
    f.create(&CONFIGMAPS, Some("default"), map("elsewhere", json!({})))
        .await
        .unwrap();
    assert!(
        f.create(&CONFIGMAPS, Some("kube-system"), map("a", json!({})))
            .await
            .is_err()
    );
    // The policy objects themselves stay writable.
    f.delete(&BINDINGS, None, "b").await.unwrap();
    f.create(&CONFIGMAPS, Some("kube-system"), map("a", json!({})))
        .await
        .unwrap();
}

static AUTOSCALERS_V1: GroupVersionResource =
    GroupVersionResource::from_static("autoscaling", "v1", "horizontalpodautoscalers");

fn autoscaler(name: &str) -> Value {
    json!({
        "apiVersion": "autoscaling/v1",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": name},
        "spec": {
            "scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment", "name": "d"},
            "maxReplicas": 3,
        },
    })
}

fn of_autoscalers_v2(match_policy: &str) -> Value {
    json!({
        "matchPolicy": match_policy,
        "resourceRules": [{
            "operations": ["CREATE"],
            "apiGroups": ["autoscaling"],
            "apiVersions": ["v2"],
            "resources": ["horizontalpodautoscalers"],
        }],
    })
}

#[tokio::test]
async fn a_policy_on_another_version_sees_the_request_converted() {
    let f = bound(
        json!({
            "matchConstraints": of_autoscalers_v2("Equivalent"),
            "validations": [{
                "expression": "false",
                "messageExpression": "object.apiVersion + ' asked as ' + request.kind.version",
            }],
        }),
        json!({}),
    )
    .await;
    let refused = f
        .create(&AUTOSCALERS_V1, Some("default"), autoscaler("a"))
        .await
        .unwrap_err();
    assert!(
        refused.message.ends_with("autoscaling/v2 asked as v2"),
        "{}",
        refused.message
    );
}

#[tokio::test]
async fn an_exact_policy_ignores_other_versions() {
    let f = bound(
        json!({
            "matchConstraints": of_autoscalers_v2("Exact"),
            "validations": [{"expression": "false"}],
        }),
        json!({}),
    )
    .await;
    f.create(&AUTOSCALERS_V1, Some("default"), autoscaler("a"))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_policy_decides_about_connecting_to_a_pod() {
    let f = bound(
        json!({
            "matchConstraints": {"resourceRules": [{
                "operations": ["CONNECT"],
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "resources": ["pods/exec"],
            }]},
            "validations": [{
                "expression": "object.command[0] != 'sh'",
                "messageExpression": "'no ' + object.command[0] + ' in ' + request.name",
            }],
        }),
        json!({}),
    )
    .await;
    let exec = |command: &str| {
        let options = json!({"apiVersion": "v1", "kind": "PodExecOptions", "command": [command]});
        let target = ResourceRef::namespaced(PODS.clone(), "default", "web").subresource("exec");
        let registry = &f.registry;
        let user = &f.user;
        async move {
            registry
                .admit_connect(user, &target, "PodExecOptions", options)
                .await
        }
    };
    exec("date").await.unwrap();
    let refused = exec("sh").await.unwrap_err();
    assert!(
        refused.message.ends_with("denied request: no sh in web"),
        "{}",
        refused.message
    );

    // The rule names one subresource: another one is not the policy's.
    let target = ResourceRef::namespaced(PODS.clone(), "default", "web").subresource("attach");
    let options = json!({"apiVersion": "v1", "kind": "PodAttachOptions"});
    f.registry
        .admit_connect(&f.user, &target, "PodAttachOptions", options)
        .await
        .unwrap();
}

#[test]
fn a_denial_is_answered_by_its_reason() {
    use v8s_api::status::Reason;

    use super::validating_admission_policy::denial_answer;

    assert!(matches!(
        denial_answer("Unauthorized"),
        (Reason::Unauthorized, 401)
    ));
    assert!(matches!(
        denial_answer("Forbidden"),
        (Reason::Forbidden, 403)
    ));
    assert!(matches!(
        denial_answer("RequestEntityTooLarge"),
        (Reason::RequestEntityTooLarge, 413)
    ));
    assert!(matches!(denial_answer("Invalid"), (Reason::Invalid, 422)));
    assert!(matches!(denial_answer(""), (Reason::Invalid, 422)));
}

#[tokio::test]
async fn policies_in_files_protect_those_of_the_api() {
    let files = Files::new("policies");
    let object = |kind: &str, name: &str, spec: Value| {
        json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": kind,
            "metadata": {"name": name},
            "spec": spec,
        })
    };
    let guard = object(
        "ValidatingAdmissionPolicy",
        "guard.static.k8s.io",
        json!({
            "matchConstraints": {"resourceRules": [{
                "operations": ["CREATE"],
                "apiGroups": ["admissionregistration.k8s.io"],
                "apiVersions": ["v1"],
                "resources": ["validatingadmissionpolicies"],
            }]},
            "validations": [{"expression": "object.metadata.name != 'bad'"}],
        }),
    );
    let bind = |spec: Value| {
        let spec = binding(spec)["spec"].clone();
        object("ValidatingAdmissionPolicyBinding", "b.static.k8s.io", spec)
    };
    let write = |objects: &[&Value]| {
        let list = json!({"apiVersion": "v1", "kind": "List", "items": objects});
        files.write("a.json", &list.to_string());
    };
    let make = || ValidatingAdmissionPolicy::new(Arc::new(SecretsReader), Some(files.open()));

    let mut bound = bind(json!({}));
    bound["spec"]["policyName"] = "guard.static.k8s.io".into();
    write(&[&guard, &bound]);
    let f = Fixture::new(vec![Step::asynchronous(make().unwrap())]).await;
    let spec = json!({"validations": [{"expression": "true"}]});
    f.create(&POLICIES, None, policy(spec.clone()))
        .await
        .unwrap();
    let named = |name: &str| {
        let mut policy = policy(spec.clone());
        policy["metadata"]["name"] = name.into();
        policy
    };
    let refused = f.create(&POLICIES, None, named("bad")).await.unwrap_err();
    assert!(
        refused
            .message
            .contains("'guard.static.k8s.io' with binding 'b.static.k8s.io' denied request"),
        "{refused:?}"
    );
    let refused = f
        .create(&POLICIES, None, named("other.static.k8s.io"))
        .await
        .unwrap_err();
    assert_eq!(refused.code, 422);
    assert!(
        refused.message.contains("are reserved for static"),
        "{refused:?}"
    );

    let refused = |objects: &[&Value]| {
        write(objects);
        make().err().unwrap()
    };
    assert!(refused(&[&bound]).contains("does not exist in the manifest directory"));
    let mut with_params = bound.clone();
    with_params["spec"]["paramRef"] = json!({"name": "x", "parameterNotFoundAction": "Deny"});
    assert!(refused(&[&guard, &with_params]).contains("spec.paramRef is not supported"));
    let mut with_params = guard.clone();
    with_params["spec"]["paramKind"] = json!({"apiVersion": "v1", "kind": "ConfigMap"});
    assert!(refused(&[&with_params]).contains("spec.paramKind is not supported"));
}
