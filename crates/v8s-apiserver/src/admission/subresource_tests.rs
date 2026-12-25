//! What admission is told about a request comes from its path, whatever its body says.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::patch::MERGE_PATCH;
use v8s_api::status::Status;

use super::tests::{Fixture, NAMESPACES, PODS, csr, pod};
use super::*;
use crate::limits::due_in;
use crate::registry::WriteOptions;

const GROUP: &str = "admissionregistration.k8s.io";

static POLICIES: GroupVersionResource =
    GroupVersionResource::from_static(GROUP, "v1", "validatingadmissionpolicies");
static BINDINGS: GroupVersionResource =
    GroupVersionResource::from_static(GROUP, "v1", "validatingadmissionpolicybindings");
static ACCOUNTS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "serviceaccounts");
static CONTROLLERS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "replicationcontrollers");
static NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
static EVENTS: GroupVersionResource =
    GroupVersionResource::from_static("events.k8s.io", "v1", "events");
static CSRS: GroupVersionResource =
    GroupVersionResource::from_static("certificates.k8s.io", "v1", "certificatesigningrequests");
static CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaims");

const DENIED: &str = "with binding 'b' denied request: ";

struct Nobody;

impl Authorizer for Nobody {
    fn authorize(&self, _: &Attributes<'_>) -> Authorization {
        Authorization::no_opinion("")
    }
}

async fn fixture() -> Fixture {
    Fixture::new(vec![Step::asynchronous(
        ValidatingAdmissionPolicy::new(Arc::new(Nobody), None).unwrap(),
    )])
    .await
}

/// Refuses every request `rules` select; `message` is what the refusal says.
async fn deny(f: &Fixture, match_policy: &str, rules: &Value, message: &str) {
    let policy = json!({
        "metadata": {"name": "p"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"matchPolicy": match_policy, "resourceRules": [rules]},
            "validations": [{"expression": "false", "messageExpression": message}],
        },
    });
    f.create(&POLICIES, None, policy).await.unwrap();
    let binding = json!({
        "metadata": {"name": "b"},
        "spec": {"policyName": "p", "validationActions": ["Deny"]},
    });
    f.create(&BINDINGS, None, binding).await.unwrap();
}

async fn deny_everything(f: &Fixture) {
    let rules = json!({
        "operations": ["*"],
        "apiGroups": ["*"],
        "apiVersions": ["*"],
        "resources": ["*/*"],
    });
    deny(f, "Equivalent", &rules, "'no ' + request.kind.kind").await;
}

fn target(gvr: &GroupVersionResource, name: &str, subresource: &str) -> ResourceRef {
    let namespaced = ![&NAMESPACES, &NODES, &CSRS].contains(&gvr);
    ResourceScope {
        gvr: gvr.clone(),
        namespace: namespaced.then(|| "default".into()),
    }
    .object(name)
    .subresource(subresource)
}

fn typed(body: &Value, api_version: &str, kind: &str) -> Value {
    let mut body = body.clone();
    body["apiVersion"] = api_version.into();
    body["kind"] = kind.into();
    body
}

fn untyped(body: &Value) -> Value {
    let mut body = body.clone();
    let fields = body.as_object_mut().unwrap();
    fields.remove("apiVersion");
    fields.remove("kind");
    body
}

/// The configuration of admission itself, which no webhook and no policy sees.
fn disguises(body: &Value) -> Vec<Value> {
    [
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
        "MutatingAdmissionPolicy",
        "MutatingAdmissionPolicyBinding",
        "ValidatingWebhookConfiguration",
        "MutatingWebhookConfiguration",
    ]
    .iter()
    .map(|kind| typed(body, &format!("{GROUP}/v1"), kind))
    .collect()
}

fn assert_denied(answer: Result<Value, Status>, kind: &str, what: &ResourceRef) {
    let refused = answer.unwrap_err();
    assert!(
        refused.message.contains(&format!("{DENIED}no {kind}")),
        "{what:?}: {}",
        refused.message
    );
}

async fn post(f: &Fixture, target: &ResourceRef, body: &Value) -> Result<Value, Status> {
    let options = WriteOptions::default();
    let body = body.to_string();
    f.registry
        .create_subresource(&f.user, target, body.as_bytes(), &options)
        .await
        .map(|written| serde_json::from_slice(&written.object).unwrap())
}

async fn put(f: &Fixture, target: &ResourceRef, body: &Value) -> Result<Value, Status> {
    let options = WriteOptions::default();
    let body = body.to_string();
    f.registry
        .update(&f.user, target, body.as_bytes(), &options)
        .await
        .map(|written| serde_json::from_slice(&written.object).unwrap())
}

async fn merge(f: &Fixture, target: &ResourceRef, patch: &Value) -> Result<Value, Status> {
    let options = WriteOptions::default();
    let patch = patch.to_string();
    f.registry
        .patch(
            &f.user,
            target,
            MERGE_PATCH,
            patch.as_bytes(),
            None,
            &options,
        )
        .await
        .map(|written| serde_json::from_slice(&written.object).unwrap())
}

fn workload(name: &str) -> Value {
    json!({
        "metadata": {"name": name},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"a": "b"}},
            "template": {
                "metadata": {"labels": {"a": "b"}},
                "spec": {"containers": [{"name": "c", "image": "i"}]},
            },
        },
    })
}

#[tokio::test]
async fn a_created_subresource_is_judged_whatever_its_body_claims_to_be() {
    let f = fixture().await;
    f.create(&PODS, Some("default"), pod("a")).await.unwrap();
    let account = json!({"metadata": {"name": "a"}});
    f.create(&ACCOUNTS, Some("default"), account).await.unwrap();
    deny_everything(&f).await;

    let named = json!({"metadata": {"name": "a"}});
    let binding = json!({"metadata": {"name": "a"}, "target": {"kind": "Node", "name": "n"}});
    let request = json!({"spec": {"expirationSeconds": 600}});
    for (gvr, subresource, api_version, kind, body) in [
        (&PODS, "binding", "v1", "Binding", &binding),
        (&PODS, "eviction", "policy/v1", "Eviction", &named),
        (
            &ACCOUNTS,
            "token",
            "authentication.k8s.io/v1",
            "TokenRequest",
            &request,
        ),
    ] {
        let target = target(gvr, "a", subresource);
        for body in [body.clone(), typed(body, api_version, kind)] {
            assert_denied(post(&f, &target, &body).await, kind, &target);
        }
        for body in disguises(body) {
            assert_eq!(post(&f, &target, &body).await.unwrap_err().code, 400);
        }
        for (api_version, kind) in [("example.com/v1", kind), (api_version, "Pod")] {
            let other = typed(body, api_version, kind);
            assert_eq!(post(&f, &target, &other).await.unwrap_err().code, 400);
        }
    }
    let old = typed(&named, "policy/v1beta1", "Eviction");
    let refused = post(&f, &target(&PODS, "a", "eviction"), &old).await;
    assert_eq!(refused.unwrap_err().code, 400);
    let unknown = post(&f, &target(&PODS, "a", "bindings"), &named).await;
    assert_eq!(unknown.unwrap_err().code, 404);
}

#[tokio::test]
async fn an_updated_subresource_is_judged_whatever_its_body_claims_to_be() {
    let f = fixture().await;
    let apps = |resource| GroupVersionResource::from_static("apps", "v1", resource);
    let mut controller = workload("a");
    controller["spec"]["selector"] = json!({"a": "b"});
    let mut stateful = workload("a");
    stateful["spec"]["serviceName"] = "s".into();
    let request = csr("a", "example.com/signer", &["team"], "alice");
    let named = || json!({"metadata": {"name": "a"}});
    let claim = json!({"metadata": {"name": "a"}, "spec": {}});
    let cases: [(GroupVersionResource, Value, &[&str]); 9] = [
        (
            PODS.clone(),
            pod("a"),
            &["status", "ephemeralcontainers", "resize"],
        ),
        (NODES.clone(), named(), &["status"]),
        (NAMESPACES.clone(), named(), &["status", "finalize"]),
        (CONTROLLERS.clone(), controller, &["status", "scale"]),
        (apps("deployments"), workload("a"), &["status", "scale"]),
        (apps("replicasets"), workload("a"), &["status", "scale"]),
        (apps("statefulsets"), stateful, &["status", "scale"]),
        (CSRS.clone(), request, &["status", "approval"]),
        (CLAIMS.clone(), claim, &["status"]),
    ];
    for (gvr, body, _) in &cases {
        let namespace = target(gvr, "a", "").namespace;
        f.create(gvr, namespace.as_deref(), body.clone())
            .await
            .unwrap();
    }
    deny_everything(&f).await;

    for (gvr, _, subresources) in &cases {
        let own = f.registry.resource(gvr).unwrap().gvk.kind.to_string();
        for subresource in *subresources {
            let target = target(gvr, "a", subresource);
            let kind = if *subresource == "scale" {
                "Scale"
            } else {
                own.as_str()
            };
            let body: Value = serde_json::from_slice(&f.registry.get(&target).unwrap()).unwrap();
            for body in [body.clone(), untyped(&body)] {
                assert_denied(put(&f, &target, &body).await, kind, &target);
            }
            for body in disguises(&body) {
                assert_eq!(put(&f, &target, &body).await.unwrap_err().code, 400);
            }
            let labelled = json!({"metadata": {"labels": {"c": "d"}}});
            assert_denied(merge(&f, &target, &labelled).await, kind, &target);
            for patch in disguises(&labelled) {
                assert_eq!(merge(&f, &target, &patch).await.unwrap_err().code, 400);
            }
        }
    }
}

#[tokio::test]
async fn a_scale_is_judged_as_the_scale_it_is() {
    let f = fixture().await;
    let deployments = GroupVersionResource::from_static("apps", "v1", "deployments");
    f.create(&deployments, Some("default"), workload("a"))
        .await
        .unwrap();
    let rules = json!({
        "operations": ["UPDATE"],
        "apiGroups": ["apps"],
        "apiVersions": ["v1"],
        "resources": ["deployments/scale"],
    });
    let message = "request.kind.group + ' ' + request.requestKind.kind + ' ' + object.kind \
                   + ' ' + string(oldObject.spec.replicas) + ' ' + string(object.spec.replicas)";
    deny(&f, "Equivalent", &rules, message).await;
    let target = target(&deployments, "a", "scale");
    let scale = json!({"metadata": {"name": "a"}, "spec": {"replicas": 3}});
    for refused in [
        put(&f, &target, &scale).await,
        merge(&f, &target, &json!({"spec": {"replicas": 3}})).await,
    ] {
        let refused = refused.unwrap_err();
        assert!(
            refused
                .message
                .ends_with(&format!("{DENIED}autoscaling Scale Scale 1 3")),
            "{}",
            refused.message
        );
    }
    let mut wrong = scale;
    wrong["spec"]["replicas"] = "3".into();
    assert_eq!(put(&f, &target, &wrong).await.unwrap_err().code, 400);
}

fn event(name: &str) -> Value {
    json!({
        "metadata": {"name": name, "namespace": "default"},
        "eventTime": "2026-01-01T00:00:00.000000Z",
        "note": "said",
        "reportingController": "ctl",
        "reportingInstance": "ctl-0",
        "action": "Testing",
        "reason": "Tested",
        "type": "Normal",
        "regarding": {"kind": "Pod", "name": "p", "namespace": "default"},
    })
}

fn events_of(group: &str) -> Value {
    json!({
        "operations": ["CREATE", "UPDATE", "DELETE"],
        "apiGroups": [group],
        "apiVersions": ["v1"],
        "resources": ["events"],
    })
}

#[tokio::test]
async fn an_event_is_judged_in_the_group_it_is_written_through() {
    let shown = "request.requestKind.group + '/' + request.kind.group + ' ' \
                 + (request.operation == 'DELETE' ? oldObject : object).";
    for (match_policy, group, field, seen) in [
        ("Exact", "events.k8s.io", "note", true),
        ("Exact", "", "message", false),
        ("Equivalent", "events.k8s.io", "note", true),
        ("Equivalent", "", "message", true),
    ] {
        let f = fixture().await;
        f.create(&EVENTS, Some("default"), event("old"))
            .await
            .unwrap();
        let message = format!("{shown}{field}");
        deny(&f, match_policy, &events_of(group), &message).await;
        let old = ResourceRef::namespaced(EVENTS.clone(), "default", "old");
        let labels = json!({"a": "b"});
        let mut changed = event("old");
        changed["metadata"]["labels"] = labels.clone();
        let everything = ListOptions::default();
        let answers = [
            f.create(&EVENTS, Some("default"), event("new")).await,
            put(&f, &old, &changed).await,
            merge(&f, &old, &json!({"metadata": {"annotations": labels}})).await,
            f.registry
                .delete_collection(
                    &f.user,
                    &old.scope(),
                    &everything,
                    &DeleteOptions::default(),
                )
                .await
                .map(|deleted| deleted.len().into()),
        ];
        for answer in answers {
            if seen {
                let refused = answer.unwrap_err();
                let expected = format!("{DENIED}events.k8s.io/{group} said");
                assert!(refused.message.ends_with(&expected), "{}", refused.message);
            } else {
                answer.unwrap();
            }
        }
        let left = f.registry.list(&old.scope(), &everything).unwrap();
        assert_eq!(left.items.len(), usize::from(seen));
    }
    let f = fixture().await;
    for (api_version, kind) in [("v1", "Event"), ("events.k8s.io/v1", "Pod")] {
        let other = typed(&event("a"), api_version, kind);
        let refused = f.create(&EVENTS, Some("default"), other).await;
        assert_eq!(refused.unwrap_err().code, 400);
    }
}

#[tokio::test]
async fn a_write_that_is_admitted_too_late_is_not_made() {
    let f = fixture().await;
    let namespace = Some("default");
    f.create(&PODS, namespace, pod("a")).await.unwrap();
    let account = json!({"metadata": {"name": "a"}});
    f.create(&ACCOUNTS, namespace, account).await.unwrap();
    let revision = f.registry.revision();

    let named = json!({"metadata": {"name": "a"}});
    let labelled = json!({"metadata": {"name": "a", "labels": {"b": "c"}}});
    let bind = json!({"metadata": {"name": "a"}, "target": {"name": "n"}});
    let late = async {
        let ended = |answer: Result<Value, Status>| {
            assert_eq!(answer.unwrap_err().code, 504);
        };
        ended(f.create(&PODS, namespace, pod("b")).await);
        ended(f.update(&ACCOUNTS, namespace, labelled).await);
        ended(f.delete(&PODS, namespace, "a").await.map(|()| Value::Null));
        for (gvr, subresource, body) in [
            (&PODS, "binding", &bind),
            (&PODS, "eviction", &named),
            (&ACCOUNTS, "token", &json!({})),
        ] {
            ended(post(&f, &target(gvr, "a", subresource), body).await);
        }
    };
    due_in(Duration::ZERO, late).await;
    assert_eq!(f.registry.revision(), revision);
    f.delete(&PODS, namespace, "a").await.unwrap();
}
