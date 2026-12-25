use serde_json::json;

use super::*;
use crate::remote::testing::{Server, temporary};

fn document(authorizers: &Value) -> String {
    json!({
        "apiVersion": "apiserver.config.k8s.io/v1",
        "kind": "AuthorizationConfiguration",
        "authorizers": authorizers,
    })
    .to_string()
}

fn kinds(links: &[Link]) -> Vec<&'static str> {
    let kind = |link: &Link| match link {
        Link::AlwaysDeny => "AlwaysDeny",
        Link::Node => "Node",
        Link::Rbac => "RBAC",
        Link::Webhook(_) => "Webhook",
    };
    links.iter().map(kind).collect()
}

fn refusal(authorizers: &Value) -> String {
    chain(document(authorizers).as_bytes())
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default()
}

#[test]
fn authorizers() {
    let links = |authorizers: Value| {
        chain(document(&authorizers).as_bytes())
            .map(|(links, _)| kinds(&links))
            .map_err(|e| e.to_string())
    };
    assert_eq!(
        links(json!([{"type": "Node", "name": "node"}, {"type": "RBAC", "name": "rbac"}])),
        Ok(vec!["Node", "RBAC"])
    );
    assert_eq!(
        links(json!([{"type": "AlwaysDeny", "name": "alwaysdeny"}])),
        Ok(vec!["AlwaysDeny"])
    );
    for (authorizers, message) in [
        (
            json!([]),
            "authorizers: Required value: at least one authorization mode must be defined",
        ),
        (
            json!([{"name": "a"}]),
            "authorizers[0].type: Required value",
        ),
        (
            json!([{"type": "Foo", "name": "foo"}]),
            "authorizers[0].type: Unsupported value: \"Foo\"",
        ),
        (
            json!([{"type": "AlwaysAllow", "name": "alwaysallow"}]),
            "authorizers[0].type: Unsupported value: \"AlwaysAllow\"",
        ),
        (
            json!([{"type": "RBAC", "name": "rbac"}, {"type": "RBAC", "name": "b"}]),
            "authorizers[1].type: Duplicate value: \"RBAC\"",
        ),
        (
            json!([{"type": "RBAC"}]),
            "authorizers[0].name: Required value",
        ),
        (
            json!([{"type": "RBAC", "name": "other"}]),
            "expected name rbac for authorizer RBAC",
        ),
        (
            json!([{"type": "RBAC", "name": "RBAC"}]),
            "authorizer name is invalid",
        ),
        (
            json!([{"type": "Node", "name": "node", "webhook": {}}]),
            "may only be specified when type=Webhook",
        ),
        (
            json!([{"type": "Webhook", "name": "a"}]),
            "authorizers[0].webhook: Required value: required when type=Webhook",
        ),
        (
            json!([{"type": "RBAC", "name": "rbac", "extra": 1}]),
            "unknown field `extra`",
        ),
    ] {
        let error = refusal(&authorizers);
        assert!(error.contains(message), "{authorizers}: {error}");
    }
}

/// A webhook entry that is valid, for a test to alter.
fn webhook(kubeconfig: &Path) -> Value {
    json!({
        "timeout": "5s",
        "authorizedTTL": "5m",
        "unauthorizedTTL": "30s",
        "failurePolicy": "NoOpinion",
        "subjectAccessReviewVersion": "v1",
        "matchConditionSubjectAccessReviewVersion": "v1",
        "connectionInfo": {
            "type": "KubeConfigFile",
            "kubeConfigFile": kubeconfig.to_str().unwrap(),
        },
        "matchConditions": [{"expression": "request.user == 'admin'"}],
    })
}

#[tokio::test]
async fn webhooks_stand_where_they_are_named() {
    let server = Server::start(|_| (200, Value::Null)).await;
    let file = server.kubeconfig("/authorize");
    let hook = |name: &str| json!({"type": "Webhook", "name": name, "webhook": webhook(&file)});
    let document = document(&json!([
        hook("first"),
        {"type": "Node", "name": "node"},
        hook("second"),
        hook("third"),
        {"type": "RBAC", "name": "rbac"},
        hook("last"),
    ]));
    let (links, _) = chain(document.as_bytes()).unwrap();
    assert_eq!(
        kinds(&links),
        ["Webhook", "Node", "Webhook", "Webhook", "RBAC", "Webhook"]
    );
}

#[tokio::test]
async fn webhook_settings() {
    let server = Server::start(|_| (200, Value::Null)).await;
    let file = server.kubeconfig("/");
    let long = "x".repeat(4);
    let many: Vec<Value> = (0..65)
        .map(|i| json!({"expression": format!("request.user == '{i}{long}'")}))
        .collect();
    for (field, value, message) in [
        ("timeout", json!(null), "timeout: Required value"),
        ("timeout", json!("0s"), "timeout: Required value"),
        ("timeout", json!("60s"), "must be > 0s and <= 30s"),
        ("timeout", json!("-1s"), "must be > 0s and <= 30s"),
        (
            "authorizedTTL",
            json!("-1s"),
            "authorizedTTL: Invalid value",
        ),
        (
            "unauthorizedTTL",
            json!("-1s"),
            "unauthorizedTTL: Invalid value",
        ),
        ("subjectAccessReviewVersion", json!(""), "Required value"),
        (
            "subjectAccessReviewVersion",
            json!("v2beta1"),
            "supported values: \"v1\", \"v1beta1\"",
        ),
        (
            "matchConditionSubjectAccessReviewVersion",
            json!(""),
            "required if match conditions are specified",
        ),
        (
            "matchConditionSubjectAccessReviewVersion",
            json!("v1beta1"),
            "supported values: \"v1\"",
        ),
        ("failurePolicy", json!(""), "failurePolicy: Required value"),
        (
            "failurePolicy",
            json!("AlwaysAllow"),
            "supported values: \"NoOpinion\", \"Deny\"",
        ),
        ("connectionInfo", json!({}), "connectionInfo.type: Required"),
        (
            "connectionInfo",
            json!({"type": "InClusterConfig"}),
            "the server does not run in a pod",
        ),
        (
            "connectionInfo",
            json!({"type": "KubeConfigFile"}),
            "kubeConfigFile: Required value",
        ),
        (
            "connectionInfo",
            json!({"type": "KubeConfigFile", "kubeConfigFile": "relative"}),
            "must be an absolute path",
        ),
        (
            "connectionInfo",
            json!({"type": "KubeConfigFile", "kubeConfigFile": "/not/there"}),
            "error loading file",
        ),
        (
            "connectionInfo",
            json!({"type": "KubeConfigFile", "kubeConfigFile": "/"}),
            "must be a regular file",
        ),
        (
            "conditionsReview",
            json!({"version": "v1alpha1"}),
            "the ConditionalAuthorization feature gate must be on",
        ),
        (
            "matchConditions",
            json!([{"expression": " "}]),
            "matchConditions[0].expression: Required value",
        ),
        (
            "matchConditions",
            json!([{"expression": "request.user == 'a'"}, {"expression": "request.user == 'a'"}]),
            "matchConditions[1].expression: Duplicate value",
        ),
        (
            "matchConditions",
            json!([{"expression": "request.user"}]),
            "must evaluate to bool",
        ),
        ("matchConditions", json!(many), "Too many: 65"),
    ] {
        let mut altered = webhook(&file);
        altered[field] = value;
        let error = refusal(&json!([{"type": "Webhook", "name": "a", "webhook": altered}]));
        assert!(error.contains(message), "{field}: {error}");
    }
}

#[test]
fn a_reload_may_not_drop_a_built_in_authorizer() {
    let both = document(&json!([
        {"type": "Node", "name": "node"},
        {"type": "RBAC", "name": "rbac"},
    ]));
    let file = temporary(&both);
    let (config, links) = AuthorizationConfig::open(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    assert_eq!(kinds(&links), ["Node", "RBAC"]);
    let fewer = document(&json!([{"type": "RBAC", "name": "rbac"}]));
    let error = reload(fewer.as_bytes(), &config.required).err().unwrap();
    assert_eq!(error.to_string(), "missing required types: [Node]");
    let swapped = document(&json!([
        {"type": "RBAC", "name": "rbac"},
        {"type": "Node", "name": "node"},
    ]));
    let links = reload(swapped.as_bytes(), &config.required).unwrap_or_default();
    assert_eq!(kinds(&links), ["RBAC", "Node"]);
}

#[tokio::test]
async fn a_reload_waits_for_the_kubeconfig_it_names() {
    let server = Server::start(|_| (200, Value::Null)).await;
    let kubeconfig = server.kubeconfig("/authorize");
    let content = std::fs::read(&kubeconfig).unwrap();
    let rbac = json!({"type": "RBAC", "name": "rbac"});
    let path = temporary(&document(&json!([rbac])));
    let (mut config, _) = AuthorizationConfig::open(&path).unwrap();
    std::fs::remove_file(&kubeconfig).unwrap();
    let hook = json!({"type": "Webhook", "name": "hook", "webhook": webhook(&kubeconfig)});
    std::fs::write(&path, document(&json!([hook, rbac]))).unwrap();
    let early = tokio::time::timeout(Duration::from_millis(500), config.changed()).await;
    assert!(early.is_err());
    std::fs::write(&kubeconfig, content).unwrap();
    let links = tokio::time::timeout(Duration::from_secs(30), config.changed()).await;
    assert_eq!(kinds(&links.unwrap()), ["Webhook", "RBAC"]);
}
