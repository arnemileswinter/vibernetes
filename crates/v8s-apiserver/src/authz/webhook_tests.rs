use serde_json::json;

use super::super::testing::{path, resource, user};
use super::*;
use crate::remote::testing::Server;
use crate::settle::settled;

fn condition(source: &str) -> MatchCondition {
    MatchCondition::compile(source).unwrap()
}

fn settings(on_failure: Decision) -> Settings {
    Settings {
        name: "hook".to_owned(),
        timeout: Duration::from_secs(5),
        authorized_ttl: Duration::from_secs(300),
        unauthorized_ttl: Duration::from_secs(30),
        version: ReviewVersion::V1,
        on_failure,
        conditions: Vec::new(),
    }
}

fn review(status: &Value) -> Value {
    json!({
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "status": status,
    })
}

#[test]
fn the_review_of_a_resource_request() {
    let user = crate::authn::UserInfo {
        uid: "1".to_owned(),
        extra: [("scopes".to_owned(), vec!["a".to_owned()])].into(),
        ..user("jane", &["group1", "group2"])
    };
    let attributes = Attributes {
        namespace: "kittensandponies",
        api_version: "v1",
        subresource: "status",
        name: "a",
        field_selector: "metadata.name=a,spec.nodeName!=b",
        label_selector: "app in (x,y),!old,tier=web",
        ..resource(&user, "GET", "apps", "deployments")
    };
    let spec = wire_spec(review_spec(&attributes), ReviewVersion::V1);
    assert_eq!(
        spec,
        json!({
            "user": "jane",
            "uid": "1",
            "groups": ["group1", "group2"],
            "extra": {"scopes": ["a"]},
            "resourceAttributes": {
                "namespace": "kittensandponies",
                "verb": "GET",
                "group": "apps",
                "version": "v1",
                "resource": "deployments",
                "subresource": "status",
                "name": "a",
                "fieldSelector": {"requirements": [
                    {"key": "metadata.name", "operator": "In", "values": ["a"]},
                    {"key": "spec.nodeName", "operator": "NotIn", "values": ["b"]},
                ]},
                "labelSelector": {"requirements": [
                    {"key": "app", "operator": "In", "values": ["x", "y"]},
                    {"key": "old", "operator": "DoesNotExist"},
                    {"key": "tier", "operator": "In", "values": ["web"]},
                ]},
            },
        })
    );
}

#[test]
fn empty_fields_and_unreadable_selectors_are_left_out() {
    let nobody = user("jane", &["g"]);
    let attributes = Attributes {
        label_selector: "a in (",
        ..resource(&nobody, "list", "", "pods")
    };
    assert_eq!(
        wire_spec(review_spec(&attributes), ReviewVersion::V1Beta1),
        json!({
            "user": "jane",
            "group": ["g"],
            "resourceAttributes": {"verb": "list", "resource": "pods"},
        })
    );
    let spec = wire_spec(review_spec(&path(&nobody, "get", "/x")), ReviewVersion::V1);
    assert_eq!(
        spec["nonResourceAttributes"],
        json!({"path": "/x", "verb": "get"})
    );
}

#[test]
fn match_conditions() {
    let jane = user("jane", &["dev"]);
    let pods = Attributes {
        namespace: "kube-system",
        label_selector: "app=x",
        ..resource(&jane, "list", "", "pods")
    };
    let spec = review_spec(&pods);
    let decide = |sources: &[&str]| {
        let conditions: Vec<_> = sources.iter().map(|source| condition(source)).collect();
        matches(&conditions, &spec)
    };
    assert_eq!(decide(&[]), Ok(true));
    assert_eq!(decide(&["request.user == 'jane'"]), Ok(true));
    assert_eq!(decide(&["'dev' in request.groups"]), Ok(true));
    assert_eq!(decide(&["has(request.nonResourceAttributes)"]), Ok(false));
    assert_eq!(
        decide(&["request.resourceAttributes.name == ''"]),
        Ok(true),
        "every text field is there"
    );
    assert_eq!(
        decide(&["request.resourceAttributes.labelSelector.requirements[0].key == 'app'"]),
        Ok(true)
    );
    let failing = "request.nonResourceAttributes.path == '/x'";
    assert!(decide(&[failing]).is_err());
    assert!(decide(&["request.user == 'jane'", failing]).is_err());
    assert_eq!(
        decide(&[failing, "request.user == 'joe'"]),
        Ok(false),
        "a condition that is false decides before one that fails"
    );
}

#[test]
fn match_conditions_that_do_not_compile() {
    for (source, message) in [
        ("request.user", "must evaluate to bool"),
        ("'a'", "must evaluate to bool"),
        ("request.name == 'a'", "undefined field 'name'"),
        ("object.metadata.name == 'a'", "undeclared reference"),
        ("request.user ==", "compilation failed"),
    ] {
        let error = MatchCondition::compile(source).unwrap_err();
        assert!(error.contains(message), "{source}: {error}");
    }
}

#[test]
fn answers() {
    let decide = |status: Value| {
        answer(review(&status).to_string().as_bytes(), ReviewVersion::V1)
            .map(|answer| answer.decision)
    };
    assert_eq!(decide(json!({"allowed": true})), Ok(Decision::Allow));
    assert_eq!(decide(json!({"allowed": false})), Ok(Decision::NoOpinion));
    assert_eq!(decide(json!({})), Ok(Decision::NoOpinion));
    assert_eq!(decide(json!({"denied": true})), Ok(Decision::Deny));
    assert_eq!(
        decide(json!({"allowed": true, "denied": true})),
        Ok(Decision::Deny)
    );
    assert!(decide(json!({"allowed": "true"})).is_err());
    assert!(decide(json!({"allowed": true, "conditionalDecision": {"x": 1}})).is_err());
    assert!(decide(Value::Null).is_err());

    for body in ["", "true", r#"{"kind":"Status","status":{"allowed":true}}"#] {
        assert!(
            answer(body.as_bytes(), ReviewVersion::V1).is_err(),
            "{body}"
        );
    }
    let other = review(&json!({"allowed": true})).to_string();
    assert!(answer(other.as_bytes(), ReviewVersion::V1Beta1).is_err());
}

async fn decide(webhook: &WebhookAuthorizer, attributes: &Attributes<'_>) -> Authorization {
    settled(|| webhook.authorize(attributes)).await.unwrap()
}

#[tokio::test]
async fn the_webhook_decides_and_its_answers_are_kept() {
    let server = Server::start(|received| {
        let spec = &received.body["spec"];
        let status = match spec["user"].as_str() {
            Some("jane") => json!({"allowed": true, "reason": "may"}),
            Some("joe") => json!({"allowed": false, "denied": true, "reason": "may not"}),
            _ => json!({"allowed": false}),
        };
        (200, review(&status))
    })
    .await;
    let webhook =
        WebhookAuthorizer::new(settings(Decision::NoOpinion), server.remote("/authorize"));
    for (name, decision, reason) in [
        ("jane", Decision::Allow, "may"),
        ("joe", Decision::Deny, "may not"),
        ("jim", Decision::NoOpinion, ""),
    ] {
        let user = user(name, &[]);
        for _ in 0..2 {
            let authorization = decide(&webhook, &resource(&user, "get", "", "pods")).await;
            assert_eq!(authorization.decision, decision, "{name}");
            assert_eq!(authorization.reason, reason, "{name}");
            assert_eq!(authorization.error, "", "{name}");
        }
    }
    let received = server.received();
    assert_eq!(received.len(), 3, "the second answer is the kept one");
    assert_eq!(received[0].path, "/authorize");
    assert_eq!(received[0].body["kind"], "SubjectAccessReview");

    let jane = user("jane", &[]);
    let long = "x".repeat(MAX_CACHED_BYTES);
    let attributes = Attributes {
        name: &long,
        ..resource(&jane, "get", "", "pods")
    };
    for _ in 0..2 {
        assert!(decide(&webhook, &attributes).await.is_allowed());
    }
    assert_eq!(server.received().len(), 5, "long attributes are not kept");

    let jane = user("jane", &[&long]);
    for _ in 0..2 {
        let authorization = decide(&webhook, &resource(&jane, "get", "", "pods")).await;
        assert!(authorization.is_allowed());
    }
    assert_eq!(server.received().len(), 7, "nor are long groups");
}

#[tokio::test]
async fn nothing_is_kept_without_a_ttl() {
    let server = Server::start(|_| (200, review(&json!({"allowed": true})))).await;
    let settings = Settings {
        authorized_ttl: Duration::ZERO,
        ..settings(Decision::Deny)
    };
    let webhook = WebhookAuthorizer::new(settings, server.remote("/"));
    let jane = user("jane", &[]);
    for _ in 0..2 {
        assert!(
            decide(&webhook, &path(&jane, "get", "/"))
                .await
                .is_allowed()
        );
    }
    assert_eq!(server.received().len(), 2);
}

#[tokio::test]
async fn failures_mean_what_the_policy_says() {
    for policy in [Decision::Deny, Decision::NoOpinion] {
        let server = Server::start(|_| (403, json!({}))).await;
        let jane = user("jane", &[]);
        let webhook = WebhookAuthorizer::new(settings(policy), server.remote("/"));
        for _ in 0..2 {
            let authorization = decide(&webhook, &path(&jane, "get", "/")).await;
            assert_eq!(authorization.decision, policy);
            assert_eq!(authorization.reason, "");
            let error = format!(
                "authorizer {:?} could not decide",
                webhook.shared.settings.name
            );
            assert_eq!(authorization.error, error, "nothing of the cause");
        }
        assert_eq!(server.received().len(), 2, "failures are not kept");

        let conditions = vec![condition("request.resourceAttributes.name == 'a'")];
        let settings = Settings {
            conditions,
            ..settings(policy)
        };
        let webhook = WebhookAuthorizer::new(settings, server.remote("/"));
        let authorization = decide(&webhook, &path(&jane, "get", "/")).await;
        assert_eq!(authorization.decision, policy);
        assert_eq!(server.received().len(), 2, "it was not asked");
    }
}

#[tokio::test]
async fn an_answer_that_says_both_is_a_refusal_with_an_error() {
    let status = json!({"allowed": true, "denied": true, "reason": "torn"});
    let server = Server::start(move |_| (200, review(&status))).await;
    let webhook = WebhookAuthorizer::new(settings(Decision::NoOpinion), server.remote("/"));
    let jane = user("jane", &[]);
    assert_eq!(
        decide(&webhook, &path(&jane, "get", "/")).await,
        Authorization {
            decision: Decision::Deny,
            reason: "torn".to_owned(),
            error: "webhook subject access review returned both allow and deny response".to_owned(),
        }
    );
}

#[tokio::test]
async fn a_full_queue_refuses_whatever_the_policy() {
    let server = Server::start(|_| (200, review(&json!({"allowed": true})))).await;
    let jane = user("jane", &[]);
    for policy in [Decision::Deny, Decision::NoOpinion] {
        let webhook = WebhookAuthorizer::new(settings(policy), server.busy("/"));
        let authorization = decide(&webhook, &path(&jane, "get", "/")).await;
        assert_eq!(authorization.decision, Decision::Deny);
    }
    assert!(server.received().is_empty());
}

#[tokio::test]
async fn a_condition_that_is_false_keeps_the_webhook_out() {
    let server = Server::start(|_| (200, review(&json!({"denied": true})))).await;
    let settings = Settings {
        conditions: vec![condition("has(request.resourceAttributes)")],
        ..settings(Decision::Deny)
    };
    let webhook = WebhookAuthorizer::new(settings, server.remote("/"));
    let jane = user("jane", &[]);
    let authorization = decide(&webhook, &path(&jane, "get", "/")).await;
    assert_eq!(authorization, Authorization::no_opinion(""));
    assert!(server.received().is_empty());
}

#[tokio::test]
async fn where_nobody_waits_the_answer_is_no() {
    let server = Server::start(|_| (200, review(&json!({"allowed": true})))).await;
    let webhook = WebhookAuthorizer::new(settings(Decision::NoOpinion), server.remote("/"));
    let jane = user("jane", &[]);
    let authorization = webhook.authorize(&path(&jane, "get", "/"));
    assert_eq!(authorization.decision, Decision::Deny);
}
