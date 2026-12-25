use k8s_openapi::jiff::SignedDuration;
use serde_json::{Value, json};

use super::*;
use crate::framework::testing::Harness;

fn token(name: &str, kind: &str, expiration: Option<&str>) -> Value {
    let mut secret = json!({
        "apiVersion": "v1", "kind": "Secret", "type": kind,
        "metadata": {"name": name, "namespace": "kube-system"},
        "data": {"token-id": "YWJjZGVm"},
    });
    if let Some(expiration) = expiration {
        secret["data"]["expiration"] =
            json!(k8s_openapi::ByteString(expiration.as_bytes().to_vec()));
    }
    secret
}

fn in_seconds(h: &Harness, seconds: i64) -> String {
    (h.now() + SignedDuration::from_secs(seconds)).to_string()
}

async fn names(h: &Harness, namespace: &str) -> Vec<String> {
    h.list(&SECRETS, namespace)
        .await
        .iter()
        .map(|secret| secret.meta.name.to_string())
        .collect()
}

#[tokio::test(start_paused = true)]
async fn expired_tokens_are_deleted_when_their_time_comes() {
    let mut h = Harness::new();
    h.start(BootstrapTokenCleaner::new(&h.ctx));
    let (past, soon) = (in_seconds(&h, -3600), in_seconds(&h, 600));
    for secret in [
        token("no-expiration", TOKEN_TYPE, None),
        token("empty-expiration", TOKEN_TYPE, Some("")),
        token("expired", TOKEN_TYPE, Some(&past)),
        token("unreadable", TOKEN_TYPE, Some("garbage")),
        token("soon", TOKEN_TYPE, Some(&soon)),
        token("with-offset", TOKEN_TYPE, Some("2020-01-01T00:00:00+02:00")),
        token("not-a-token", "Opaque", Some(&past)),
    ] {
        h.create(&SECRETS, "kube-system", &secret).await;
    }
    let mut elsewhere = token("elsewhere", TOKEN_TYPE, Some(&past));
    elsewhere["metadata"]["namespace"] = json!("default");
    h.create(&SECRETS, "default", &elsewhere).await;
    h.settle().await;
    assert_eq!(
        names(&h, "kube-system").await,
        ["empty-expiration", "no-expiration", "not-a-token", "soon"]
    );
    assert_eq!(names(&h, "default").await, ["elsewhere"]);

    h.advance(Duration::from_secs(590)).await;
    assert!(names(&h, "kube-system").await.contains(&"soon".to_owned()));
    h.advance(Duration::from_secs(20)).await;
    assert_eq!(
        names(&h, "kube-system").await,
        ["empty-expiration", "no-expiration", "not-a-token"]
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_extended_token_lives_on() {
    let mut h = Harness::new();
    h.start(BootstrapTokenCleaner::new(&h.ctx));
    let soon = in_seconds(&h, 60);
    h.create(
        &SECRETS,
        "kube-system",
        &token("t", TOKEN_TYPE, Some(&soon)),
    )
    .await;
    h.settle().await;
    let later = k8s_openapi::ByteString(in_seconds(&h, 7200).into_bytes());
    h.patch(
        &SECRETS,
        "kube-system",
        "t",
        &json!({"data": {"expiration": later}}),
    )
    .await;
    h.advance(Duration::from_secs(3600)).await;
    assert_eq!(names(&h, "kube-system").await, ["t"]);
    h.advance(Duration::from_secs(3700)).await;
    assert!(names(&h, "kube-system").await.is_empty());
    h.stop().await;
}
