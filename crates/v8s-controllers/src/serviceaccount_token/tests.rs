use std::time::Duration;

use serde_json::{Value, json};
use v8s_api::client::ListOptions;
use v8s_api::client::fake::FakeClient;

use super::*;
use crate::framework::testing::Harness;
use crate::serviceaccount::tests::{context, create, fill};

struct Signer;

impl TokenSigner for Signer {
    fn sign_legacy(&self, claims: &LegacyTokenClaims<'_>) -> Result<String, TokenSignError> {
        Ok(format!(
            "signed:{}:{}:{}:{}",
            claims.namespace,
            claims.service_account_name,
            claims.service_account_uid,
            claims.secret_name
        ))
    }
}

struct Broken;

impl TokenSigner for Broken {
    fn sign_legacy(&self, _: &LegacyTokenClaims<'_>) -> Result<String, TokenSignError> {
        Err(TokenSignError("no key".to_owned()))
    }
}

struct Fixture {
    client: Arc<FakeClient>,
    ctx: Context,
    controller: Arc<ServiceAccountTokenController>,
}

impl Fixture {
    fn new(signer: Arc<dyn TokenSigner>) -> Self {
        let client = Arc::new(FakeClient::new());
        let ctx = context(&client);
        let (_, root_ca) = watch::channel(Arc::from("ROOT CA"));
        let controller = ServiceAccountTokenController::new(&ctx, signer, root_ca);
        Self {
            client,
            ctx,
            controller,
        }
    }

    async fn refresh(&self) {
        fill(&self.client, &self.ctx, SERVICE_ACCOUNTS).await;
        let secrets = self
            .client
            .list(
                &ResourceScope::all(SECRETS),
                &ListOptions {
                    field_selector: Some(SECRET_FIELD_SELECTOR.to_owned()),
                    ..ListOptions::default()
                },
            )
            .await
            .unwrap();
        self.controller.secrets.replace(secrets.items);
    }

    async fn account(&self, name: &str, body: Value) -> String {
        let mut body = body;
        body["metadata"]["name"] = json!(name);
        let account = create(&self.client, SERVICE_ACCOUNTS, Some("n"), &body).await;
        self.refresh().await;
        account.meta.uid.to_string()
    }

    async fn token_secret(&self, name: &str, annotations: Value) {
        create(
            &self.client,
            SECRETS,
            Some("n"),
            &json!({
                "metadata": {"name": name, "annotations": annotations},
                "type": SECRET_TYPE,
            }),
        )
        .await;
        self.refresh().await;
    }

    async fn secret(&self, name: &str) -> Option<Secret> {
        self.refresh().await;
        self.controller
            .secrets
            .get(&ObjectKey::new("n", name))
            .map(|s| s.decode().unwrap())
    }
}

fn text(secret: &Secret, key: &str) -> String {
    String::from_utf8(secret.data.as_ref().unwrap()[key].0.clone()).unwrap()
}

#[tokio::test]
async fn a_token_secret_is_filled_for_its_account() {
    let f = Fixture::new(Arc::new(Signer));
    let uid = f.account("builder", json!({})).await;
    f.token_secret("t", json!({NAME_ANNOTATION: "builder"}))
        .await;

    f.controller
        .sync_secret(&ObjectKey::new("n", "t"))
        .await
        .unwrap();

    let secret = f.secret("t").await.unwrap();
    assert_eq!(text(&secret, "token"), format!("signed:n:builder:{uid}:t"));
    assert_eq!(text(&secret, "ca.crt"), "ROOT CA");
    assert_eq!(text(&secret, "namespace"), "n");
    let annotations = secret.metadata.annotations.unwrap();
    assert_eq!(annotations[UID_ANNOTATION], uid);

    let revision = f.client.revision();
    f.controller
        .sync_secret(&ObjectKey::new("n", "t"))
        .await
        .unwrap();
    assert_eq!(f.client.revision(), revision);
}

#[tokio::test]
async fn an_existing_token_is_kept_and_only_the_rest_is_added() {
    let f = Fixture::new(Arc::new(Broken));
    f.account("builder", json!({})).await;
    create(
        &f.client,
        SECRETS,
        Some("n"),
        &json!({
            "metadata": {"name": "t", "annotations": {NAME_ANNOTATION: "builder"}},
            "type": SECRET_TYPE,
            "data": {"token": "b2xk", "ca.crt": "c3RhbGU="},
        }),
    )
    .await;
    f.refresh().await;
    f.controller
        .sync_secret(&ObjectKey::new("n", "t"))
        .await
        .unwrap();
    let secret = f.secret("t").await.unwrap();
    assert_eq!(text(&secret, "token"), "old");
    assert_eq!(text(&secret, "ca.crt"), "ROOT CA");
}

#[tokio::test]
async fn a_signing_failure_is_an_error_and_writes_nothing() {
    let f = Fixture::new(Arc::new(Broken));
    f.account("builder", json!({})).await;
    f.token_secret("t", json!({NAME_ANNOTATION: "builder"}))
        .await;
    let revision = f.client.revision();
    let error = f
        .controller
        .sync_secret(&ObjectKey::new("n", "t"))
        .await
        .unwrap_err();
    assert!(error.message.contains("no key"));
    assert_eq!(f.client.revision(), revision);
}

#[tokio::test]
async fn a_secret_for_a_missing_or_replaced_account_is_deleted() {
    let f = Fixture::new(Arc::new(Signer));
    f.account("builder", json!({})).await;
    f.token_secret("orphan", json!({NAME_ANNOTATION: "nobody"}))
        .await;
    f.token_secret(
        "old",
        json!({NAME_ANNOTATION: "builder", UID_ANNOTATION: "previous-uid"}),
    )
    .await;
    for name in ["orphan", "old"] {
        f.controller
            .sync_secret(&ObjectKey::new("n", name))
            .await
            .unwrap();
        assert!(f.secret(name).await.is_none(), "{name}");
    }
}

#[tokio::test]
async fn a_stale_cache_does_not_sign_for_an_older_secret() {
    let f = Fixture::new(Arc::new(Signer));
    f.account("builder", json!({})).await;
    f.token_secret("t", json!({NAME_ANNOTATION: "builder"}))
        .await;
    // The server's copy moves on; the cache does not see it.
    let target = ResourceRef::namespaced(SECRETS, "n", "t");
    f.client
        .patch(
            &target,
            v8s_api::client::Patch::merge(r#"{"metadata":{"labels":{"a":"b"}}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let revision = f.client.revision();
    f.controller
        .sync_secret(&ObjectKey::new("n", "t"))
        .await
        .unwrap();
    assert_eq!(f.client.revision(), revision);
}

#[tokio::test]
async fn deleting_an_account_deletes_its_token_secrets() {
    let f = Fixture::new(Arc::new(Signer));
    let uid = f.account("builder", json!({})).await;
    f.account("other", json!({})).await;
    f.token_secret(
        "mine",
        json!({NAME_ANNOTATION: "builder", UID_ANNOTATION: uid}),
    )
    .await;
    f.token_secret("unbound", json!({NAME_ANNOTATION: "builder"}))
        .await;
    f.token_secret("theirs", json!({NAME_ANNOTATION: "other"}))
        .await;

    // While the account exists nothing of its own is touched.
    let key = ObjectKey::new("n", "builder");
    f.controller.sync_service_account(&key).await.unwrap();
    assert!(f.secret("mine").await.is_some());
    assert!(f.secret("unbound").await.is_some());

    f.client
        .delete(
            &ResourceRef::namespaced(SERVICE_ACCOUNTS, "n", "builder"),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    f.refresh().await;
    f.controller.sync_service_account(&key).await.unwrap();
    assert!(f.secret("mine").await.is_none());
    assert!(f.secret("unbound").await.is_none());
    assert!(f.secret("theirs").await.is_some());
}

#[tokio::test]
async fn a_deleted_secret_is_dropped_from_the_accounts_that_list_it() {
    let f = Fixture::new(Arc::new(Signer));
    f.account(
        "builder",
        json!({"secrets": [{"name": "gone"}, {"name": "kept"}]}),
    )
    .await;
    f.account("other", json!({"secrets": [{"name": "kept"}]}))
        .await;
    let revision = f.client.revision();

    f.controller
        .sync_secret(&ObjectKey::new("n", "gone"))
        .await
        .unwrap();

    assert_eq!(f.client.revision(), revision + 1);
    f.refresh().await;
    let account: ServiceAccount = f
        .controller
        .service_accounts
        .get("n", "builder")
        .unwrap()
        .decode()
        .unwrap();
    let names: Vec<_> = account
        .secrets
        .unwrap()
        .into_iter()
        .map(|s| s.name.unwrap())
        .collect();
    assert_eq!(names, ["kept"]);
}

#[tokio::test]
async fn updates_keep_what_the_types_do_not_know() {
    let f = Fixture::new(Arc::new(Signer));
    f.account(
        "builder",
        json!({
            "secrets": [{"name": "gone"}, {"name": "kept", "future": 1}],
            "future": {"a": 2},
        }),
    )
    .await;
    create(
        &f.client,
        SECRETS,
        Some("n"),
        &json!({
            "metadata": {"name": "t", "annotations": {NAME_ANNOTATION: "builder"}},
            "type": SECRET_TYPE,
            "future": {"a": 3},
        }),
    )
    .await;
    f.refresh().await;
    for name in ["t", "gone"] {
        f.controller
            .sync_secret(&ObjectKey::new("n", name))
            .await
            .unwrap();
    }

    let raw = async |gvr: GroupVersionResource, name: &str| -> Value {
        let target = ResourceRef::namespaced(gvr, "n", name);
        f.client.get(&target).await.unwrap().decode().unwrap()
    };
    let secret = raw(SECRETS, "t").await;
    assert!(secret["data"]["token"].is_string());
    assert_eq!(secret["future"], json!({"a": 3}));
    let account = raw(SERVICE_ACCOUNTS, "builder").await;
    assert_eq!(account["secrets"], json!([{"name": "kept", "future": 1}]));
    assert_eq!(account["future"], json!({"a": 2}));
}

#[test]
fn nothing_is_missing_from_a_complete_secret() {
    let secret: Secret = serde_json::from_value(json!({
        "metadata": {"name": "t", "namespace": "n"},
        "data": {"token": "dA==", "ca.crt": "Q0E=", "namespace": "bg=="},
    }))
    .unwrap();
    assert!(!Missing::of(&secret, "CA").any());
    assert!(Missing::of(&secret, "OTHER").ca);
    // Without a root CA to publish the key is left alone.
    assert!(!Missing::of(&secret, "").any());
}

#[tokio::test(start_paused = true)]
async fn the_running_controller_fills_and_removes_token_secrets() {
    let h = Harness::new();
    let (root_ca, receiver) = watch::channel(Arc::from("ROOT CA"));
    let controller = ServiceAccountTokenController::new(&h.ctx, Arc::new(Signer), receiver);
    let (stop, stopped) = watch::channel(false);
    let running = tokio::spawn(controller.clone().run(stopped));

    let account = h
        .create(
            &SERVICE_ACCOUNTS,
            "n",
            &json!({"metadata": {"name": "builder"}}),
        )
        .await;
    let token_secret = json!({
        "metadata": {"name": "t", "annotations": {NAME_ANNOTATION: "builder"}},
        "type": SECRET_TYPE,
    });
    h.create(&SECRETS, "n", &token_secret).await;
    let opaque = json!({
        "metadata": {"name": "opaque", "annotations": {NAME_ANNOTATION: "nobody"}},
        "type": "Opaque",
    });
    h.create(&SECRETS, "n", &opaque).await;
    h.settle().await;
    let secret: Secret = h.get(&SECRETS, "n", "t").await;
    assert_eq!(
        text(&secret, "token"),
        format!("signed:n:builder:{}:t", account.meta.uid)
    );
    assert_eq!(text(&secret, "ca.crt"), "ROOT CA");

    root_ca.send_replace(Arc::from("NEW CA"));
    h.settle().await;
    let secret: Secret = h.get(&SECRETS, "n", "t").await;
    assert_eq!(text(&secret, "ca.crt"), "NEW CA");

    h.delete(&SERVICE_ACCOUNTS, "n", "builder").await;
    h.settle().await;
    assert!(h.try_get(&SECRETS, "n", "t").await.is_none());
    assert!(h.try_get(&SECRETS, "n", "opaque").await.is_some());

    // A Secret in the cache that no event has queued.
    let unannounced = json!({
        "metadata": {"name": "unannounced", "annotations": {NAME_ANNOTATION: "nobody"}},
        "type": "Opaque",
    });
    let unannounced = h.create(&SECRETS, "n", &unannounced).await;
    controller.secrets.apply(unannounced);
    h.advance(RESYNC).await;
    assert!(h.try_get(&SECRETS, "n", "unannounced").await.is_none());

    stop.send_replace(true);
    running.await.unwrap();
    h.stop().await;
}

/// Panics for one Secret.
struct Breaking;

impl TokenSigner for Breaking {
    fn sign_legacy(&self, claims: &LegacyTokenClaims<'_>) -> Result<String, TokenSignError> {
        assert_ne!(claims.secret_name, "a-broken", "it breaks its signer");
        Signer.sign_legacy(claims)
    }
}

#[tokio::test(start_paused = true)]
async fn a_secret_that_panics_its_sync_keeps_no_other_from_its_token() {
    let mut h = Harness::new();
    let (_root_ca, receiver) = watch::channel(Arc::from("ROOT CA"));
    let controller = ServiceAccountTokenController::new(&h.ctx, Arc::new(Breaking), receiver);
    h.spawn(move |shutdown| controller.run(shutdown));
    let account = json!({"metadata": {"name": "builder"}});
    h.create(&SERVICE_ACCOUNTS, "n", &account).await;
    for name in ["a-broken", "b"] {
        let secret = json!({
            "metadata": {"name": name, "annotations": {NAME_ANNOTATION: "builder"}},
            "type": SECRET_TYPE,
        });
        h.create(&SECRETS, "n", &secret).await;
    }
    h.advance(Duration::from_secs(5)).await;
    let filled: Secret = h.get(&SECRETS, "n", "b").await;
    assert!(text(&filled, "token").starts_with("signed:n:builder:"));
    let broken: Secret = h.get(&SECRETS, "n", "a-broken").await;
    assert!(broken.data.is_none());
    h.stop().await;
}
