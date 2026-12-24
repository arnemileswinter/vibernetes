use serde_json::{Value, json};
use v8s_api::client::ListOptions;
use v8s_api::client::fake::FakeClient;
use v8s_api::ident::ResourceScope;

use super::*;
use crate::serviceaccount::tests::{create, fill};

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
    accounts: Arc<Store<ObjectKey>>,
    secrets: Arc<Store<ObjectKey>>,
    controller: ServiceAccountTokenController,
}

impl Fixture {
    fn new(signer: Arc<dyn TokenSigner>) -> Self {
        let client = Arc::new(FakeClient::new());
        let accounts = Arc::new(Store::default());
        let secrets = Arc::new(Store::default());
        let (_, root_ca) = watch::channel(Arc::from("ROOT CA"));
        let controller = ServiceAccountTokenController::new(
            client.clone(),
            accounts.clone(),
            secrets.clone(),
            signer,
            root_ca,
        );
        Self {
            client,
            accounts,
            secrets,
            controller,
        }
    }

    async fn refresh(&self) {
        fill(&self.client, SERVICE_ACCOUNTS, &self.accounts).await;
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
        self.secrets.replace(secrets.items);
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
        self.secrets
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
        .accounts
        .get(&ObjectKey::new("n", "builder"))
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
