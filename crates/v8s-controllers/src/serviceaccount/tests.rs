use serde_json::{Value, json};
use v8s_api::client::ListOptions;
use v8s_api::client::fake::FakeClient;

use super::*;

const NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");

pub(crate) async fn create(
    client: &FakeClient,
    gvr: GroupVersionResource,
    namespace: Option<&str>,
    body: &Value,
) -> Object {
    let scope = ResourceScope {
        gvr,
        namespace: namespace.map(Into::into),
    };
    client
        .create(
            &scope,
            Bytes::from(body.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap()
}

/// Makes the store hold what the API holds, as a reflector would.
pub(crate) async fn fill(client: &FakeClient, gvr: GroupVersionResource, store: &Store<ObjectKey>) {
    let list = client
        .list(&ResourceScope::all(gvr), &ListOptions::default())
        .await
        .unwrap();
    store.replace(list.items);
}

struct Fixture {
    client: Arc<FakeClient>,
    namespaces: Arc<Store<ObjectKey>>,
    accounts: Arc<Store<ObjectKey>>,
    controller: ServiceAccountController,
}

impl Fixture {
    fn new() -> Self {
        let client = Arc::new(FakeClient::new());
        let namespaces = Arc::new(Store::default());
        let accounts = Arc::new(Store::default());
        let controller =
            ServiceAccountController::new(client.clone(), namespaces.clone(), accounts.clone());
        Self {
            client,
            namespaces,
            accounts,
            controller,
        }
    }

    async fn namespace(&self, body: Value) {
        create(&self.client, NAMESPACES, None, &body).await;
        fill(&self.client, NAMESPACES, &self.namespaces).await;
    }

    async fn account_names(&self, namespace: &str) -> Vec<String> {
        fill(&self.client, SERVICE_ACCOUNTS, &self.accounts).await;
        self.accounts
            .list()
            .iter()
            .filter(|a| &*a.meta.namespace == namespace)
            .map(|a| a.meta.name.to_string())
            .collect()
    }
}

#[tokio::test]
async fn an_active_namespace_gets_the_default_account_once() {
    let f = Fixture::new();
    f.namespace(json!({"metadata": {"name": "n"}, "status": {"phase": "Active"}}))
        .await;
    f.controller.sync("n").await.unwrap();
    assert_eq!(f.account_names("n").await, ["default"]);

    let revision = f.client.revision();
    f.controller.sync("n").await.unwrap();
    assert_eq!(f.client.revision(), revision);
}

#[tokio::test]
async fn a_deleted_account_is_recreated() {
    let f = Fixture::new();
    f.namespace(json!({"metadata": {"name": "n"}, "status": {"phase": "Active"}}))
        .await;
    create(
        &f.client,
        SERVICE_ACCOUNTS,
        Some("n"),
        &json!({"metadata": {"name": "other"}}),
    )
    .await;
    assert_eq!(f.account_names("n").await, ["other"]);
    f.controller.sync("n").await.unwrap();
    assert_eq!(f.account_names("n").await, ["default", "other"]);
}

#[tokio::test]
async fn an_account_the_cache_has_not_seen_is_not_an_error() {
    let f = Fixture::new();
    f.namespace(json!({"metadata": {"name": "n"}})).await;
    create(
        &f.client,
        SERVICE_ACCOUNTS,
        Some("n"),
        &json!({"metadata": {"name": "default"}}),
    )
    .await;
    f.controller.sync("n").await.unwrap();
}

#[tokio::test]
async fn terminating_and_unknown_namespaces_get_nothing() {
    let f = Fixture::new();
    f.namespace(json!({"metadata": {"name": "n"}, "status": {"phase": "Terminating"}}))
        .await;
    f.controller.sync("n").await.unwrap();
    f.controller.sync("missing").await.unwrap();
    assert!(f.account_names("n").await.is_empty());
    assert!(f.account_names("missing").await.is_empty());
}

#[test]
fn a_create_refused_for_a_terminating_namespace_is_recognised() {
    let refused: Status = serde_json::from_value(json!({
        "status": "Failure", "code": 403, "reason": "Forbidden",
        "message": "unable to create new content in namespace n because it is being terminated",
        "details": {"causes": [{"reason": "NamespaceTerminating", "field": "metadata.namespace"}]},
    }))
    .unwrap();
    assert!(namespace_is_terminating(&refused));
    assert!(!namespace_is_terminating(&Status::internal_error("boom")));
}
