use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{DeleteOptions, ListOptions, ListWatchEvent};

use super::*;
use crate::framework::testing::{FakeClock, Harness};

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

pub(crate) async fn list(client: &FakeClient, gvr: GroupVersionResource) -> Vec<Object> {
    client
        .list(&ResourceScope::all(gvr), &ListOptions::default())
        .await
        .unwrap()
        .items
}

/// A context whose informers hold what a test puts into them with [`fill`].
pub(crate) fn context(client: &Arc<FakeClient>) -> Context {
    Context::new(client.clone(), Arc::new(FakeClock::new()))
}

/// Makes the informer hold what the API holds, as its reflector would.
pub(crate) async fn fill(client: &FakeClient, ctx: &Context, gvr: GroupVersionResource) {
    let objects = list(client, gvr.clone()).await;
    ctx.informers
        .informer(&gvr)
        .apply(ListWatchEvent::Replace(objects));
}

struct Fixture {
    client: Arc<FakeClient>,
    ctx: Context,
    controller: Arc<ServiceAccountController>,
}

impl Fixture {
    fn new() -> Self {
        let client = Arc::new(FakeClient::new());
        let ctx = context(&client);
        let controller = ServiceAccountController::new(&ctx);
        Self {
            client,
            ctx,
            controller,
        }
    }

    async fn namespace(&self, body: Value) {
        create(&self.client, NAMESPACES, None, &body).await;
        fill(&self.client, &self.ctx, NAMESPACES).await;
    }

    async fn account_names(&self, namespace: &str) -> Vec<String> {
        fill(&self.client, &self.ctx, SERVICE_ACCOUNTS).await;
        self.controller
            .service_accounts
            .in_namespace(namespace)
            .iter()
            .map(|a| a.meta.name.to_string())
            .collect()
    }
}

#[tokio::test]
async fn an_active_namespace_gets_the_default_account_once() {
    let f = Fixture::new();
    f.namespace(json!({"metadata": {"name": "n"}, "status": {"phase": "Active"}}))
        .await;
    f.controller.ensure("n").await.unwrap();
    assert_eq!(f.account_names("n").await, ["default"]);

    let revision = f.client.revision();
    f.controller.ensure("n").await.unwrap();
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
    f.controller.ensure("n").await.unwrap();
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
    f.controller.ensure("n").await.unwrap();
}

#[tokio::test]
async fn terminating_and_unknown_namespaces_get_nothing() {
    let f = Fixture::new();
    f.namespace(json!({"metadata": {"name": "n"}, "status": {"phase": "Terminating"}}))
        .await;
    f.controller.ensure("n").await.unwrap();
    f.controller.ensure("missing").await.unwrap();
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

#[tokio::test]
async fn namespaces_and_deleted_default_accounts_are_queued() {
    let f = Fixture::new();
    f.namespace(json!({"metadata": {"name": "n"}, "status": {"phase": "Active"}}))
        .await;
    f.namespace(json!({"metadata": {"name": "t"}, "status": {"phase": "Terminating"}}))
        .await;
    let queue = f.controller.queue();
    assert_eq!(queue.len(), 1);
    let key = queue.get().await.unwrap();
    assert_eq!(key, ObjectKey::new("", "n"));
    f.controller.sync(&key).await.unwrap();
    queue.done(&key);

    assert_eq!(f.account_names("n").await, ["default"]);
    let target = ResourceScope::namespaced(SERVICE_ACCOUNTS, "n").object("default");
    f.client
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap();
    fill(&f.client, &f.ctx, SERVICE_ACCOUNTS).await;
    assert_eq!(queue.get().await, Some(ObjectKey::new("", "n")));
}

#[tokio::test(start_paused = true)]
async fn the_running_controller_keeps_the_default_account_in_place() {
    let mut h = Harness::new();
    h.start(ServiceAccountController::new(&h.ctx));
    let namespace = json!({"metadata": {"name": "n"}, "status": {"phase": "Active"}});
    h.create(&NAMESPACES, "", &namespace).await;
    h.settle().await;
    let uid = h
        .try_get(&SERVICE_ACCOUNTS, "n", "default")
        .await
        .unwrap()
        .meta
        .uid
        .clone();

    h.delete(&SERVICE_ACCOUNTS, "n", "default").await;
    h.settle().await;
    let recreated = h.try_get(&SERVICE_ACCOUNTS, "n", "default").await.unwrap();
    assert_ne!(recreated.meta.uid, uid);
    h.stop().await;
}
