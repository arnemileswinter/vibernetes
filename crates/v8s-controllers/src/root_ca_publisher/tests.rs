use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;

use super::*;
use crate::framework::testing::Harness;
use crate::serviceaccount::tests::{context, create, list};

struct Fixture {
    client: Arc<FakeClient>,
    root_ca: watch::Sender<Arc<str>>,
    publisher: Arc<RootCaPublisher>,
}

impl Fixture {
    fn new() -> Self {
        let client = Arc::new(FakeClient::new());
        let (root_ca, receiver) = watch::channel(Arc::from("CA 1"));
        let publisher = RootCaPublisher::new(&context(&client), receiver);
        publisher.config_maps.replace(Vec::new());
        Self {
            client,
            root_ca,
            publisher,
        }
    }

    async fn published(&self, namespace: &str) -> Value {
        let config_maps = list(&self.client, CONFIG_MAPS).await;
        self.publisher.config_maps.replace(config_maps);
        self.publisher
            .config_maps
            .get(&ObjectKey::new(namespace, CONFIG_MAP_NAME))
            .unwrap()
            .decode()
            .unwrap()
    }
}

#[tokio::test]
async fn the_bundle_is_created_with_its_description() {
    let f = Fixture::new();
    f.publisher.publish("n").await.unwrap();
    let config_map = f.published("n").await;
    assert_eq!(config_map["data"], json!({"ca.crt": "CA 1"}));
    assert_eq!(
        config_map["metadata"]["annotations"]["kubernetes.io/description"],
        DESCRIPTION
    );

    let revision = f.client.revision();
    f.publisher.publish("n").await.unwrap();
    assert_eq!(f.client.revision(), revision);
}

#[tokio::test]
async fn a_modified_bundle_is_put_right_and_other_fields_are_kept() {
    let f = Fixture::new();
    create(
        &f.client,
        CONFIG_MAPS,
        Some("n"),
        &json!({
            "metadata": {"name": CONFIG_MAP_NAME, "labels": {"keep": "me"},
                         "annotations": {"other": "kept"}},
            "data": {"ca.crt": "tampered", "extra": "x"},
            "future": {"a": 1},
        }),
    )
    .await;
    f.published("n").await;
    f.publisher.publish("n").await.unwrap();
    let config_map = f.published("n").await;
    assert_eq!(config_map["data"], json!({"ca.crt": "CA 1"}));
    assert_eq!(config_map["metadata"]["labels"]["keep"], "me");
    assert_eq!(config_map["metadata"]["annotations"]["other"], "kept");
    assert_eq!(config_map["future"], json!({"a": 1}));
    assert_eq!(
        config_map["metadata"]["annotations"]["kubernetes.io/description"],
        DESCRIPTION
    );
}

#[tokio::test]
async fn a_rotated_bundle_replaces_the_published_one() {
    let f = Fixture::new();
    f.publisher.publish("n").await.unwrap();
    f.published("n").await;
    f.root_ca.send_replace(Arc::from("CA 1\nCA 2"));
    f.publisher.publish("n").await.unwrap();
    assert_eq!(f.published("n").await["data"]["ca.crt"], "CA 1\nCA 2");
}

#[test]
fn a_missing_description_alone_needs_an_update() {
    let current: ConfigMap = serde_json::from_value(json!({
        "metadata": {"name": CONFIG_MAP_NAME},
        "data": {"ca.crt": "CA"},
    }))
    .unwrap();
    let new = published(&current, "CA").unwrap();
    assert!(published(&new, "CA").is_none());
}

#[tokio::test(start_paused = true)]
async fn the_running_publisher_follows_namespaces_tampering_and_rotation() {
    let mut h = Harness::new();
    let (root_ca, receiver) = watch::channel(Arc::from("CA 1"));
    let publisher = RootCaPublisher::new(&h.ctx, receiver);
    let (stop, stopped) = watch::channel(false);
    let running = tokio::spawn(publisher.clone().run(stopped));
    h.start(publisher);

    for name in ["a", "b"] {
        h.create(&NAMESPACES, "", &json!({"metadata": {"name": name}}))
            .await;
    }
    // Not the publisher's business, and not in its cache.
    h.create(&CONFIG_MAPS, "a", &json!({"metadata": {"name": "other"}}))
        .await;
    h.settle().await;
    let bundle = |namespace: &'static str| {
        let h = &h;
        async move {
            let config_map: Value = h.get(&CONFIG_MAPS, namespace, CONFIG_MAP_NAME).await;
            config_map["data"]["ca.crt"].clone()
        }
    };
    assert_eq!(bundle("a").await, "CA 1");
    assert_eq!(bundle("b").await, "CA 1");

    h.patch(
        &CONFIG_MAPS,
        "a",
        CONFIG_MAP_NAME,
        &json!({"data": {"ca.crt": "tampered"}}),
    )
    .await;
    h.delete(&CONFIG_MAPS, "b", CONFIG_MAP_NAME).await;
    h.settle().await;
    assert_eq!(bundle("a").await, "CA 1");
    assert_eq!(bundle("b").await, "CA 1");

    root_ca.send_replace(Arc::from("CA 2"));
    h.settle().await;
    assert_eq!(bundle("a").await, "CA 2");
    assert_eq!(bundle("b").await, "CA 2");

    stop.send_replace(true);
    running.await.unwrap();
    h.stop().await;
}

#[tokio::test]
async fn a_worker_does_not_outwait_the_stop_for_config_maps_that_were_never_listed() {
    let client = Arc::new(FakeClient::new());
    let (_root_ca, receiver) = watch::channel(Arc::from("CA 1"));
    let publisher = RootCaPublisher::new(&context(&client), receiver);
    let working = tokio::spawn({
        let publisher = publisher.clone();
        async move { publisher.publish("n").await }
    });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!working.is_finished());

    publisher.stopped.send_replace(true);
    working.await.unwrap().unwrap();
    assert!(list(&client, CONFIG_MAPS).await.is_empty());
}

#[tokio::test]
async fn the_end_of_the_run_is_told_to_the_workers() {
    let client = Arc::new(FakeClient::new());
    let (_root_ca, receiver) = watch::channel(Arc::from("CA 1"));
    let publisher = RootCaPublisher::new(&context(&client), receiver);
    let (_stop, stopped) = watch::channel(true);
    publisher.clone().run(stopped).await;
    assert!(*publisher.stopped.borrow());
}
