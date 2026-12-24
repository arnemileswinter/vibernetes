use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;

use super::*;
use crate::serviceaccount::tests::{create, fill};

struct Fixture {
    client: Arc<FakeClient>,
    config_maps: Arc<Store<ObjectKey>>,
    root_ca: watch::Sender<Arc<str>>,
    publisher: RootCaPublisher,
}

impl Fixture {
    fn new() -> Self {
        let client = Arc::new(FakeClient::new());
        let config_maps = Arc::new(Store::default());
        let (root_ca, receiver) = watch::channel(Arc::from("CA 1"));
        let publisher = RootCaPublisher::new(client.clone(), config_maps.clone(), receiver);
        Self {
            client,
            config_maps,
            root_ca,
            publisher,
        }
    }

    async fn published(&self, namespace: &str) -> Value {
        fill(&self.client, CONFIG_MAPS, &self.config_maps).await;
        self.config_maps
            .get(&ObjectKey::new(namespace, CONFIG_MAP_NAME))
            .unwrap()
            .decode()
            .unwrap()
    }
}

#[tokio::test]
async fn the_bundle_is_created_with_its_description() {
    let f = Fixture::new();
    f.publisher.sync("n").await.unwrap();
    let config_map = f.published("n").await;
    assert_eq!(config_map["data"], json!({"ca.crt": "CA 1"}));
    assert_eq!(
        config_map["metadata"]["annotations"]["kubernetes.io/description"],
        DESCRIPTION
    );

    let revision = f.client.revision();
    f.publisher.sync("n").await.unwrap();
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
        }),
    )
    .await;
    f.published("n").await;
    f.publisher.sync("n").await.unwrap();
    let config_map = f.published("n").await;
    assert_eq!(config_map["data"], json!({"ca.crt": "CA 1"}));
    assert_eq!(config_map["metadata"]["labels"]["keep"], "me");
    assert_eq!(config_map["metadata"]["annotations"]["other"], "kept");
    assert_eq!(
        config_map["metadata"]["annotations"]["kubernetes.io/description"],
        DESCRIPTION
    );
}

#[tokio::test]
async fn a_rotated_bundle_replaces_the_published_one() {
    let f = Fixture::new();
    f.publisher.sync("n").await.unwrap();
    f.published("n").await;
    f.root_ca.send_replace(Arc::from("CA 1\nCA 2"));
    f.publisher.sync("n").await.unwrap();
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
