#![allow(clippy::unwrap_used, reason = "test code")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::TestServer;
use serde_json::json;
use v8s_api::client::{
    Client, ListOptions, ListWatch, ListWatchEvent, ListWatchOptions, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_client::{Credentials, HttpClient, Server, Servers};

fn config_maps() -> ResourceScope {
    ResourceScope::namespaced(
        GroupVersionResource::from_static("", "v1", "configmaps"),
        "default",
    )
}

async fn create(client: &dyn Client, name: &str) {
    let body = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}});
    client
        .create(
            &config_maps(),
            Bytes::from(body.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
}

async fn listed(client: &dyn Client) -> usize {
    client
        .list(&config_maps(), &ListOptions::default())
        .await
        .unwrap()
        .items
        .len()
}

fn address(server: &TestServer) -> Server {
    Server::parse(&server.url(), None).unwrap()
}

/// Waits for the watch to deliver `name`. A watch that broke with its server reports
/// that once, as its consumers expect, and is asked again.
async fn applied(source: &mut ListWatch, name: &str) {
    let delivered = async {
        loop {
            match source.next().await {
                Ok(ListWatchEvent::Apply(object)) => {
                    assert_eq!(&*object.meta.name, name);
                    return;
                }
                Ok(_) => panic!("{name}: the watch went on from its version, with no new list"),
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(60), delivered)
        .await
        .unwrap();
}

#[tokio::test]
async fn requests_and_watches_go_on_with_the_next_server() {
    let mut first = TestServer::start().await;
    let mut second = first.replica().await;
    let mut third = first.replica().await;
    let servers = Servers::new(vec![address(&first), address(&second), address(&third)]);
    let mut config = first.config(Credentials::Anonymous);
    config.servers = Some(servers.clone());
    let client = HttpClient::new(config).unwrap();

    create(&client, "a").await;
    let shared: Arc<dyn Client> = Arc::new(client.clone());
    let mut source = ListWatch::new(shared, config_maps(), ListWatchOptions::default());
    let ListWatchEvent::Replace(items) = source.next().await.unwrap() else {
        panic!("state first");
    };
    assert_eq!(items.len(), 1);

    // The server of the connection goes away: reads are repeated on the next one, the
    // watch goes on from where it was, and writes follow.
    first.stop().await;
    assert_eq!(listed(&client).await, 1);
    create(&client, "b").await;
    applied(&mut source, "b").await;

    second.stop().await;
    assert_eq!(listed(&client).await, 2);
    create(&client, "c").await;
    applied(&mut source, "c").await;

    // Round the list: the first server is back, the last one goes.
    first.listen().await;
    third.stop().await;
    assert_eq!(listed(&client).await, 3);
    create(&client, "d").await;
    applied(&mut source, "d").await;

    // None left: the caller is told so, as by a server, and the next attempt finds the
    // one that returns.
    first.stop().await;
    let status = client
        .list(&config_maps(), &ListOptions::default())
        .await
        .unwrap_err();
    assert_eq!(status.code, 503, "{status:?}");
    second.listen().await;
    let recovered = tokio::time::timeout(Duration::from_secs(60), async {
        while client
            .list(&config_maps(), &ListOptions::default())
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    recovered.await.unwrap();

    // A list the cluster publishes replaces the one the client began with.
    assert!(servers.set(vec![address(&second)]));
    assert!(!servers.set(Vec::new()));
    assert_eq!(listed(&client).await, 4);
}
