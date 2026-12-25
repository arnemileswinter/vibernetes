#![allow(clippy::unwrap_used, reason = "test code")]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Fault, TestServer};
use serde_json::json;
use v8s_api::client::{
    Client, ListOptions, ListWatch, ListWatchEvent, ListWatchOptions, WriteOptions, answered_within,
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

/// A client of `servers` in this order.
fn impatient(first: &TestServer, servers: Vec<Server>) -> HttpClient {
    let mut config = first.config(Credentials::Anonymous);
    config.servers = Some(Servers::new(servers));
    config.request_timeout = Duration::from_secs(4);
    HttpClient::new(config).unwrap()
}

/// What a heartbeat allows a server before it turns to the next.
const LIMIT: Duration = Duration::from_secs(1);

/// A machine that takes connections and says nothing on them, not even a handshake.
async fn mute() -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = Server::at(listener.local_addr().unwrap()).unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((connection, _)) = listener.accept().await {
            held.push(connection);
        }
    });
    server
}

#[tokio::test]
async fn a_server_that_stops_answering_without_closing_costs_one_deadline() {
    let first = TestServer::start().await;
    let second = first.replica().await;
    let servers = vec![address(&first), mute().await, address(&second)];

    // A read is repeated on the next server that answers, past the one that does not.
    let client = impatient(&first, servers.clone());
    create(&client, "a").await;
    assert_eq!(first.api.seen().len(), 1);
    first.api.fault(Fault::Hang);
    let begun = Instant::now();
    assert_eq!(answered_within(LIMIT, listed(&client)).await, 1);
    let took = begun.elapsed();
    assert!(took >= Duration::from_secs(1), "{took:?}");
    assert!(took < Duration::from_millis(2500), "{took:?}");
    assert_eq!(second.api.seen().len(), 1);

    // A write is not repeated: it fails after the deadline, and the next one goes on.
    let client = impatient(&first, servers);
    create(&client, "b").await;
    first.api.fault(Fault::Hang);
    let begun = Instant::now();
    let body = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}});
    let options = WriteOptions::default();
    let scope = config_maps();
    let write = client.create(&scope, Bytes::from(body.to_string()), &options);
    assert!(answered_within(LIMIT, write).await.is_err());
    let before = second.api.seen().len();
    answered_within(LIMIT, create(&client, "c")).await;
    let took = begun.elapsed();
    assert!(took < Duration::from_millis(2500), "{took:?}");
    assert_eq!(second.api.seen().len(), before + 1);
}

#[tokio::test]
async fn a_request_nobody_set_a_limit_for_waits_and_keeps_its_connection() {
    let first = TestServer::start().await;
    let second = first.replica().await;
    let client = impatient(&first, vec![address(&first), address(&second)]);
    create(&client, "a").await;

    // As a request held in a server's queue would: it waits out the time of a request,
    // and neither the connection nor the server is given up for it.
    first.api.fault(Fault::Hang);
    let begun = Instant::now();
    let status = client
        .list(&config_maps(), &ListOptions::default())
        .await
        .unwrap_err();
    assert!(begun.elapsed() >= Duration::from_secs(4), "{status:?}");
    assert_eq!(listed(&client).await, 1);
    assert_eq!(common::connections(&first), 1);
    assert!(second.api.seen().is_empty());
}

#[tokio::test]
async fn a_start_does_not_wait_for_a_server_that_is_gone() {
    let first = TestServer::start().await;
    let client = impatient(&first, vec![mute().await, address(&first)]);
    let begun = Instant::now();
    create(&client, "a").await;
    let took = begun.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
}

#[tokio::test]
async fn a_server_that_only_answers_unavailable_is_left_for_the_next() {
    let first = TestServer::start().await;
    let mut second = first.replica().await;
    let client = impatient(&first, vec![address(&first), address(&second)]);
    create(&client, "a").await;
    let refused = |server: &TestServer| {
        server.api.fault(Fault::status(503, &[]));
        let client = client.clone();
        async move {
            let status = client
                .list(&config_maps(), &ListOptions::default())
                .await
                .unwrap_err();
            assert_eq!(status.code, 503, "{status:?}");
        }
    };

    // One such answer between good ones moves nothing.
    refused(&first).await;
    assert_eq!(listed(&client).await, 1);
    refused(&first).await;
    refused(&first).await;
    assert_eq!(listed(&client).await, 1);
    assert!(second.api.seen().is_empty());

    // Three in a row do.
    for _ in 0..3 {
        refused(&first).await;
    }
    let before = first.api.seen().len();
    assert_eq!(listed(&client).await, 1);
    create(&client, "b").await;
    assert_eq!(first.api.seen().len(), before);
    assert_eq!(second.api.seen().len(), 2);

    // It is still the last resort while it is avoided.
    second.stop().await;
    assert_eq!(listed(&client).await, 2);
    assert_eq!(first.api.seen().len(), before + 1);
}
