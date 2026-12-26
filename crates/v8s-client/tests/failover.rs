#![allow(clippy::unwrap_used, reason = "test code")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{Fault, TestServer};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

/// What a server short of CPU sees of its clients' attempts to connect.
#[derive(Default)]
struct Handshakes {
    begun: AtomicUsize,
    running: AtomicUsize,
    /// The most that ran at the same time.
    together: AtomicUsize,
}

/// `server` under two names, with handshakes that take `delay`.
async fn short_of_cpu(server: &TestServer, delay: Duration) -> (Vec<Server>, Arc<Handshakes>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let by_name = Server::parse(&format!("https://localhost:{}", at.port()), None).unwrap();
    let (server, handshakes) = (server.addr, Arc::new(Handshakes::default()));
    let seen = handshakes.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                seen.begun.fetch_add(1, Ordering::Relaxed);
                let running = seen.running.fetch_add(1, Ordering::Relaxed) + 1;
                seen.together.fetch_max(running, Ordering::Relaxed);
                let mut hello = Vec::new();
                let given_up =
                    async { while client.read_buf(&mut hello).await.is_ok_and(|read| read > 0) {} };
                let given_up = tokio::time::timeout(delay, given_up).await.is_ok();
                seen.running.fetch_sub(1, Ordering::Relaxed);
                if !given_up {
                    let mut server = TcpStream::connect(server).await.unwrap();
                    server.write_all(&hello).await.unwrap();
                    let _ = copy_bidirectional(&mut client, &mut server).await;
                }
            });
        }
    });
    (vec![by_name, Server::at(at).unwrap()], handshakes)
}

#[tokio::test]
async fn a_slow_server_is_waited_for_and_keeps_its_connection() {
    let slow = TestServer::start().await;
    let (names, handshakes) = short_of_cpu(&slow, Duration::from_secs(4)).await;
    let mut config = slow.config(Credentials::Anonymous);
    config.servers = Some(Servers::new(names));
    let client = HttpClient::new(config).unwrap();
    create(&client, "a").await;
    assert_eq!(handshakes.begun.load(Ordering::Relaxed), 1);

    // As the renewals of a lease: every answer comes after the limit, and each arrives.
    let late = LIMIT + Duration::from_millis(1500);
    for name in ["b", "c", "d"] {
        slow.api.fault(Fault::Late(late));
        answered_within(LIMIT, create(&client, name)).await;
    }
    slow.api.fault(Fault::Late(late));
    assert_eq!(answered_within(LIMIT, listed(&client)).await, 4);
    assert_eq!(common::connections(&slow), 1);
    assert_eq!(slow.api.seen().len(), 5);
    // Another connection was asked for beside it, never by both names at the same time.
    assert!(handshakes.begun.load(Ordering::Relaxed) > 1);
    assert_eq!(handshakes.together.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_slow_write_is_waited_for_while_its_server_is_ready() {
    let slow = TestServer::start().await;
    let (names, _) = short_of_cpu(&slow, Duration::ZERO).await;
    let mut config = slow.config(Credentials::Anonymous);
    config.servers = Some(Servers::new(names));
    let client = HttpClient::new(config).unwrap();
    create(&client, "a").await;

    // As on a slow disk: neither of the two names is another server.
    for name in ["b", "c", "d"] {
        slow.api
            .fault(Fault::Late(LIMIT + Duration::from_millis(1500)));
        answered_within(LIMIT, create(&client, name)).await;
    }
    assert_eq!(slow.api.seen().len(), 4);
    assert_eq!(common::connections(&slow), 1);
}

#[tokio::test]
async fn a_machine_in_the_place_of_one_that_is_gone_is_turned_to() {
    let server = TestServer::start().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let shared = Server::at(listener.local_addr().unwrap()).unwrap();
    let (gone, target) = (Arc::new(tokio::sync::Notify::new()), server.addr);
    let first_gone = gone.clone();
    tokio::spawn(async move {
        let mut place = 0;
        while let Ok((mut client, _)) = listener.accept().await {
            place += 1;
            let (first, gone) = (place == 1, first_gone.clone());
            tokio::spawn(async move {
                let mut server = TcpStream::connect(target).await.unwrap();
                tokio::select! {
                    _ = copy_bidirectional(&mut client, &mut server) => {}
                    // Silent from now on, and not closed.
                    () = gone.notified(), if first => std::future::pending().await,
                }
            });
        }
    });
    let client = impatient(&server, vec![shared]);
    create(&client, "a").await;
    gone.notify_one();
    let begun = Instant::now();
    let body = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "b"}});
    let (scope, options) = (config_maps(), WriteOptions::default());
    let write = client.create(&scope, Bytes::from(body.to_string()), &options);
    assert!(answered_within(LIMIT, write).await.is_err());
    answered_within(LIMIT, create(&client, "c")).await;
    let took = begun.elapsed();
    assert!(took < Duration::from_millis(2500), "{took:?}");
    assert_eq!(common::connections(&server), 2);
}

#[tokio::test]
async fn a_server_that_is_not_ready_is_not_turned_to() {
    let first = TestServer::start().await;
    let second = first.replica().await;
    let third = first.replica().await;
    let servers = vec![address(&first), address(&second), address(&third)];
    let client = impatient(&first, servers);
    create(&client, "a").await;
    first.api.fault(Fault::Hang);
    second.api.fault(Fault::status(503, &[]));
    assert_eq!(answered_within(LIMIT, listed(&client)).await, 1);
    assert_eq!(third.api.seen().len(), 1);
    assert_eq!(listed(&client).await, 1);
    assert_eq!(third.api.seen().len(), 2);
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
