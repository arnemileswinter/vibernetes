#![allow(clippy::unwrap_used, reason = "test code")]

mod common;

use std::future::poll_fn;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use common::{Fault, TestServer};
use http::Method;
use serde_json::json;
use v8s_api::client::conformance;
use v8s_api::client::{
    Client, DeleteOptions, ListOptions, ListWatch, ListWatchEvent, ListWatchOptions, Patch,
    WatchEvent, WatchOptions, WatchStream, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_apiserver::pki::{LeafSpec, Usage, write_private};
use v8s_client::{Credentials, HttpClient, Token};

const CONFIG_MAPS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "configmaps");

fn config_maps() -> ResourceScope {
    ResourceScope::namespaced(CONFIG_MAPS, "default")
}

fn config_map(name: &str) -> ResourceRef {
    config_maps().object(name)
}

fn body(name: &str) -> Bytes {
    json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}})
        .to_string()
        .into()
}

async fn create(client: &dyn Client, name: &str) {
    client
        .create(&config_maps(), body(name), &WriteOptions::default())
        .await
        .unwrap();
}

async fn next(stream: &mut WatchStream) -> Option<v8s_api::client::Result<WatchEvent>> {
    tokio::time::timeout(
        Duration::from_secs(10),
        poll_fn(|cx| stream.as_mut().poll_next(cx)),
    )
    .await
    .unwrap()
}

fn token() -> Credentials {
    Credentials::Token(Token::new("abcdef.0123456789abcdef").unwrap())
}

#[tokio::test]
async fn the_http_client_passes_the_shared_client_checks() {
    let server = TestServer::start().await;
    let client = server.client(Credentials::Anonymous);
    conformance::check(&client, "default", "run1")
        .await
        .unwrap();
    // The same again where the server knows neither watch lists nor the metadata form.
    server.api.old_server.store(true, Ordering::Relaxed);
    conformance::check(&client, "default", "run2")
        .await
        .unwrap();
}

#[tokio::test]
async fn requests_are_shaped_as_the_api_expects() {
    let server = TestServer::start().await;
    let client = server.client(token());
    let api = &server.api;

    let options = WriteOptions {
        dry_run: false,
        field_manager: Some("tester".to_owned()),
    };
    client
        .create(&config_maps(), body("a"), &options)
        .await
        .unwrap();
    let seen = api.last();
    assert_eq!(seen.method, Method::POST);
    assert_eq!(
        seen.target,
        "/api/v1/namespaces/default/configmaps?fieldManager=tester"
    );
    assert_eq!(seen.header("content-type"), "application/json");
    assert_eq!(seen.header("accept"), "application/json");
    assert_eq!(
        seen.header("authorization"),
        "Bearer abcdef.0123456789abcdef"
    );
    assert!(seen.header("user-agent").starts_with("vibernetes/"));

    client
        .patch(
            &config_map("a"),
            Patch::merge("{}"),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        api.last().header("content-type"),
        "application/merge-patch+json"
    );
    let _ = client
        .patch(
            &config_map("a").subresource("status"),
            Patch::apply("{}", true),
            &WriteOptions {
                dry_run: true,
                field_manager: Some("m".to_owned()),
            },
        )
        .await;
    let seen = api.last();
    assert_eq!(
        seen.target,
        "/api/v1/namespaces/default/configmaps/a/status?dryRun=All&fieldManager=m&force=true"
    );
    assert_eq!(seen.header("content-type"), "application/apply-patch+yaml");

    let options = ListOptions {
        label_selector: Some("a in (b, c)".to_owned()),
        field_selector: Some("metadata.name=a".to_owned()),
        limit: Some(5),
        ..ListOptions::default()
    };
    client
        .list_metadata(&config_maps(), &options)
        .await
        .unwrap();
    let seen = api.last();
    assert_eq!(
        seen.target,
        "/api/v1/namespaces/default/configmaps?labelSelector=a%20in%20%28b%2C%20c%29&fieldSelector=metadata.name%3Da&limit=5"
    );
    assert_eq!(
        seen.header("accept"),
        "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
    );

    let pods = GroupVersionResource::from_static("", "v1", "pods");
    let eviction = ResourceRef::namespaced(pods, "default", "p").subresource("eviction");
    let _ = client
        .create_subresource(
            &eviction,
            Bytes::from_static(b"{}"),
            &WriteOptions::default(),
        )
        .await;
    let seen = api.last();
    assert_eq!(seen.method, Method::POST);
    assert_eq!(seen.target, "/api/v1/namespaces/default/pods/p/eviction");

    client
        .delete(
            &config_map("a"),
            &DeleteOptions {
                grace_period_seconds: Some(0),
                ..DeleteOptions::default()
            },
        )
        .await
        .unwrap();
    let seen = api.last();
    assert_eq!(seen.method, Method::DELETE);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&seen.body).unwrap(),
        json!({"kind": "DeleteOptions", "apiVersion": "v1", "gracePeriodSeconds": 0})
    );
}

#[tokio::test]
async fn all_requests_and_watches_share_one_connection() {
    let server = TestServer::start().await;
    let client = server.client(Credentials::Anonymous);
    let mut watches = Vec::new();
    for _ in 0..20 {
        watches.push(
            client
                .watch(&config_maps(), &WatchOptions::default())
                .await
                .unwrap(),
        );
    }
    create(&client, "a").await;
    for watch in &mut watches {
        assert!(matches!(next(watch).await, Some(Ok(WatchEvent::Added(_)))));
    }
    let listed = client
        .list(&config_maps(), &ListOptions::default())
        .await
        .unwrap();
    assert_eq!(listed.items.len(), 1);
    assert_eq!(common::connections(&server), 1);
}

#[tokio::test]
async fn a_watch_from_nothing_asks_for_initial_events_and_falls_back() {
    let server = TestServer::start().await;
    let client = server.client(Credentials::Anonymous);
    create(&client, "a").await;
    let options = WatchOptions {
        allow_bookmarks: true,
        ..WatchOptions::default()
    };

    let mut events = client.watch(&config_maps(), &options).await.unwrap();
    assert!(
        server
            .api
            .last()
            .target
            .contains("sendInitialEvents=true&resourceVersionMatch=NotOlderThan")
    );
    assert!(
        server
            .api
            .last()
            .target
            .contains("allowWatchBookmarks=true")
    );
    assert!(matches!(
        next(&mut events).await,
        Some(Ok(WatchEvent::Added(_)))
    ));
    let Some(Ok(WatchEvent::Bookmark { resource_version })) = next(&mut events).await else {
        panic!("the initial events end with a bookmark");
    };
    assert_eq!(resource_version, server.api.fake.revision().to_string());

    server.api.old_server.store(true, Ordering::Relaxed);
    let mut events = client.watch(&config_maps(), &options).await.unwrap();
    assert!(!server.api.last().target.contains("sendInitialEvents"));
    assert!(matches!(
        next(&mut events).await,
        Some(Ok(WatchEvent::Added(_)))
    ));
    // Once refused, it is not asked for again.
    let before = server.api.seen().len();
    drop(client.watch(&config_maps(), &options).await.unwrap());
    assert_eq!(server.api.seen().len(), before + 1);
}

#[tokio::test]
async fn an_expired_watch_reports_that_a_relist_is_needed() {
    let server = TestServer::start().await;
    let client = server.client(Credentials::Anonymous);
    create(&client, "a").await;
    create(&client, "b").await;
    server.api.fake.compact();
    let options = WatchOptions {
        resource_version: Some("1".to_owned()),
        ..WatchOptions::default()
    };
    let status = client.watch(&config_maps(), &options).await.err().unwrap();
    assert!(status.requires_relist(), "{status:?}");

    // The consumer above the client lists again by itself.
    let shared: Arc<dyn Client> = Arc::new(client.clone());
    let mut source = ListWatch::new(
        shared,
        config_maps(),
        ListWatchOptions {
            page_size: 1,
            ..ListWatchOptions::default()
        },
    );
    let ListWatchEvent::Replace(items) = source.next().await.unwrap() else {
        panic!("state first");
    };
    assert_eq!(items.len(), 2);
    create(&client, "c").await;
    assert!(
        matches!(source.next().await.unwrap(), ListWatchEvent::Apply(o) if &*o.meta.name == "c")
    );
    server.api.fake.close_watches();
    create(&client, "d").await;
    assert!(
        matches!(source.next().await.unwrap(), ListWatchEvent::Apply(o) if &*o.meta.name == "d")
    );
}

#[tokio::test(start_paused = true)]
async fn throttled_requests_wait_as_told_and_are_repeated() {
    let server = TestServer::start().await;
    let client = server.client(Credentials::Anonymous);
    create(&client, "a").await;

    server
        .api
        .fault(Fault::status(429, &[("retry-after", "7")]));
    server
        .api
        .fault(Fault::status(503, &[("retry-after", "3")]));
    let started = tokio::time::Instant::now();
    client
        .update(&config_map("a"), body("a"), &WriteOptions::default())
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_secs(10));
    assert_eq!(
        server
            .api
            .seen()
            .iter()
            .filter(|s| s.method == Method::PUT)
            .count(),
        3
    );

    // Without the header a failure is the caller's to handle.
    server.api.fault(Fault::status(429, &[]));
    let status = client.get(&config_map("a")).await.unwrap_err();
    assert!(status.is_too_many_requests());

    // And the server's patience is not endless.
    for _ in 0..11 {
        server
            .api
            .fault(Fault::status(429, &[("retry-after", "1")]));
    }
    let status = client.get(&config_map("a")).await.unwrap_err();
    assert!(status.is_too_many_requests());
    assert!(server.api.faults.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_request_without_an_answer_times_out() {
    let server = TestServer::start().await;
    let mut config = server.config(Credentials::Anonymous);
    config.request_timeout = Duration::from_secs(5);
    let client = HttpClient::new(config).unwrap();
    create(&client, "a").await;
    server.api.fault(Fault::Hang);
    let status = client.get(&config_map("a")).await.unwrap_err();
    assert!(status.is_timeout(), "{status:?}");
    // The connection is still good.
    client.get(&config_map("a")).await.unwrap();
    assert_eq!(common::connections(&server), 1);
}

#[tokio::test]
async fn warnings_reach_the_hook_and_plain_errors_get_a_status() {
    let server = TestServer::start().await;
    let heard = Arc::new(Mutex::new(Vec::new()));
    let mut config = server.config(Credentials::Anonymous);
    let sink = heard.clone();
    config.on_warning = Some(Arc::new(move |text| {
        sink.lock().unwrap().push(text.to_owned());
    }));
    let client = HttpClient::new(config).unwrap();
    server.api.warnings.lock().unwrap().extend([
        r#"299 - "v1 ConfigMap is deprecated""#.to_owned(),
        r#"299 - "second""#.to_owned(),
    ]);
    create(&client, "a").await;
    assert_eq!(
        *heard.lock().unwrap(),
        ["v1 ConfigMap is deprecated", "second"]
    );

    server.api.fault(Fault::Respond {
        code: 502,
        headers: vec![],
        body: "<html>bad gateway</html>".to_owned(),
    });
    let status = client.get(&config_map("a")).await.unwrap_err();
    assert_eq!(status.code, 502);
    assert!(status.message.contains("bad gateway"));

    let nodes = GroupVersionResource::from_static("", "v1", "nodes");
    let status = client
        .get(&ResourceRef::cluster(nodes, "n"))
        .await
        .unwrap_err();
    assert!(status.is_not_found());
    assert_eq!(server.api.last().target, "/api/v1/nodes/n");
}

#[tokio::test]
async fn the_client_reconnects_after_the_server_went_away() {
    let mut server = TestServer::start().await;
    let client = server.client(Credentials::Anonymous);
    create(&client, "a").await;
    let mut events = client
        .watch(
            &config_maps(),
            &WatchOptions {
                resource_version: Some("1".into()),
                ..WatchOptions::default()
            },
        )
        .await
        .unwrap();

    server.stop().await;
    // The watch ends, with or without an error, and requests fail as unavailable.
    assert!(!matches!(next(&mut events).await, Some(Ok(_))));
    let status = client.get(&config_map("a")).await.unwrap_err();
    assert!(status.is_service_unavailable(), "{status:?}");

    server.listen().await;
    let mut result = client.get(&config_map("a")).await;
    for _ in 0..50 {
        if result.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        result = client.get(&config_map("a")).await;
    }
    result.unwrap();
}

#[tokio::test]
async fn an_untrusted_server_is_never_sent_the_token() {
    let server = TestServer::start().await;
    let other = TestServer::start().await;
    // The right address, the wrong authority.
    let mut config = other.config(token());
    config.server = v8s_client::Server::parse(&server.url(), None).unwrap();
    let client = HttpClient::new(config).unwrap();
    let status = client.get(&config_map("a")).await.unwrap_err();
    assert!(status.is_service_unavailable(), "{status:?}");
    assert!(server.api.seen().is_empty());

    // The right authority, a name the certificate does not carry.
    let mut config = server.config(token());
    config.server = v8s_client::Server::parse(
        &format!("https://127.0.0.1:{}", server.addr.port()),
        Some("elsewhere.example"),
    )
    .unwrap();
    let client = HttpClient::new(config).unwrap();
    assert!(client.get(&config_map("a")).await.is_err());
    assert!(server.api.seen().is_empty());
}

#[tokio::test]
async fn certificates_identify_the_client_and_are_replaced_without_restart() {
    let server = TestServer::start().await;
    let issue = |name: &str| {
        let spec = LeafSpec {
            common_name: name,
            organization: Some("system:nodes"),
            usage: Usage::Client,
            dns_names: &[],
            ip_addresses: &[],
        };
        server
            .pki
            .client_ca()
            .issue_with_key(
                &spec,
                v8s_crypto::alg::KeyType::DEFAULT,
                Duration::from_secs(3600),
                SystemTime::now(),
            )
            .unwrap()
    };
    let first = issue("system:node:a");
    let client = server.client(Credentials::Certificate {
        chain: vec![first.certificate.clone()],
        key: Arc::new(first.private_key),
    });
    let _ = client.get(&config_map("x")).await;
    assert_eq!(server.api.last().peer.as_deref(), Some("system:node:a"));

    let second = issue("system:node:b");
    client.set_credentials(Credentials::Certificate {
        chain: vec![second.certificate.clone()],
        key: Arc::new(second.private_key),
    });
    let _ = client.get(&config_map("x")).await;
    assert_eq!(server.api.last().peer.as_deref(), Some("system:node:b"));

    let connections = common::connections(&server);
    let another = client.on_another_connection();
    let _ = another.get(&config_map("x")).await;
    assert_eq!(server.api.last().peer.as_deref(), Some("system:node:b"));
    assert_eq!(common::connections(&server), connections + 1);

    client.set_credentials(token());
    for client in [&client, &another] {
        let _ = client.get(&config_map("x")).await;
        assert_eq!(server.api.last().peer, None);
        assert_eq!(
            server.api.last().header("authorization"),
            "Bearer abcdef.0123456789abcdef"
        );
    }
}

#[tokio::test]
async fn a_kubeconfig_with_certificate_files_connects() {
    let server = TestServer::start().await;
    let dir = common::TempDir::new();
    let spec = LeafSpec {
        common_name: "admin",
        organization: None,
        usage: Usage::Client,
        dns_names: &[],
        ip_addresses: &[],
    };
    let identity = server
        .pki
        .client_ca()
        .issue_with_key(
            &spec,
            v8s_crypto::alg::KeyType::DEFAULT,
            Duration::from_secs(3600),
            SystemTime::now(),
        )
        .unwrap();
    write_private(
        &dir.0.join("ca.crt"),
        server.pki.server_ca().trust_pem().as_bytes(),
    )
    .unwrap();
    write_private(
        &dir.0.join("client.crt"),
        identity.certificate_pem().as_bytes(),
    )
    .unwrap();
    write_private(
        &dir.0.join("client.key"),
        identity.private_key_pem().as_bytes(),
    )
    .unwrap();
    let kubeconfig = format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: test\n  cluster:\n    server: {}\n    certificate-authority: ca.crt\nusers:\n- name: admin\n  user:\n    client-certificate: client.crt\n    client-key: client.key\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: admin\ncurrent-context: test\n",
        server.url()
    );
    let path = dir.0.join("kubeconfig");
    write_private(&path, kubeconfig.as_bytes()).unwrap();
    let client = HttpClient::new(v8s_client::load_kubeconfig(&path, None).unwrap()).unwrap();
    create(&client, "a").await;
    assert_eq!(server.api.last().peer.as_deref(), Some("admin"));

    // The admin kubeconfig the server writes is read the same way.
    let admin = server
        .pki
        .admin_kubeconfig(&server.url(), SystemTime::now())
        .unwrap();
    write_private(&path, admin.as_bytes()).unwrap();
    let client = HttpClient::new(v8s_client::load_kubeconfig(&path, None).unwrap()).unwrap();
    client.get(&config_map("a")).await.unwrap();
    assert_eq!(server.api.last().peer.as_deref(), Some("vibernetes-admin"));
}
