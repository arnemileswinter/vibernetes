//! Drives the proxy against the kernel it runs on, without a cluster.
//! `nix/tests/proxy-check.sh` uses it, as root in network namespaces of its own.
//!
//! `proxy-check proxy [--healthz=<ip>:<port>] <node name> <node ip>...` feeds API objects
//! from standard input through an in-memory API to `v8s_proxy::run`, which writes real
//! nftables rules. Each input line is one of:
//!
//! - a JSON object: created, or replaced if it exists;
//! - `-` and a JSON object: deleted;
//! - `wait`: blocks until the proxy has synced what was sent, then prints
//!   `synced <syncs> <seconds they took>`. The first one starts the proxy.
//!
//! Its health endpoint is where the node's is by default, unless `--healthz` moves it, and
//! is the one port the node has for itself.
//!
//! `proxy-check pod <name>` stands in for a pod: it answers HTTP on port 8080 with
//! `<name> <client address>` and UDP datagrams on port 5353 with `<name>`.

use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{Client, DeleteOptions, Object, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_proxy::{Listeners, Metrics, ProxyConfig, Status};

fn scope(object: &Object) -> Result<ResourceScope, String> {
    let (group, resource) = match &*object.meta.kind {
        "Service" => ("", "services"),
        "EndpointSlice" => ("discovery.k8s.io", "endpointslices"),
        "Node" => ("", "nodes"),
        "ServiceCIDR" => ("networking.k8s.io", "servicecidrs"),
        kind => return Err(format!("no resource for kind {kind:?}")),
    };
    let gvr = GroupVersionResource::new(group, "v1", resource);
    Ok(if object.meta.namespace.is_empty() {
        ResourceScope::all(gvr)
    } else {
        ResourceScope::namespaced(gvr, &*object.meta.namespace)
    })
}

async fn apply(client: &FakeClient, line: &str) -> Result<(), Box<dyn Error>> {
    let (delete, json) = match line.strip_prefix('-') {
        Some(json) => (true, json),
        None => (false, line),
    };
    let bytes = Bytes::copy_from_slice(json.as_bytes());
    let object = Object::from_bytes(bytes.clone()).map_err(|status| format!("{status:?}"))?;
    let scope = scope(&object)?;
    let target = scope.object(&*object.meta.name);
    let result = if delete {
        client
            .delete(&target, &DeleteOptions::default())
            .await
            .map(drop)
    } else if client.get(&target).await.is_ok() {
        client
            .update(&target, bytes, &WriteOptions::default())
            .await
            .map(drop)
    } else {
        client
            .create(&scope, bytes, &WriteOptions::default())
            .await
            .map(drop)
    };
    result.map_err(|status| format!("{status:?}").into())
}

/// Waits for a sync that started after everything sent so far had been seen.
async fn synced(status: &Status, before: &Metrics) -> Metrics {
    // Watch events reach the proxy within this time; a sync follows at once, because the
    // minimum sync period is zero here.
    tokio::time::sleep(Duration::from_millis(100)).await;
    loop {
        let now = status.metrics();
        let caught_up = now.sync_proxy_rules_last_timestamp_seconds
            >= now.sync_proxy_rules_last_queued_timestamp_seconds;
        if now.sync_proxy_rules_duration_seconds.count() > 0 && caught_up && status.health().healthy
        {
            let seconds = now.sync_proxy_rules_duration_seconds.sum()
                - before.sync_proxy_rules_duration_seconds.sum();
            let syncs = now.sync_proxy_rules_duration_seconds.count()
                - before.sync_proxy_rules_duration_seconds.count();
            println!("synced {syncs} {seconds:.3}");
            return now;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn pod(name: &str) -> Result<(), Box<dyn Error>> {
    let http = TcpListener::bind("0.0.0.0:8080").await?;
    let udp = UdpSocket::bind("0.0.0.0:5353").await?;
    let mut buffer = [0; 1024];
    loop {
        tokio::select! {
            connection = http.accept() => {
                let (mut stream, peer) = connection?;
                let body = format!("{name} {}\n", peer.ip());
                let response = format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                // One read holds the whole request of the clients this is for.
                if stream.read(&mut buffer).await.is_ok() {
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            }
            datagram = udp.recv_from(&mut buffer) => {
                let (_, peer) = datagram?;
                udp.send_to(format!("{name}\n").as_bytes(), peer).await?;
            }
        }
    }
}

async fn proxy(mut args: impl Iterator<Item = String>) -> Result<(), Box<dyn Error>> {
    let mut node_name = args.next().ok_or("no node name")?;
    let mut healthz: Option<SocketAddr> = None;
    if let Some(address) = node_name.strip_prefix("--healthz=") {
        healthz = Some(address.parse()?);
        node_name = args.next().ok_or("no node name")?;
    }
    let node_ips: Vec<IpAddr> = args.map(|ip| ip.parse()).collect::<Result<_, _>>()?;
    let primary = *node_ips.first().ok_or("no node address")?;
    let mut config = ProxyConfig::new(node_name, node_ips);
    let healthz = healthz.unwrap_or(v8s_proxy::local_healthz(primary));
    config.healthz_address = Some(healthz);
    config.listeners = Arc::new(Listeners::new([healthz.port()].into()));
    config.min_sync_period = Duration::ZERO;
    let status = Arc::clone(&config.status);
    let tables = Arc::clone(&config.tables);
    let watch = tokio::spawn(async move { tables.follow().await });

    let client = Arc::new(FakeClient::new());
    let (stop, shutdown) = watch::channel(false);
    // The proxy starts at the first `wait`, with what was sent until then as the state
    // it lists: a proxy that starts finds its cluster, not an empty one that fills up.
    let mut start = Some((config, shutdown));
    let mut proxy = None;

    let mut seen = status.metrics();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        match line.trim() {
            "" => {}
            "wait" => {
                if let Some((config, shutdown)) = start.take() {
                    let run = v8s_proxy::run(Arc::clone(&client) as _, config, shutdown);
                    proxy = Some(tokio::spawn(run));
                }
                seen = synced(&status, &seen).await;
            }
            line => apply(&client, line).await?,
        }
    }
    if let Some(proxy) = proxy {
        stop.send(true)?;
        proxy.await??;
    }
    watch.abort();
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (Some("pod"), Some(name)) => pod(&name).await,
        (Some("proxy"), Some(node)) => proxy(std::iter::once(node).chain(args)).await,
        _ => Err(
            "usage: proxy-check proxy [--healthz=<ip>:<port>] <node name> <node ip>... \
             | proxy-check pod <name>"
                .into(),
        ),
    }
}
