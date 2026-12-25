//! The API servers a node knows: named for the first contact, then learned from the
//! cluster, which publishes them as the endpoints of the `kubernetes` Service, and kept
//! in the node's state directory for the next start.
//!
//! A learned address is not trusted for being listed: every connection is verified
//! against the cluster's authority, as the first one was.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use v8s_api::client::{Client, ListOptions, Object};
use v8s_api::ident::{GroupVersionResource, ResourceScope};

use crate::config::{Server, Servers};
use crate::connection::jitter;
use crate::identity::write_private;

const FILE: &str = "servers";
const SELECTOR: &str = "kubernetes.io/service-name=kubernetes";

#[derive(Deserialize)]
struct Slice {
    #[serde(default)]
    endpoints: Vec<Endpoint>,
    #[serde(default)]
    ports: Vec<Port>,
}

#[derive(Deserialize)]
struct Endpoint {
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    conditions: Conditions,
}

#[derive(Deserialize, Default)]
struct Conditions {
    ready: Option<bool>,
}

#[derive(Deserialize)]
struct Port {
    name: Option<String>,
    port: Option<u16>,
}

fn add(servers: &mut Vec<Server>, server: Server) {
    if !servers.contains(&server) {
        servers.push(server);
    }
}

/// The servers named now, followed by those an earlier run learned.
pub(crate) fn known(dir: &Path, named: &[Server]) -> Vec<Server> {
    let mut servers = named.to_vec();
    let stored = std::fs::read_to_string(dir.join(FILE)).unwrap_or_default();
    for line in stored.lines() {
        if let Ok(server) = Server::parse(line.trim(), None) {
            add(&mut servers, server);
        }
    }
    servers
}

/// The ready servers in the slices of the `kubernetes` Service.
fn published(slices: &[Object]) -> Vec<Server> {
    let mut servers = Vec::new();
    for slice in slices {
        let Ok(slice) = slice.decode::<Slice>() else {
            continue;
        };
        let https = slice
            .ports
            .iter()
            .find(|port| port.name.as_deref() == Some("https"));
        let Some(port) = https.or(slice.ports.first()).and_then(|port| port.port) else {
            continue;
        };
        for endpoint in &slice.endpoints {
            if endpoint.conditions.ready == Some(false) {
                continue;
            }
            for address in &endpoint.addresses {
                let Ok(address) = address.parse::<IpAddr>() else {
                    continue;
                };
                if let Ok(server) = Server::at(SocketAddr::new(address, port)) {
                    add(&mut servers, server);
                }
            }
        }
    }
    servers
}

/// Keeps `servers` and the file in `dir` at what the cluster publishes, for as long as it
/// is polled. The servers named at start stay in the list, after the published ones: a
/// name in front of the servers outlives each of them.
pub(crate) async fn follow(client: &dyn Client, servers: &Servers, named: &[Server], dir: &Path) {
    let slices = ResourceScope::namespaced(
        GroupVersionResource::from_static("discovery.k8s.io", "v1", "endpointslices"),
        "default",
    );
    let options = ListOptions {
        label_selector: Some(SELECTOR.to_owned()),
        ..ListOptions::default()
    };
    let mut stored = std::fs::read_to_string(dir.join(FILE)).ok();
    loop {
        match client.list(&slices, &options).await {
            Ok(list) => {
                let mut found = published(&list.items);
                let text: String = found.iter().map(|server| format!("{server}\n")).collect();
                if !found.is_empty() {
                    for server in named {
                        add(&mut found, server.clone());
                    }
                    if servers.set(found) {
                        tracing::info!(servers = text.trim_end(), "API servers of the cluster");
                    }
                    if stored.as_deref() != Some(text.as_str()) {
                        match write_private(&dir.join(FILE), text.as_bytes()) {
                            Ok(()) => stored = Some(text),
                            Err(error) => tracing::warn!(%error, "API servers not stored"),
                        }
                    }
                }
            }
            Err(error) => tracing::debug!(%error, "API servers of the cluster not read"),
        }
        tokio::time::sleep(jitter(Duration::from_secs(30), Duration::from_secs(60))).await;
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use serde_json::json;

    use super::*;

    #[allow(
        clippy::needless_pass_by_value,
        reason = "the JSON built here borrows it"
    )]
    fn slice(addresses: &[(&str, Option<bool>)], ports: serde_json::Value) -> Object {
        let endpoints: Vec<_> = addresses
            .iter()
            .map(|(address, ready)| json!({"addresses": [address], "conditions": {"ready": ready}}))
            .collect();
        let body = json!({"metadata": {"name": "s"}, "endpoints": endpoints, "ports": ports});
        Object::from_bytes(Bytes::from(body.to_string())).unwrap()
    }

    #[test]
    fn the_ready_endpoints_of_the_kubernetes_service_are_the_servers() {
        let https = json!([{"name": "metrics", "port": 9}, {"name": "https", "port": 6443}]);
        let found = published(&[
            slice(
                &[
                    ("10.0.0.1", Some(true)),
                    ("10.0.0.2", Some(false)),
                    ("10.0.0.3", None),
                ],
                https,
            ),
            slice(
                &[("fd00::1", Some(true)), ("10.0.0.1", Some(true))],
                json!([{"port": 6443}]),
            ),
            slice(&[("10.0.0.9", Some(true))], json!([])),
            slice(&[("not an address", Some(true))], json!([{"port": 6443}])),
        ]);
        let urls: Vec<String> = found.iter().map(ToString::to_string).collect();
        assert_eq!(
            urls,
            [
                "https://10.0.0.1:6443",
                "https://10.0.0.3:6443",
                "https://[fd00::1]:6443"
            ]
        );
    }

    #[test]
    fn named_servers_come_first_and_stored_ones_are_added_once() {
        let dir = std::env::temp_dir().join(format!("v8s-servers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let named = [Server::parse("https://api.example.test:6443", None).unwrap()];
        assert_eq!(known(&dir, &named), named);

        let text = "https://10.0.0.1:6443\nhttps://api.example.test:6443\nhttp://bad\n\n";
        std::fs::write(dir.join(FILE), text).unwrap();
        let urls: Vec<String> = known(&dir, &named)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            urls,
            ["https://api.example.test:6443", "https://10.0.0.1:6443"]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
