//! The pod network against a real kernel. `nix/tests/pod-network` runs this on both
//! machines of the VM cluster, as root, and sends traffic through what it builds.

use std::env;

use bytes::Bytes;
use serde_json::json;
use v8s_api::client::fake::FakeClient;

use super::*;
use crate::Clock;
use crate::cri::fake::FakeRuntime;

struct EnvSecret(Vec<u8>);

impl PresharedSecret for EnvSecret {
    fn read(&self) -> std::pin::Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>> {
        Box::pin(std::future::ready(Ok(self.0.clone())))
    }
}

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

/// `sandbox,pod-ip,protocol,host-ip-or-empty,host-port,container-port`, separated by `;`.
fn host_ports(spec: &str) -> Vec<(String, IpAddr, HostPort)> {
    spec.split(';')
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let fields: Vec<&str> = entry.split(',').collect();
            let protocol = match fields[2] {
                "tcp" => Protocol::Tcp,
                "udp" => Protocol::Udp,
                other => panic!("protocol {other}"),
            };
            let port = HostPort {
                protocol,
                host_ip: Some(fields[3])
                    .filter(|ip| !ip.is_empty())
                    .map(|ip| ip.parse().unwrap()),
                host_port: fields[4].parse().unwrap(),
                container_port: fields[5].parse().unwrap(),
            };
            (fields[0].to_owned(), fields[1].parse().unwrap(), port)
        })
        .collect()
}

#[tokio::test]
#[ignore = "changes the network of the machine it runs on"]
async fn node() {
    let name = var("V8S_VM_NODE");
    let mut config = NetworkConfig::new(
        &name,
        var("V8S_VM_NODE_IP").parse().unwrap(),
        vec![var("V8S_VM_CLUSTER_CIDR").parse().unwrap()],
    );
    config.key_file = PathBuf::from(var("V8S_VM_DIR")).join("wireguard.key");
    if let Ok(secret) = env::var("V8S_VM_SECRET") {
        config.preshared_secret = Some(Arc::new(EnvSecret(secret.into_bytes())));
    }
    let network = PodNetwork::new(config).unwrap();
    let keys = network.keys().unwrap();
    println!("public-key={}", keys.1);

    let client = FakeClient::new();
    let mut nodes = vec![json!({
        "apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
        "spec": {"podCIDRs": [var("V8S_VM_POD_CIDR")]},
    })];
    if let Ok(peer_key) = env::var("V8S_VM_PEER_KEY") {
        nodes.push(json!({
            "apiVersion": "v1", "kind": "Node",
            "metadata": {"name": "peer", "annotations": {
                PUBLIC_KEY_ANNOTATION: peer_key,
                ENDPOINT_ANNOTATION: var("V8S_VM_PEER_ENDPOINT"),
            }},
            "spec": {"podCIDRs": [var("V8S_VM_PEER_POD_CIDR")]},
        }));
    }
    for node in nodes {
        client
            .create(
                &ResourceScope::all(NODES),
                Bytes::from(node.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }
    let runtime = FakeRuntime::new(Clock::starting_at(0));
    let list = client
        .list(&ResourceScope::all(NODES), &ListOptions::default())
        .await
        .unwrap();
    let infos = list
        .items
        .iter()
        .map(|object| (object.meta.name.to_string(), NodeInfo::of(object)))
        .collect();
    assert!(
        network.sync(&client, &*runtime, &keys, &infos).await,
        "{:?}",
        network.not_ready()
    );
    for (sandbox, pod_ip, port) in host_ports(&env::var("V8S_VM_HOST_PORTS").unwrap_or_default()) {
        let mut ports = network
            .dataplane
            .lock()
            .await
            .host_ports
            .get(&sandbox)
            .map(|entry| entry.ports.clone())
            .unwrap_or_default();
        ports.push(port);
        network
            .set_host_ports(&sandbox, &[pod_ip], ports)
            .await
            .unwrap();
    }
    // The second pass must find everything in place.
    assert!(network.sync(&client, &*runtime, &keys, &infos).await);
    for peer in network.peers() {
        println!(
            "peer={} endpoint={} handshake={} received={} sent={}",
            peer.node,
            peer.endpoint,
            peer.last_handshake.unwrap_or(0),
            peer.received_bytes,
            peer.sent_bytes
        );
    }
}
