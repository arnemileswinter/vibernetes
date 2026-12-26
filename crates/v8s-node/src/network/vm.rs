//! The pod network against a real kernel. `nix/tests/network-check` runs this on both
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
    fn read(
        &self,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<MeshSecret, String>> + Send + '_>> {
        Box::pin(std::future::ready(Ok(MeshSecret {
            current: self.0.clone(),
            next: None,
        })))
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
                "sctp" => Protocol::Sctp,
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

/// Loads the policy table for the namespaces, pods and policies in a file, as the agent
/// does when it starts, and leaves it in the kernel.
async fn enforce(network: &PodNetwork, client: &Arc<FakeClient>, file: &str) {
    let mut sandboxes = Vec::new();
    let objects: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    for object in objects {
        let resource = match object["kind"].as_str().unwrap() {
            "Namespace" => policy::NAMESPACES,
            "Pod" => PODS,
            "NetworkPolicy" => policy::NETWORK_POLICIES,
            other => panic!("kind {other}"),
        };
        let scope = match object["metadata"]["namespace"].as_str() {
            Some(namespace) => ResourceScope::namespaced(resource, namespace),
            None => ResourceScope::all(resource),
        };
        let created = client
            .create(
                &scope,
                Bytes::from(object.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        if object["spec"]["nodeName"] == *network.config.node_name {
            let sandbox = v1::PodSandbox {
                id: format!("sandbox-of-{}", created.meta.uid),
                metadata: Some(v1::PodSandboxMetadata {
                    name: created.meta.name.to_string(),
                    uid: created.meta.uid.to_string(),
                    namespace: created.meta.namespace.to_string(),
                    attempt: 0,
                }),
                ..v1::PodSandbox::default()
            };
            let ips = object["status"]["podIPs"].as_array().unwrap().iter();
            let ips = ips.map(|entry| entry["ip"].as_str().unwrap().parse().unwrap());
            sandboxes.push((sandbox.id.clone(), Sandbox::found(sandbox, ips.collect())));
        }
    }
    let policies = network.policies.as_ref().unwrap();
    policies.adopt(sandboxes).await;
    let started = std::time::Instant::now();
    let api: Arc<dyn Client> = client.clone();
    let running = policies.run(api, &*network.nft);
    let loaded = policies.loaded();
    tokio::select! {
        () = running => unreachable!(),
        () = loaded => {}
        () = tokio::time::sleep(Duration::from_secs(20)) => panic!("policies were not loaded"),
    }
    println!("policies-loaded-after={:?}", started.elapsed());
}

#[tokio::test]
#[ignore = "changes the network of the machine it runs on"]
async fn node() {
    let name = var("V8S_VM_NODE");
    let cidrs = |name: &str| -> Vec<String> { var(name).split(',').map(str::to_owned).collect() };
    let mut config = NetworkConfig::new(
        &name,
        var("V8S_VM_NODE_IP").parse().unwrap(),
        cidrs("V8S_VM_CLUSTER_CIDR")
            .iter()
            .map(|cidr| cidr.parse().unwrap())
            .collect(),
    );
    config.key_file = PathBuf::from(var("V8S_VM_DIR")).join("wireguard.key");
    if let Ok(secret) = env::var("V8S_VM_SECRET") {
        config.preshared_secret = Some(Arc::new(EnvSecret(secret.into_bytes())));
    }
    if env::var("V8S_VM_PODS_REACH_KUBELET").is_ok() {
        config.closed_to_pods.retain(|port| *port != 10250);
    }
    let network = PodNetwork::new(config).unwrap();
    let keys = network.keys().unwrap();
    println!("public-key={}", keys.1);

    let client = Arc::new(FakeClient::new());
    let mut nodes = vec![json!({
        "apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
        "spec": {"podCIDRs": cidrs("V8S_VM_POD_CIDR")},
    })];
    if let Ok(peer_key) = env::var("V8S_VM_PEER_KEY") {
        nodes.push(json!({
            "apiVersion": "v1", "kind": "Node",
            "metadata": {"name": "peer", "annotations": {
                PUBLIC_KEY_ANNOTATION: peer_key,
                ENDPOINT_ANNOTATION: var("V8S_VM_PEER_ENDPOINT"),
            }},
            "spec": {"podCIDRs": cidrs("V8S_VM_PEER_POD_CIDR")},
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
    if let Ok(servers) = env::var("V8S_VM_SERVERS") {
        let servers = servers.split(',').map(|ip| ip.parse().unwrap()).collect();
        network.note_servers("kubernetes", Some(servers));
    }
    if let Ok(ports) = env::var("V8S_VM_CONTROL_PORTS") {
        let ports = ports
            .split(',')
            .map(|pair| pair.parse::<SocketAddr>().unwrap())
            .map(|pair| (pair.ip(), pair.port()))
            .collect();
        *network.control_ports() = Some(ports);
    }
    let synced = network.sync(&*client, &*runtime, Some(&keys), &infos).await;
    if let Ok(expected) = env::var("V8S_VM_EXPECT_NOT_READY") {
        let reason = network.not_ready().expect("the network is ready");
        assert!(reason.contains(&expected), "{reason}");
        println!("not-ready={reason}");
        return;
    }
    assert!(synced, "{:?}", network.not_ready());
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
        match network.set_host_ports(&sandbox, &[pod_ip], ports).await {
            Err(NetworkError::ReservedHostPort(port)) => println!("refused-host-port={port}"),
            set => set.unwrap(),
        }
    }
    if let Ok(address) = env::var("V8S_VM_RUNTIME_STREAMS") {
        network.keep(address.parse().unwrap()).await.unwrap();
    }
    // The second pass must find everything in place.
    assert!(network.sync(&*client, &*runtime, Some(&keys), &infos).await);
    if let Ok(seconds) = env::var("V8S_VM_RELEASE_AFTER") {
        tokio::time::sleep(Duration::from_secs(seconds.parse().unwrap())).await;
        let forwarded = host_ports(&env::var("V8S_VM_HOST_PORTS").unwrap_or_default());
        for (sandbox, _, _) in forwarded {
            network.release_sandbox(&sandbox).await.unwrap();
        }
        println!("released");
    }
    if let Ok(file) = env::var("V8S_VM_OBJECTS") {
        enforce(&network, &client, &file).await;
    }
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
