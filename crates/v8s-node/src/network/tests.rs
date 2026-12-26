use std::sync::atomic::Ordering;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::DeleteOptions;
use v8s_api::client::fake::FakeClient;

use super::mesh::fake::FakeKernel;
use super::netlink::Link;
use super::nft::MESH_INTERFACE;
use super::nft::fake::Recorded;
use super::*;
use crate::Clock;
use crate::cri::CniPlugins;
use crate::cri::fake::FakeRuntime;

struct FixedSecret(Result<MeshSecret, String>);

impl PresharedSecret for FixedSecret {
    fn read(&self) -> Pin<Box<dyn Future<Output = Result<MeshSecret, String>> + Send + '_>> {
        Box::pin(std::future::ready(self.0.clone()))
    }
}

fn secret(current: u8, next: Option<(u8, i64)>) -> MeshSecret {
    MeshSecret {
        current: vec![current; 32],
        next: next.map(|(byte, not_before)| (vec![byte; 32], not_before)),
    }
}

use std::future::Future;
use std::pin::Pin;

struct Fixture {
    dir: PathBuf,
    client: Arc<FakeClient>,
    runtime: Arc<FakeRuntime>,
    kernel: FakeKernel,
    nft: Arc<Recorded>,
    network: Arc<PodNetwork>,
    keys: (PrivateKey, PublicKey),
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(name: &str, configure: impl FnOnce(&mut NetworkConfig)) -> Fixture {
    let dir = std::env::temp_dir().join(format!("v8s-network-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut config = NetworkConfig::new(
        "n1",
        "192.168.1.1".parse().unwrap(),
        vec!["10.42.0.0/16".parse().unwrap()],
    );
    config.cni_conf_dir = dir.join("cni/net.d");
    config.ipam_dir = dir.join("ipam");
    config.ipam_position_dir = dir.join("network/addresses");
    config.key_file = dir.join("network/wireguard.key");
    config.udp_flows = None;
    configure(&mut config);
    let kernel = FakeKernel::default();
    kernel.state().underlay_mtu = 1500;
    let nft = Arc::new(Recorded::default());
    let network = Arc::new(PodNetwork::with(
        config,
        Box::new(kernel.clone()),
        Box::new(nft.clone()),
    ));
    let keys = network.keys().unwrap();
    Fixture {
        dir,
        client: Arc::new(FakeClient::new()),
        runtime: FakeRuntime::new(Clock::starting_at(1_000_000)),
        kernel,
        nft,
        network,
        keys,
    }
}

fn peer_key(byte: u8) -> PublicKey {
    PublicKey::from_bytes([byte; 32])
}

impl Fixture {
    async fn node(&self, name: &str, pod_cidr: Option<&str>, key: Option<u8>) {
        let mut node =
            json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": name}, "spec": {}});
        if let Some(cidr) = pod_cidr {
            node["spec"] = json!({"podCIDR": cidr, "podCIDRs": [cidr]});
        }
        if let Some(key) = key {
            node["metadata"]["annotations"] = json!({
                PUBLIC_KEY_ANNOTATION: peer_key(key).to_base64(),
                ENDPOINT_ANNOTATION: format!("192.168.1.{key}:51820"),
            });
        }
        self.client
            .create(
                &ResourceScope::all(NODES),
                Bytes::from(node.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn nodes(&self) -> BTreeMap<String, NodeInfo> {
        let list = self
            .client
            .list(&ResourceScope::all(NODES), &ListOptions::default())
            .await
            .unwrap();
        list.items
            .iter()
            .map(|object| (object.meta.name.to_string(), NodeInfo::of(object)))
            .collect()
    }

    async fn sync(&self) -> bool {
        let nodes = self.nodes().await;
        let has_links = self.network.config.provider.has_links();
        let keys = has_links.then_some(&self.keys);
        self.network
            .sync(&*self.client, &*self.runtime, keys, &nodes)
            .await
    }

    fn last_script(&self) -> String {
        self.nft
            .scripts
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }

    fn conflist(&self) -> Option<Value> {
        let text =
            std::fs::read_to_string(self.dir.join("cni/net.d").join(conflist::FILE_NAME)).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// A pod on this node with a running sandbox; returns the sandbox id and its address.
    async fn pod_with_sandbox(&self, name: &str, ports: Value) -> (String, IpAddr) {
        let pod = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "default"},
            "spec": {"nodeName": "n1", "containers": [{"name": "c", "image": "i", "ports": ports}]},
        });
        let created = self
            .client
            .create(
                &ResourceScope::namespaced(PODS, "default"),
                Bytes::from(pod.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        let config = v1::PodSandboxConfig {
            metadata: Some(v1::PodSandboxMetadata {
                name: name.to_owned(),
                uid: created.meta.uid.to_string(),
                namespace: "default".to_owned(),
                attempt: 0,
            }),
            ..v1::PodSandboxConfig::default()
        };
        let id = self
            .runtime
            .run_pod_sandbox(config, String::new())
            .await
            .unwrap();
        let status = self.runtime.pod_sandbox_status(&id).await.unwrap();
        (id, status.network.unwrap().ip.parse().unwrap())
    }
}

#[tokio::test]
async fn builds_the_network_of_a_node_with_a_peer() {
    let f = fixture("full", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    f.node("n2", Some("10.42.1.0/24"), Some(2)).await;
    assert!(f.network.not_ready().is_some());
    assert!(f.sync().await, "{:?}", f.network.not_ready());

    let own = &f.nodes().await["n1"];
    assert_eq!(own.public_key, Some(f.keys.1.to_base64()));
    assert_eq!(own.endpoint.as_deref(), Some("192.168.1.1:51820"));

    assert!(
        f.dir
            .join("ipam/vibernetes/last_reserved_ip.0")
            .is_symlink()
    );
    let conflist = f.conflist().unwrap();
    assert_eq!(conflist["plugins"][0]["mtu"], 1440);
    assert_eq!(
        conflist["plugins"][0]["ipam"]["ranges"],
        json!([[{"subnet": "10.42.0.0/24"}]])
    );
    assert!(f.last_script().contains(
        "ip saddr 10.42.0.0/24 ip daddr != { 224.0.0.0/4, 10.42.0.0/16 } oifname != \"v8s-wg\" masquerade"
    ));
    {
        let kernel = f.kernel.state();
        assert_eq!(kernel.forwarding, [Family::V4]);
        assert_eq!(kernel.link.as_ref().unwrap().mtu, 1440);
        assert_eq!(kernel.addresses, ["10.42.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(kernel.device.peers.len(), 1);
        assert_eq!(kernel.device.peers[0].public_key, peer_key(2));
        assert_eq!(kernel.device.peers[0].preshared_key, [0; 32]);
        assert_eq!(kernel.routes.len(), 1);
        assert_eq!(kernel.routes[0].destination.to_string(), "10.42.1.0/24");
        assert_eq!(kernel.routes[0].source, Some("10.42.0.1".parse().unwrap()));
    }
    assert_eq!(f.network.not_ready(), None);
    assert_eq!(f.network.pod_cidrs(), ["10.42.0.0/24".parse().unwrap()]);
    assert_eq!(
        f.network.peers(),
        [PeerStatus {
            node: "n2".to_owned(),
            endpoint: "192.168.1.2:51820".parse().unwrap(),
            allowed_ips: vec!["10.42.1.0/24".parse().unwrap()],
            last_handshake: None,
            received_bytes: 0,
            sent_bytes: 0,
        }]
    );

    // Nothing to publish or to change the second time.
    let revision = f.client.revision();
    let writes = f.kernel.state().writes;
    assert!(f.sync().await);
    assert_eq!(f.client.revision(), revision);
    assert_eq!(f.kernel.state().writes, writes);
}

#[tokio::test]
async fn waits_for_registration_and_a_pod_cidr() {
    let f = fixture("unassigned", |_| {});
    assert!(!f.sync().await);
    assert_eq!(
        f.network.not_ready().unwrap(),
        "the node is not registered yet"
    );
    f.node("n1", None, None).await;
    assert!(!f.sync().await);
    assert_eq!(
        f.network.not_ready().unwrap(),
        "no pod CIDR is assigned to the node yet"
    );
    // The key is published before there is a range, so that peers are ready when there is.
    assert!(f.nodes().await["n1"].public_key.is_some());
    assert!(f.conflist().is_none());
    assert!(f.nft.scripts.lock().unwrap().is_empty());
    assert!(f.network.pod_cidrs().is_empty());
}

#[tokio::test]
async fn refuses_a_pod_cidr_outside_the_cluster_network() {
    let f = fixture("foreign", |_| {});
    f.node("n1", Some("192.168.1.0/24"), None).await;
    assert!(!f.sync().await);
    assert!(f.network.not_ready().unwrap().contains("192.168.1.0/24"));
    assert!(f.conflist().is_none());
}

#[tokio::test]
async fn a_single_node_needs_no_wireguard_and_a_mesh_without_it_is_not_ready() {
    let f = fixture("nowg", |_| {});
    f.kernel.state().wireguard_missing = true;
    f.node("n1", Some("10.42.0.0/24"), None).await;
    assert!(f.sync().await, "{:?}", f.network.not_ready());
    assert!(f.kernel.state().link.is_none());
    assert!(f.conflist().is_some());

    f.node("n2", Some("10.42.1.0/24"), Some(2)).await;
    assert!(!f.sync().await);
    assert!(
        f.network
            .not_ready()
            .unwrap()
            .contains("the kernel has no WireGuard")
    );

    f.kernel.state().wireguard_missing = false;
    assert!(f.sync().await);
}

#[tokio::test]
async fn the_node_is_not_ready_while_a_cni_plugin_is_missing() {
    use std::os::unix::fs::PermissionsExt;

    let f = fixture("plugins", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    let (first, second) = (f.dir.join("bin1"), f.dir.join("bin2"));
    let install = |dir: &std::path::Path, plugin: &str, mode| {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(plugin), "").unwrap();
        std::fs::set_permissions(dir.join(plugin), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    install(&first, "ptp", 0o755);
    install(&second, "host-local", 0o755);
    install(&second, "bandwidth", 0o644);
    f.runtime.set_cni_plugins(CniPlugins {
        dirs: vec![first.clone(), second.clone()],
        loopback: true,
    });
    assert!(!f.sync().await);
    assert_eq!(
        f.network.not_ready().unwrap(),
        format!(
            "no executable CNI plugin bandwidth, loopback in {}, {}, where the container \
             runtime looks for it",
            first.display(),
            second.display()
        )
    );
    // The pods that are there keep their network.
    assert_eq!(f.network.pod_cidrs().len(), 1);

    install(&second, "bandwidth", 0o755);
    install(&first, "loopback", 0o755);
    assert!(f.sync().await, "{:?}", f.network.not_ready());
}

#[tokio::test]
async fn configured_mtu_wins_over_the_detected_one() {
    let f = fixture("mtu", |config| config.mtu = Some(1300));
    f.kernel.state().underlay_mtu = 9000;
    f.node("n1", Some("10.42.0.0/24"), None).await;
    assert!(f.sync().await);
    assert_eq!(f.conflist().unwrap()["plugins"][0]["mtu"], 1300);

    let small = fixture("mtu-small", |_| {});
    small.kernel.state().underlay_mtu = 1300;
    small.node("n1", Some("10.42.0.0/24"), None).await;
    assert!(!small.sync().await);
    assert!(
        small
            .network
            .not_ready()
            .unwrap()
            .contains("less than 1280")
    );
}

#[tokio::test]
async fn a_bogus_node_gets_no_tunnel_and_does_not_break_the_others() {
    let f = fixture("bogus", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    f.node("n2", Some("10.42.1.0/24"), Some(2)).await;
    f.node("thief", Some("10.42.1.0/24"), Some(3)).await;
    f.node("wide", Some("0.0.0.0/0"), Some(4)).await;
    assert!(f.sync().await);
    let peers = f.network.peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].node, "n2");
    assert_eq!(f.kernel.state().routes.len(), 1);
}

#[tokio::test]
async fn preshared_keys_are_derived_per_pair_or_the_mesh_stays_down() {
    let f = fixture("psk", |config| {
        config.preshared_secret = Some(Arc::new(FixedSecret(Ok(secret(5, None)))));
    });
    f.node("n1", Some("10.42.0.0/24"), None).await;
    f.node("n2", Some("10.42.1.0/24"), Some(2)).await;
    f.node("n3", Some("10.42.2.0/24"), Some(3)).await;
    assert!(f.sync().await);
    {
        let kernel = f.kernel.state();
        let key_of = |byte| {
            kernel
                .device
                .peers
                .iter()
                .find(|p| p.public_key == peer_key(byte))
                .unwrap()
                .preshared_key
        };
        let expected = PresharedKey::derive(&[5; 32], &f.keys.1, &peer_key(2)).unwrap();
        assert!(expected.matches(&key_of(2)));
        assert_ne!(key_of(2), key_of(3));
    }

    // A successor is used from its time on, and the switch is scheduled until then.
    for (not_before, byte, scheduled) in [(i64::MAX, 5, true), (0, 6, false)] {
        let rotating = fixture("psk-rotating", |config| {
            config.preshared_secret =
                Some(Arc::new(FixedSecret(Ok(secret(5, Some((6, not_before)))))));
        });
        rotating.node("n1", Some("10.42.0.0/24"), None).await;
        rotating.node("n2", Some("10.42.1.0/24"), Some(2)).await;
        assert!(rotating.sync().await);
        let expected = PresharedKey::derive(&[byte; 32], &rotating.keys.1, &peer_key(2)).unwrap();
        assert!(expected.matches(&rotating.kernel.state().device.peers[0].preshared_key));
        assert_eq!(
            rotating.network.status().rekey_at,
            scheduled.then_some(not_before)
        );
    }

    let down = fixture("psk-down", |config| {
        config.preshared_secret = Some(Arc::new(FixedSecret(Err("forbidden".to_owned()))));
    });
    down.node("n1", Some("10.42.0.0/24"), None).await;
    down.node("n2", Some("10.42.1.0/24"), Some(2)).await;
    assert!(!down.sync().await);
    assert_eq!(down.network.not_ready().unwrap(), "forbidden");
    assert!(down.kernel.state().device.peers.is_empty());
}

#[tokio::test]
async fn host_ports_of_running_sandboxes_are_found_at_start() {
    let f = fixture("hostports", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    let (old, old_ip) = f
        .pod_with_sandbox("old", json!([{"containerPort": 80, "hostPort": 8080}]))
        .await;
    f.pod_with_sandbox("plain", json!([{"containerPort": 80}]))
        .await;

    // Before the first pass nothing is loaded: the kernel keeps what the last agent left.
    let (new, new_ip) = f.pod_with_sandbox("new", json!([])).await;
    let ports = vec![HostPort {
        protocol: Protocol::Udp,
        host_ip: Some("192.168.1.1".parse().unwrap()),
        host_port: 53,
        container_port: 5353,
    }];
    f.network
        .set_host_ports(&new, &[new_ip], ports.clone())
        .await
        .unwrap();
    assert!(f.nft.scripts.lock().unwrap().is_empty());

    assert!(f.sync().await, "{:?}", f.network.not_ready());
    let script = f.last_script();
    assert!(script.contains("flush chain ip v8s-node host-ports\n"));
    assert!(script.contains(&format!(
        "host-ports tcp dport 8080 dnat to {old_ip}:80 comment \"{old}\"\n"
    )));
    assert!(script.contains(&format!(
        "host-ports ip daddr 192.168.1.1 udp dport 53 dnat to {new_ip}:5353 comment \"{new}\"\n"
    )));
    assert_eq!(script.matches(" dnat to ").count(), 2);

    f.network.remove_host_ports(&old).await.unwrap();
    assert!(!f.last_script().contains("8080"));
    let loads = f.nft.scripts.lock().unwrap().len();
    f.network.remove_host_ports(&old).await.unwrap();
    f.network
        .set_host_ports(&new, &[new_ip], ports)
        .await
        .unwrap();
    assert_eq!(f.nft.scripts.lock().unwrap().len(), loads);

    // A refused change leaves the record as the kernel has it.
    f.nft.fail.store(true, Ordering::Relaxed);
    assert!(
        f.network
            .set_host_ports(&new, &[new_ip], Vec::new())
            .await
            .is_err()
    );
    f.nft.fail.store(false, Ordering::Relaxed);
    assert!(f.sync().await);
    assert!(f.last_script().contains("udp dport 53"));
}

#[tokio::test(start_paused = true)]
async fn host_ports_do_not_outlive_a_sync_that_was_given_up() {
    let f = fixture("given-up", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    assert!(f.sync().await);
    let (sandbox, ip) = f.pod_with_sandbox("web", json!([])).await;
    let ports = vec![HostPort {
        protocol: Protocol::Tcp,
        host_ip: None,
        host_port: 8080,
        container_port: 80,
    }];
    let patience = Duration::from_secs(1);

    // The kernel took the rules, but nobody was left to hear it.
    f.nft.hang.store(true, Ordering::Relaxed);
    let ips = [ip];
    let set = f.network.set_host_ports(&sandbox, &ips, ports.clone());
    tokio::time::timeout(patience, set).await.unwrap_err();
    assert!(f.last_script().contains("8080"));
    f.nft.hang.store(false, Ordering::Relaxed);
    f.network.release_sandbox(&sandbox).await.unwrap();
    assert!(!f.last_script().contains("8080"));

    // A removal that is given up before the kernel is asked is made up for by the next.
    f.network
        .set_host_ports(&sandbox, &[ip], ports)
        .await
        .unwrap();
    f.network.dataplane.lock().await.host_ports.remove(&sandbox);
    assert!(f.last_script().contains("8080"));
    f.network.release_sandbox(&sandbox).await.unwrap();
    assert!(!f.last_script().contains("8080"));
}

#[tokio::test(start_paused = true)]
async fn follows_the_nodes_of_the_cluster() {
    let f = fixture("run", |_| {});
    let network = f.network.clone();
    let client: Arc<dyn Client> = f.client.clone();
    let runtime = f.runtime.clone();
    let task = tokio::spawn(async move { network.run(client, runtime).await });
    let settle = || tokio::time::sleep(Duration::from_secs(1));

    settle().await;
    assert!(f.network.not_ready().is_some());
    f.node("n1", Some("10.42.0.0/24"), None).await;
    settle().await;
    assert_eq!(f.network.not_ready(), None);
    assert!(f.kernel.state().link.is_none());

    f.node("n2", Some("10.42.1.0/24"), Some(2)).await;
    settle().await;
    assert_eq!(f.kernel.state().device.peers.len(), 1);

    f.client
        .delete(
            &ResourceRef::cluster(NODES, "n2"),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    settle().await;
    assert!(f.kernel.state().device.peers.is_empty());
    assert!(f.kernel.state().routes.is_empty());

    // What breaks in the kernel is repaired without any change in the cluster.
    f.node("n3", Some("10.42.2.0/24"), Some(3)).await;
    settle().await;
    f.kernel.state().routes.clear();
    tokio::time::sleep(REPAIR_PERIOD).await;
    assert_eq!(f.kernel.state().routes.len(), 1);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_pod_is_admitted_once_the_rules_apply_to_its_link() {
    let f = fixture("links", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    let network = f.network.clone();
    let client: Arc<dyn Client> = f.client.clone();
    let runtime = f.runtime.clone();
    let task = tokio::spawn(async move { network.run(client, runtime).await });
    tokio::time::sleep(Duration::from_secs(2)).await;
    // The links of pods that were there before the agent.
    let range: Vec<Cidr> = vec!["10.42.0.0/24".parse().unwrap()];
    assert_eq!(f.kernel.state().marked[0], range);

    let mut pod: Pod = serde_json::from_value(json!({
        "metadata": {"namespace": "ns", "name": "web"}, "spec": {"containers": []},
    }))
    .unwrap();
    let ip: IpAddr = "10.42.0.5".parse().unwrap();
    let admit = async |pod: &Pod, ip| f.network.admit_sandbox("sandbox", pod, &[ip]).await;
    f.kernel.state().marked.clear();
    admit(&pod, ip).await.unwrap();
    assert_eq!(f.kernel.state().marked, [vec![Cidr::host(ip)]]);

    f.kernel.state().pods_unrouted = true;
    let refused = admit(&pod, ip).await.unwrap_err();
    assert!(matches!(refused, NetworkError::Policy(_)));
    assert_eq!(
        refused.to_string(),
        "no link of the node leads to the pod address 10.42.0.5"
    );
    let refused = f.network.admit_sandbox("sandbox", &pod, &[]).await;
    assert_eq!(
        refused.unwrap_err().to_string(),
        "the runtime gave the pod no address"
    );
    pod.spec.as_mut().unwrap().host_network = Some(true);
    admit(&pod, "192.168.1.1".parse().unwrap()).await.unwrap();
    f.network.admit_sandbox("sandbox", &pod, &[]).await.unwrap();
    task.abort();
}

#[tokio::test]
async fn dead_sandboxes_with_addresses_are_adopted_before_the_running_ones() {
    let f = fixture("adopted", |_| {});
    let (live, live_ip) = f.pod_with_sandbox("live", json!([])).await;
    let (dead, dead_ip) = f.pod_with_sandbox("dead", json!([])).await;
    let (stopped, _) = f.pod_with_sandbox("stopped", json!([])).await;
    f.runtime.lose_sandbox(&dead);
    f.runtime.stop_pod_sandbox(&stopped).await.unwrap();
    let adopted = async || {
        let found = PodNetwork::sandboxes_to_adopt(&*f.runtime).await?;
        let found = found.into_iter().map(|(id, sandbox)| (id, sandbox.ips));
        Ok::<Vec<_>, NetworkError>(found.collect())
    };
    let dead = (dead, vec![dead_ip]);
    let live = (live, vec![live_ip]);
    assert_eq!(adopted().await.unwrap(), [dead, live.clone()]);

    let fail = |kind| {
        let error = cri::RuntimeError::new(kind, "no answer");
        f.runtime.fail_next("PodSandboxStatus", error);
    };
    // Two of the three are dead; one that cannot be read does not hold up the others.
    fail(cri::ErrorKind::Other);
    fail(cri::ErrorKind::Other);
    assert_eq!(adopted().await.unwrap(), [live]);
    fail(cri::ErrorKind::Unavailable);
    assert!(adopted().await.is_err());
}

const LINKED: &str = "10.42.0.5";

/// A node whose network is ready, with a lease of [`LINKED`] for `sandbox`.
async fn node_with_a_lease(name: &str) -> Fixture {
    let f = fixture(name, |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    assert!(f.sync().await);
    let leases = f.dir.join("ipam/vibernetes");
    std::fs::create_dir_all(&leases).unwrap();
    std::fs::write(leases.join(LINKED), "sandbox\r\neth0").unwrap();
    f
}

/// Whether the pod counts as cut off now.
fn is_lost(f: &Fixture, sandbox: &str, host_network: bool) -> bool {
    let pod: Pod = serde_json::from_value(json!({
        "metadata": {"namespace": "ns", "name": "web"},
        "spec": {"containers": [], "hostNetwork": host_network},
    }))
    .unwrap();
    let ip = LINKED.parse().unwrap();
    f.network.has_lost_link(sandbox, &pod, &[ip])
}

/// Whether the pod counts as cut off at any of many looks from now on.
async fn is_ever_lost(f: &Fixture, sandbox: &str, host_network: bool) -> bool {
    for _ in 0..10 {
        if is_lost(f, sandbox, host_network) {
            return true;
        }
        tokio::time::sleep(LINK_LOST_AFTER).await;
    }
    false
}

#[tokio::test(start_paused = true)]
async fn a_link_is_lost_after_two_looks_apart() {
    let f = node_with_a_lease("lost").await;
    assert!(!is_ever_lost(&f, "sandbox", false).await);
    f.kernel.state().pod_links_deleted = true;
    assert!(!is_lost(&f, "sandbox", false));
    assert!(!is_lost(&f, "sandbox", false), "looks right after another");
    tokio::time::sleep(LINK_LOST_AFTER).await;
    assert!(is_lost(&f, "sandbox", false));
    // It stays lost when stopping the sandbox failed.
    f.network.release_sandbox("sandbox").await.unwrap();
    assert!(is_lost(&f, "sandbox", false));
}

#[tokio::test(start_paused = true)]
async fn a_look_in_doubt_starts_the_wait_for_a_lost_link_again() {
    let f = node_with_a_lease("doubt").await;
    type Doubt = fn(&Fixture, bool);
    let doubts: [(&str, Doubt); 3] = [
        ("the link is there", |f, doubt| {
            f.kernel.state().pod_links_deleted = !doubt;
        }),
        ("the kernel does not answer", |f, doubt| {
            f.kernel.state().links_unanswered = doubt;
        }),
        ("the network is being set up", |f, doubt| {
            f.network.status().not_ready = doubt.then(|| "not yet".to_owned());
        }),
    ];
    for (name, doubt) in doubts {
        f.kernel.state().pod_links_deleted = false;
        assert!(!is_lost(&f, "sandbox", false), "{name}");
        f.kernel.state().pod_links_deleted = true;
        assert!(!is_lost(&f, "sandbox", false), "{name}");
        tokio::time::sleep(LINK_LOST_AFTER).await;
        doubt(&f, true);
        assert!(!is_ever_lost(&f, "sandbox", false).await, "{name}");
        doubt(&f, false);
        assert!(!is_lost(&f, "sandbox", false), "{name}");
        tokio::time::sleep(LINK_LOST_AFTER).await;
        assert!(is_lost(&f, "sandbox", false), "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_links_this_node_made_and_this_agent_saw_are_lost() {
    let f = node_with_a_lease("foreign").await;
    for (sandbox, host_network) in [("other", false), ("sandbox", true)] {
        assert!(!is_lost(&f, sandbox, host_network));
        f.kernel.state().pod_links_deleted = true;
        assert!(!is_ever_lost(&f, sandbox, host_network).await, "{sandbox}");
        f.kernel.state().pod_links_deleted = false;
    }

    // An agent that has just started finds neither the link nor a route to the pod.
    f.kernel.state().pod_links_deleted = true;
    f.kernel.state().pods_unrouted = true;
    assert!(!is_ever_lost(&f, "sandbox", false).await);

    // The lease went after the link was seen.
    f.kernel.state().pod_links_deleted = false;
    f.kernel.state().pods_unrouted = false;
    assert!(!is_lost(&f, "sandbox", false));
    f.kernel.state().pod_links_deleted = true;
    std::fs::remove_dir_all(f.dir.join("ipam")).unwrap();
    assert!(!is_ever_lost(&f, "sandbox", false).await);
}

#[tokio::test(start_paused = true)]
async fn flushed_tables_are_written_again_the_policies_first() {
    let f = fixture("flushed", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    let network = f.network.clone();
    let client: Arc<dyn Client> = f.client.clone();
    let runtime = f.runtime.clone();
    let task = tokio::spawn(async move { network.run(client, runtime).await });
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(f.network.not_ready(), None);
    f.nft.take();

    f.nft.flush();
    // One period of the look that needs no report from the kernel.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let scripts = f.nft.take();
    assert_eq!(scripts.len(), 2, "{scripts:?}");
    assert!(scripts[0].starts_with("add table inet v8s-policy\ndelete table inet v8s-policy\n"));
    assert!(
        scripts[1].starts_with(
            "add table ip v8s-node\ndelete table ip v8s-node\nadd table ip v8s-node\n"
        )
    );
    assert!(scripts[1].contains("flush chain ip v8s-node host-ports\n"));

    // What the node wrote is no loss.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(f.nft.take().is_empty());
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_lost_table_stays_away_while_the_policies_do() {
    let f = fixture("lost", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    assert!(f.sync().await);
    f.nft.take();
    f.nft.flush();
    // Nothing enforces policies here.
    assert!(!f.sync().await);
    assert_eq!(
        f.network.not_ready().unwrap(),
        "the node's nftables table is gone and the network policies are not back yet"
    );
    assert!(f.nft.take().is_empty());
}

#[derive(Default)]
struct RecordedFlows(Mutex<Vec<(u16, SocketAddr)>>);

impl UdpFlows for RecordedFlows {
    fn forget(&self, host_port: u16, target: SocketAddr) -> std::io::Result<()> {
        self.0.lock().unwrap().push((host_port, target));
        Ok(())
    }
}

#[tokio::test]
async fn udp_flows_of_host_ports_that_are_gone_are_ended() {
    let flows = Arc::new(RecordedFlows::default());
    let recorded = flows.clone();
    let f = fixture("udp-flows", move |config| {
        config.udp_flows = Some(recorded);
    });
    f.node("n1", Some("10.42.0.0/24"), None).await;
    assert!(f.sync().await);
    let ip: IpAddr = "10.42.0.5".parse().unwrap();
    let port = |protocol, host_port| HostPort {
        protocol,
        host_ip: None,
        host_port,
        container_port: 53,
    };
    let both = vec![
        port(Protocol::Udp, 5353),
        port(Protocol::Tcp, 5353),
        port(Protocol::Udp, 5354),
    ];
    f.network.set_host_ports("s1", &[ip], both).await.unwrap();
    assert!(flows.0.lock().unwrap().is_empty());

    let one = vec![port(Protocol::Udp, 5353), port(Protocol::Tcp, 5353)];
    f.network.set_host_ports("s1", &[ip], one).await.unwrap();
    let target = SocketAddr::new(ip, 53);
    assert_eq!(*flows.0.lock().unwrap(), [(5354, target)]);

    // A pass that changes nothing ends nothing.
    assert!(f.sync().await);
    assert_eq!(flows.0.lock().unwrap().len(), 1);

    f.network.remove_host_ports("s1").await.unwrap();
    assert_eq!(*flows.0.lock().unwrap(), [(5354, target), (5353, target)]);
}

#[tokio::test]
async fn host_ports_of_the_node_itself_are_refused() {
    let f = fixture("reserved-hostports", |config| {
        config.reserved_host_ports.push(10248);
    });
    let port = |host_port: u16, host_ip: Option<&str>| HostPort {
        protocol: Protocol::Tcp,
        host_ip: host_ip.map(|ip| ip.parse().unwrap()),
        host_port,
        container_port: 80,
    };
    for reserved in [6443, 6444, 10248, 10250, 51820] {
        assert_eq!(
            f.network
                .reserved_host_port(&[port(8080, None), port(reserved, Some("127.0.0.1"))]),
            Some(reserved)
        );
    }
    assert_eq!(f.network.reserved_host_port(&[port(8080, None)]), None);
}

#[tokio::test]
async fn a_node_left_to_a_foreign_cni_keeps_nothing_but_what_is_closed_to_pods() {
    let f = fixture("foreign", |config| {
        config.provider = Provider::Foreign;
        config.services = false;
    });
    f.node("n1", Some("10.42.0.0/24"), Some(1)).await;
    f.kernel.state().link = Some(Link {
        index: 7,
        name: MESH_INTERFACE.to_owned(),
        mtu: 1440,
        up: true,
        group: 0,
    });
    let conflist = f.dir.join("cni/net.d").join(conflist::FILE_NAME);
    std::fs::create_dir_all(conflist.parent().unwrap()).unwrap();
    std::fs::write(&conflist, "{}").unwrap();
    let left = [
        policy::TABLE,
        "ip v8s-proxy",
        "ip6 v8s-proxy",
        "ip v8s-node",
    ];
    for table in left {
        f.nft.apply(&format!("add table {table}\n")).await.unwrap();
    }

    f.nft.fail.store(true, Ordering::Relaxed);
    assert!(f.network.remove_left_parts(&*f.runtime).await.is_err());
    f.nft.fail.store(false, Ordering::Relaxed);
    f.network.remove_left_parts(&*f.runtime).await.unwrap();
    for table in &left[..3] {
        assert_eq!(f.nft.table(table), TableId::Absent, "{table}");
    }
    assert!(!conflist.exists());
    assert_eq!(f.kernel.state().link, None);

    assert!(f.sync().await, "{:?}", f.network.not_ready());
    let own = &f.nodes().await["n1"];
    assert_eq!((&own.public_key, &own.endpoint), (&None, &None));
    assert_eq!(f.network.pod_cidrs(), ["10.42.0.0/24".parse().unwrap()]);
    let script = f.last_script();
    assert!(script.contains("pod-input ip saddr 10.42.0.0/16 tcp dport { 6444, 10250 } drop"));
    for none in ["masquerade", "iifgroup", "jump"] {
        assert!(!script.contains(none), "{script}");
    }
    assert!(!conflist.exists());
    assert_eq!(f.kernel.state().link, None);
    assert!(f.kernel.state().marked.is_empty());

    // A link the node did not make is neither marked nor missed.
    let ports = json!([{"containerPort": 80, "hostPort": 8080}]);
    let (sandbox, ip) = f.pod_with_sandbox("web", ports).await;
    let pod = Pod::default();
    f.kernel.state().pods_unrouted = true;
    f.network
        .admit_sandbox(&sandbox, &pod, &[ip])
        .await
        .unwrap();
    assert!(!f.network.has_lost_link(&sandbox, &pod, &[ip]));
    assert!(!f.last_script().contains("8080"));
}

#[tokio::test]
async fn nothing_is_left_or_built_while_pods_have_links_of_the_other_kind() {
    let tables = [policy::TABLE, "ip v8s-proxy", "ip v8s-node"];
    let f = fixture("foreign-late", |config| {
        config.provider = Provider::Foreign;
        config.services = false;
    });
    for table in tables {
        f.nft.apply(&format!("add table {table}\n")).await.unwrap();
    }
    let conflist = f.dir.join("cni/net.d").join(conflist::FILE_NAME);
    std::fs::create_dir_all(conflist.parent().unwrap()).unwrap();
    std::fs::write(&conflist, "{}").unwrap();
    let (own, ip) = f.pod_with_sandbox("own", json!([])).await;
    let leases = f.dir.join("ipam/vibernetes");
    let lease = |id: &str, ip: IpAddr| {
        std::fs::create_dir_all(&leases).unwrap();
        std::fs::write(leases.join(ip.to_string()), format!("{id}\r\neth0")).unwrap();
    };
    lease(&own, ip);
    let refused = f.network.remove_left_parts(&*f.runtime).await;
    assert_eq!(
        refused.unwrap_err().to_string(),
        "pod default/own still runs in the pod network of the node, which is turned off: drain \
         the node and reboot it"
    );
    for table in tables {
        assert_ne!(f.nft.table(table), TableId::Absent, "{table}");
    }
    assert!(conflist.exists());
    let admitted = f.network.admit_sandbox(&own, &Pod::default(), &[ip]).await;
    assert!(admitted.is_err(), "under no policies");
    let host: Pod =
        serde_json::from_value(json!({"spec": {"containers": [], "hostNetwork": true}})).unwrap();
    f.network.admit_sandbox("host", &host, &[]).await.unwrap();
    f.runtime.stop_pod_sandbox(&own).await.unwrap();
    f.pod_with_sandbox("other", json!([])).await;
    f.network.remove_left_parts(&*f.runtime).await.unwrap();
    assert_eq!(f.nft.table(policy::TABLE), TableId::Absent);
    assert!(!conflist.exists());

    let f = fixture("own-late", |_| {});
    let (other, ip) = f.pod_with_sandbox("other", json!([])).await;
    let network = f.network.clone();
    let client: Arc<dyn Client> = f.client.clone();
    let runtime = f.runtime.clone();
    f.node("n1", Some("10.42.0.0/24"), None).await;
    let task = tokio::spawn(async move { network.run(client, runtime).await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        f.network.not_ready().unwrap(),
        "pod default/other still runs in the pod network of another CNI plugin: drain the node \
         and reboot it"
    );
    assert!(f.nft.scripts.lock().unwrap().is_empty());
    assert!(f.conflist().is_none());
    task.abort();
    let leases = f.dir.join("ipam/vibernetes");
    std::fs::create_dir_all(&leases).unwrap();
    std::fs::write(leases.join(ip.to_string()), format!("{other}\r\neth0")).unwrap();
    f.network.remove_left_parts(&*f.runtime).await.unwrap();
}

#[tokio::test]
async fn sandboxes_in_doubt_do_not_hold_up_a_node_that_had_the_pod_network() {
    // The second one cannot even be asked for its addresses.
    for (name, is_silent) in [("no-lease", false), ("silent", true)] {
        let f = fixture(name, |_| {});
        f.node("n1", Some("10.42.0.0/24"), None).await;
        let conflist = f.dir.join("cni/net.d").join(conflist::FILE_NAME);
        std::fs::create_dir_all(conflist.parent().unwrap()).unwrap();
        std::fs::write(&conflist, "{}").unwrap();
        f.pod_with_sandbox("web", json!([])).await;
        for _ in 0..if is_silent { 100 } else { 0 } {
            let error = cri::RuntimeError::new(ErrorKind::Other, "no answer");
            f.runtime.fail_next("PodSandboxStatus", error);
        }
        let network = f.network.clone();
        let client: Arc<dyn Client> = f.client.clone();
        let runtime = f.runtime.clone();
        let task = tokio::spawn(async move { network.run(client, runtime).await });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(f.network.not_ready(), None, "{name}");
        task.abort();
    }
}

#[tokio::test]
async fn a_node_the_cluster_expects_otherwise_is_not_ready() {
    let (cluster, mismatch) = watch::channel(Some("told otherwise".to_owned()));
    let f = fixture("mismatch", |config| config.mismatch = Some(mismatch));
    f.node("n1", Some("10.42.0.0/24"), None).await;
    let both = "told otherwise; the pod network is not configured yet";
    assert_eq!(f.network.not_ready().unwrap(), both);
    assert!(f.sync().await);
    assert_eq!(f.network.not_ready().unwrap(), "told otherwise");
    cluster.send_replace(None);
    assert_eq!(f.network.not_ready(), None);

    // It takes nothing away before the cluster agrees.
    let (cluster, mismatch) = watch::channel(Some("told otherwise".to_owned()));
    let f = fixture("mismatch-parts", |config| {
        config.provider = Provider::NodeWithoutPolicies;
        config.mismatch = Some(mismatch);
    });
    let table = format!("add table {}\n", policy::TABLE);
    f.nft.apply(&table).await.unwrap();
    let network = f.network.clone();
    let client: Arc<dyn Client> = f.client.clone();
    let runtime = f.runtime.clone();
    let task = tokio::spawn(async move { network.run(client, runtime).await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_ne!(f.nft.table(policy::TABLE), TableId::Absent);
    cluster.send_replace(None);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(f.nft.table(policy::TABLE), TableId::Absent);
    task.abort();
}

#[tokio::test]
async fn policies_that_are_turned_off_leave_no_table_and_hold_no_pod_back() {
    let f = fixture("without-policies", |config| {
        config.provider = Provider::NodeWithoutPolicies;
    });
    f.node("n1", Some("10.42.0.0/24"), None).await;
    for table in [policy::TABLE, "ip v8s-proxy"] {
        f.nft.apply(&format!("add table {table}\n")).await.unwrap();
    }
    f.network.remove_left_parts(&*f.runtime).await.unwrap();
    assert_eq!(f.nft.table(policy::TABLE), TableId::Absent);
    assert_ne!(f.nft.table("ip v8s-proxy"), TableId::Absent);
    assert!(f.sync().await, "{:?}", f.network.not_ready());
    assert!(f.conflist().is_some());
    assert!(f.last_script().contains("guard iifgroup"));
    let ip = "10.42.0.5".parse().unwrap();
    let admitted = f.network.admit_sandbox("s1", &Pod::default(), &[ip]).await;
    admitted.unwrap();
    assert_eq!(f.nft.table(policy::TABLE), TableId::Absent);
}

#[tokio::test]
async fn a_foreign_cni_is_not_told_of_host_ports_of_the_node_itself() {
    let pod: Pod = serde_json::from_value(json!({"spec": {"containers": [{"name": "c", "ports": [
        {"containerPort": 80, "hostPort": 8080}, {"containerPort": 81, "hostPort": 10250},
    ]}]}}))
    .unwrap();
    let mappings = || {
        [8080, 10250].map(|host_port| v1::PortMapping {
            host_port,
            ..v1::PortMapping::default()
        })
    };
    let host_ports = |f: &Fixture, pod: &Pod| {
        let mut mappings = mappings();
        let refused = f.network.withhold_host_ports(pod, &mut mappings).is_err();
        (refused, mappings.map(|mapping| mapping.host_port))
    };
    let foreign = fixture("foreign-hostports", |config| {
        config.provider = Provider::Foreign;
    });
    assert_eq!(host_ports(&foreign, &pod), (true, [0, 0]));
    assert_eq!(
        host_ports(&foreign, &Pod::default()),
        (false, [8080, 10250])
    );
    let own = fixture("own-hostports", |_| {});
    assert_eq!(host_ports(&own, &pod), (false, [8080, 10250]));
}

#[tokio::test]
async fn no_rule_leads_from_a_port_of_the_node_itself_to_a_pod() {
    let f = fixture("reserved-hostport-rules", |config| {
        config.reserved_host_ports.push(10248);
    });
    f.node("n1", Some("10.42.0.0/24"), None).await;
    // Both sandboxes run already when the agent starts.
    f.pod_with_sandbox("old", json!([{"containerPort": 80, "hostPort": 10256}]))
        .await;
    let (sandbox, ip) = f
        .pod_with_sandbox("web", json!([{"containerPort": 80, "hostPort": 8080}]))
        .await;
    assert!(f.sync().await, "{:?}", f.network.not_ready());
    let to_pods = |script: &str| -> Vec<String> {
        script
            .lines()
            .filter(|line| line.contains(" dnat to "))
            .map(str::to_owned)
            .collect()
    };
    let before = to_pods(&f.last_script());
    assert_eq!(before.len(), 1, "{before:?}");
    assert!(before[0].contains(" host-ports tcp dport 8080 dnat to "));

    for reserved in [6443, 6444, 10248, 10250, 10256, 51820] {
        for host_ip in [None, Some("127.0.0.1"), Some("192.168.1.1"), Some("::1")] {
            let ports = vec![HostPort {
                protocol: Protocol::Tcp,
                host_ip: host_ip.map(|ip| ip.parse().unwrap()),
                host_port: reserved,
                container_port: 80,
            }];
            let refused = f.network.set_host_ports(&sandbox, &[ip], ports).await;
            assert!(
                matches!(&refused, Err(NetworkError::ReservedHostPort(port)) if *port == reserved),
                "{reserved} on {host_ip:?}: {refused:?}"
            );
        }
    }
    assert!(f.sync().await);
    assert_eq!(to_pods(&f.last_script()), before);
}

#[tokio::test]
async fn the_proxy_is_told_which_tcp_ports_lead_to_pods() {
    let f = fixture("host-ports-told", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    let (old, ip) = f
        .pod_with_sandbox("old", json!([{"containerPort": 80, "hostPort": 30100}]))
        .await;
    let told = f.network.listeners().host_ports();
    assert!(told.borrow().is_empty());
    assert!(f.sync().await, "{:?}", f.network.not_ready());
    let every = |port: u16| (port, v8s_proxy::At::Every(Family::V4));
    assert_eq!(*told.borrow(), BTreeSet::from([every(30100)]));

    let port = |protocol, host_port| HostPort {
        protocol,
        host_ip: None,
        host_port,
        container_port: 80,
    };
    let both = vec![port(Protocol::Tcp, 30101), port(Protocol::Udp, 30102)];
    f.network.set_host_ports("new", &[ip], both).await.unwrap();
    assert_eq!(*told.borrow(), BTreeSet::from([every(30100), every(30101)]));
    f.network.remove_host_ports(&old).await.unwrap();
    assert_eq!(*told.borrow(), BTreeSet::from([every(30101)]));
}

#[tokio::test]
async fn streams_reach_the_runtime_on_a_port_a_pod_has_as_host_port() {
    let f = fixture("runtime-streams", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    let (_, ip) = f
        .pod_with_sandbox("web", json!([{"containerPort": 80, "hostPort": 40001}]))
        .await;
    let rule = |port: u16| format!("tcp dport {port} dnat to 127.0.0.1:{port}\n");
    let keep = async |port: u16| {
        f.network
            .keep(SocketAddr::new("127.0.0.1".parse().unwrap(), port))
            .await
    };

    // What an earlier agent forwarded is still in force before the first pass.
    keep(40001).await.unwrap();
    keep(40001).await.unwrap();
    let scripts = f.nft.take();
    assert_eq!(scripts.len(), 1, "{scripts:?}");
    assert!(scripts[0].contains("\ninsert rule ip v8s-node output ip daddr 127.0.0.1 tcp"));
    assert!(!scripts[0].contains("flush"));

    assert!(f.sync().await, "{:?}", f.network.not_ready());
    let script = f.last_script();
    let forwarded = format!("host-ports tcp dport 40001 dnat to {ip}:80 ");
    assert!(script.contains(&forwarded), "{script}");
    assert!(script.contains(&rule(40001)), "{script}");
    let loads = f.nft.scripts.lock().unwrap().len();
    keep(40001).await.unwrap();
    assert_eq!(f.nft.scripts.lock().unwrap().len(), loads);

    // A runtime that started again listens elsewhere; a stream waits for its rule.
    f.nft.fail.store(true, Ordering::Relaxed);
    assert!(keep(40002).await.is_err());
    f.nft.fail.store(false, Ordering::Relaxed);
    let mut told = f.network.listeners().runtime_streams();
    assert_eq!(told.borrow_and_update().unwrap().port(), 40001);
    keep(40002).await.unwrap();
    assert_eq!(told.borrow_and_update().unwrap().port(), 40002);
    let script = f.last_script();
    assert!(script.contains(&rule(40002)), "{script}");
    assert!(!script.contains(&rule(40001)), "{script}");
    assert!(script.contains(&forwarded), "{script}");
}

#[tokio::test(start_paused = true)]
async fn leftovers_of_an_earlier_agent_are_out_of_the_way_without_the_api_server() {
    let f = fixture("leftovers", |_| {});
    let old = "add table ip v8s-node\nadd table ip6 v8s-node\n";
    f.nft.apply(old).await.unwrap();
    f.nft.take();
    f.nft.fail.store(true, Ordering::Relaxed);
    // The node is not in the cluster: no pass gets as far as the table.
    let network = f.network.clone();
    let client: Arc<dyn Client> = f.client.clone();
    let runtime = f.runtime.clone();
    let task = tokio::spawn(async move { network.run(client, runtime).await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    f.nft.fail.store(false, Ordering::Relaxed);
    tokio::time::sleep(RETRY_AFTER).await;
    assert!(f.network.not_ready().is_some());
    let scripts = f.nft.take();
    let script = scripts
        .iter()
        .find(|script| script.contains("v8s-node"))
        .unwrap();
    for hook in ["prerouting", "output"] {
        let rule = format!(
            "insert rule ip v8s-node {hook} fib daddr type local \
             meta l4proto {{ tcp, udp, sctp }} th dport \
             {{ 6443, 6444, 10250, 10256, 51820 }} dnat to ip daddr\n"
        );
        assert!(script.contains(&rule), "{script}");
    }
    assert!(!script.contains("host-ports"), "{script}");
    assert!(script.ends_with("add table ip6 v8s-node\ndelete table ip6 v8s-node\n"));
    assert_eq!(f.nft.table("ip6 v8s-node"), TableId::Absent);
    task.abort();
}

#[tokio::test]
async fn streams_reach_a_runtime_in_a_family_no_pod_has() {
    let f = fixture("foreign-streams", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    f.nft.apply("add table ip6 v8s-node\n").await.unwrap();
    f.nft.take();
    let listener: SocketAddr = "[::1]:40001".parse().unwrap();
    let rule = "rule ip6 v8s-node output ip6 daddr ::1 tcp dport 40001 dnat to [::1]:40001\n";

    f.network.keep(listener).await.unwrap();
    assert!(f.last_script().ends_with(&format!("insert {rule}")));
    // What an earlier agent had there goes, and the streams stay.
    f.network.clear_leftovers().await.unwrap();
    let script = f.last_script();
    assert!(script.starts_with("add table ip6 v8s-node\ndelete table ip6 v8s-node\n"));
    assert!(script.ends_with(&format!("insert {rule}")));

    assert!(f.sync().await, "{:?}", f.network.not_ready());
    let script = f.last_script();
    assert!(
        script.contains("delete table ip6 v8s-node\nadd table ip6 v8s-node\n")
            && script.ends_with(&format!("insert {rule}")),
        "{script}"
    );
    f.nft.take();
    f.network.clear_leftovers().await.unwrap();
    assert!(f.nft.take().is_empty());
}

#[tokio::test]
async fn nodes_and_servers_without_a_node_are_closed_to_pods_alike() {
    let f = fixture("node-set", |_| {});
    f.node("n1", Some("10.42.0.0/24"), None).await;
    f.node("n2", Some("10.42.1.0/24"), Some(2)).await;
    let server = || Some(vec!["192.168.1.9".parse().unwrap()]);
    assert!(f.network.note_servers("kubernetes", server()));
    assert!(!f.network.note_servers("kubernetes", server()));
    assert!(f.sync().await, "{:?}", f.network.not_ready());
    let script = f.last_script();
    assert!(
        script.contains("add element ip v8s-node nodes { 192.168.1.2, 192.168.1.9 }\n"),
        "{script}"
    );
    assert!(script.contains("daddr @nodes tcp dport { 6444, 10250 } drop\n"));

    // The server that left is open again; the nodes stay closed, this one now among them,
    // since the first pass published its own tunnel endpoint.
    assert!(f.network.note_servers("kubernetes", None));
    assert!(f.sync().await);
    let script = f.last_script();
    assert!(
        script.contains("add element ip v8s-node nodes { 192.168.1.1, 192.168.1.2 }\n"),
        "{script}"
    );
}
