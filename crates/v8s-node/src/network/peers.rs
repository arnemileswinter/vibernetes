//! Which nodes this node tunnels to, decided from the Node objects alone.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;
use v8s_api::client::Object;
use v8s_crypto::wireguard::PublicKey;

use super::cidr::Cidr;

pub(crate) const PUBLIC_KEY_ANNOTATION: &str = "node.vibernetes.io/wireguard-public-key";
pub(crate) const ENDPOINT_ANNOTATION: &str = "node.vibernetes.io/wireguard-endpoint";

/// What the pod network reads from a Node object, kept as text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct NodeInfo {
    /// RFC 3339 in UTC, which orders as text.
    pub created: String,
    pub pod_cidrs: Vec<String>,
    pub public_key: Option<String>,
    pub endpoint: Option<String>,
    /// `InternalIP` and `ExternalIP` of the node's status.
    pub addresses: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Meta {
    #[serde(default)]
    creation_timestamp: Option<String>,
    #[serde(default)]
    annotations: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize, Default)]
struct Spec {
    #[serde(default, rename = "podCIDR")]
    pod_cidr: Option<String>,
    #[serde(default, rename = "podCIDRs")]
    pod_cidrs: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
struct Address {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    address: String,
}

#[derive(Deserialize, Default)]
struct Status {
    #[serde(default)]
    addresses: Option<Vec<Address>>,
}

#[derive(Deserialize)]
struct Node {
    #[serde(default)]
    metadata: Meta,
    #[serde(default)]
    spec: Option<Spec>,
    #[serde(default)]
    status: Option<Status>,
}

impl NodeInfo {
    pub(crate) fn of(object: &Object) -> Self {
        let Ok(node) = object.decode::<Node>() else {
            return Self::default();
        };
        let mut annotations = node.metadata.annotations.unwrap_or_default();
        let spec = node.spec.unwrap_or_default();
        let pod_cidrs = match spec.pod_cidrs {
            Some(cidrs) if !cidrs.is_empty() => cidrs,
            _ => spec
                .pod_cidr
                .into_iter()
                .filter(|c| !c.is_empty())
                .collect(),
        };
        Self {
            created: node.metadata.creation_timestamp.unwrap_or_default(),
            pod_cidrs,
            public_key: annotations.remove(PUBLIC_KEY_ANNOTATION),
            endpoint: annotations.remove(ENDPOINT_ANNOTATION),
            addresses: node
                .status
                .and_then(|status| status.addresses)
                .unwrap_or_default()
                .into_iter()
                .filter(|address| matches!(address.kind.as_str(), "InternalIP" | "ExternalIP"))
                .map(|address| address.address)
                .collect(),
        }
    }

    /// The address and port of the node's tunnel, as it names them.
    pub(crate) fn tunnel(&self) -> Option<(IpAddr, u16)> {
        let endpoint = self.endpoint.as_deref()?.parse::<SocketAddr>().ok()?;
        Some((endpoint.ip(), endpoint.port()))
    }

    /// Every address the node is reached at: those of its status and its tunnel endpoint.
    pub(crate) fn node_addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let endpoint = self
            .endpoint
            .as_deref()
            .and_then(|endpoint| endpoint.parse::<SocketAddr>().ok())
            .map(|endpoint| endpoint.ip());
        self.addresses
            .iter()
            .filter_map(|address| address.parse().ok())
            .chain(endpoint)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Peer {
    pub node: String,
    pub public_key: PublicKey,
    pub endpoint: SocketAddr,
    pub allowed_ips: Vec<Cidr>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Rejection {
    #[error("its published public key is malformed")]
    PublicKey,
    #[error("its published endpoint {0:?} is not an address and port outside the pod network")]
    Endpoint(String),
    #[error("its pod CIDR {0:?} is malformed")]
    PodCidr(String),
    #[error("its pod CIDR {0} is outside the cluster's pod network")]
    OutsideCluster(Cidr),
    #[error("it publishes the public key of node {0}")]
    DuplicateKey(String),
    #[error("its pod CIDR {0} overlaps that of node {1}")]
    Overlap(Cidr, String),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PeerSet {
    pub peers: Vec<Peer>,
    /// Nodes that will not be tunnelled to, by name.
    pub rejected: Vec<(String, Rejection)>,
}

pub(crate) struct Own<'a> {
    pub name: &'a str,
    pub public_key: &'a PublicKey,
    pub pod_cidrs: &'a [Cidr],
}

fn candidate(
    name: &str,
    info: &NodeInfo,
    cluster_cidrs: &[Cidr],
) -> Result<Option<Peer>, Rejection> {
    let (Some(key), Some(endpoint)) = (&info.public_key, &info.endpoint) else {
        return Ok(None);
    };
    if info.pod_cidrs.is_empty() {
        return Ok(None);
    }
    let public_key = PublicKey::from_base64(key).map_err(|_| Rejection::PublicKey)?;
    let bad_endpoint = || Rejection::Endpoint(endpoint.clone());
    let endpoint: SocketAddr = endpoint.parse().map_err(|_| bad_endpoint())?;
    let ip = endpoint.ip();
    if endpoint.port() == 0
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || cluster_cidrs.iter().any(|cidr| cidr.contains(ip))
    {
        return Err(bad_endpoint());
    }
    let mut allowed_ips = Vec::with_capacity(info.pod_cidrs.len());
    for text in &info.pod_cidrs {
        let cidr: Cidr = text.parse().map_err(|_| Rejection::PodCidr(text.clone()))?;
        if !cluster_cidrs
            .iter()
            .any(|cluster| cluster.contains_range(&cidr))
        {
            return Err(Rejection::OutsideCluster(cidr));
        }
        allowed_ips.push(cidr);
    }
    Ok(Some(Peer {
        node: name.to_owned(),
        public_key,
        endpoint,
        allowed_ips,
    }))
}

/// The peers of this node. Only a range inside the cluster's pod network is ever routed
/// to a peer, and no address is routed to two: where nodes claim overlapping ranges or the
/// same key, the node that registered first keeps its claim and the other gets no tunnel.
pub(crate) fn compute(
    own: &Own<'_>,
    cluster_cidrs: &[Cidr],
    nodes: &BTreeMap<String, NodeInfo>,
) -> PeerSet {
    let mut order: Vec<(&String, &NodeInfo)> = nodes
        .iter()
        .filter(|(name, _)| name.as_str() != own.name)
        .collect();
    order.sort_by(|a, b| (&a.1.created, a.0).cmp(&(&b.1.created, b.0)));
    let mut set = PeerSet::default();
    for (name, info) in order {
        let peer = match candidate(name, info, cluster_cidrs) {
            Ok(Some(peer)) => peer,
            Ok(None) => continue,
            Err(rejection) => {
                set.rejected.push((name.clone(), rejection));
                continue;
            }
        };
        let key_holder = if peer.public_key == *own.public_key {
            Some(own.name)
        } else {
            set.peers
                .iter()
                .find(|other| other.public_key == peer.public_key)
                .map(|other| other.node.as_str())
        };
        let overlap = peer.allowed_ips.iter().find_map(|cidr| {
            if own.pod_cidrs.iter().any(|o| o.overlaps(cidr)) {
                return Some((*cidr, own.name));
            }
            set.peers
                .iter()
                .find(|other| other.allowed_ips.iter().any(|o| o.overlaps(cidr)))
                .map(|other| (*cidr, other.node.as_str()))
        });
        let self_overlap = peer
            .allowed_ips
            .iter()
            .enumerate()
            .find(|(i, cidr)| peer.allowed_ips[..*i].iter().any(|o| o.overlaps(cidr)))
            .map(|(_, cidr)| (*cidr, name.as_str()));
        if let Some(holder) = key_holder {
            set.rejected
                .push((name.clone(), Rejection::DuplicateKey(holder.to_owned())));
        } else if let Some((cidr, holder)) = overlap.or(self_overlap) {
            set.rejected
                .push((name.clone(), Rejection::Overlap(cidr, holder.to_owned())));
        } else {
            set.peers.push(peer);
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    fn key(byte: u8) -> PublicKey {
        PublicKey::from_bytes([byte; 32])
    }

    fn node(created: u32, cidrs: &[&str], key_byte: u8, endpoint: &str) -> NodeInfo {
        NodeInfo {
            created: format!("2026-01-01T00:00:{created:02}Z"),
            pod_cidrs: cidrs.iter().map(|c| (*c).to_owned()).collect(),
            public_key: Some(key(key_byte).to_base64()),
            endpoint: Some(endpoint.to_owned()),
            addresses: Vec::new(),
        }
    }

    fn cluster() -> Vec<Cidr> {
        vec!["10.42.0.0/16".parse().unwrap()]
    }

    fn compute_for(nodes: &[(&str, NodeInfo)]) -> PeerSet {
        let own_cidrs = ["10.42.0.0/24".parse().unwrap()];
        let own_key = key(1);
        let own = Own {
            name: "self",
            public_key: &own_key,
            pod_cidrs: &own_cidrs,
        };
        let nodes = nodes
            .iter()
            .map(|(name, info)| ((*name).to_owned(), info.clone()))
            .collect();
        compute(&own, &cluster(), &nodes)
    }

    #[test]
    fn reads_what_it_needs_from_a_node_object() {
        let object = Object::from_bytes(Bytes::from_static(
            br#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"n2","uid":"u",
            "creationTimestamp":"2026-01-01T00:00:00Z","annotations":{
            "node.vibernetes.io/wireguard-public-key":"a2V5","other":"x",
            "node.vibernetes.io/wireguard-endpoint":"192.168.1.2:51820"}},
            "spec":{"podCIDR":"10.42.1.0/24","podCIDRs":["10.42.1.0/24","fd00:42:0:1::/64"]},
            "status":{"images":[{"names":["x"]}],"addresses":[
            {"type":"InternalIP","address":"192.168.1.2"},{"type":"Hostname","address":"n2"},
            {"type":"ExternalIP","address":"2001:db8::2"}]}}"#,
        ))
        .unwrap();
        assert_eq!(
            NodeInfo::of(&object),
            NodeInfo {
                created: "2026-01-01T00:00:00Z".to_owned(),
                pod_cidrs: vec!["10.42.1.0/24".to_owned(), "fd00:42:0:1::/64".to_owned()],
                public_key: Some("a2V5".to_owned()),
                endpoint: Some("192.168.1.2:51820".to_owned()),
                addresses: vec!["192.168.1.2".to_owned(), "2001:db8::2".to_owned()],
            }
        );
        let addresses: Vec<String> = NodeInfo::of(&object)
            .node_addresses()
            .map(|address| address.to_string())
            .collect();
        assert_eq!(addresses, ["192.168.1.2", "2001:db8::2", "192.168.1.2"]);
        let bare = Object::from_bytes(Bytes::from_static(
            br#"{"metadata":{"name":"n3","uid":"u"},"spec":{"podCIDR":"10.42.2.0/24"}}"#,
        ))
        .unwrap();
        assert_eq!(NodeInfo::of(&bare).pod_cidrs, ["10.42.2.0/24"]);
        assert_eq!(NodeInfo::of(&bare).public_key, None);
    }

    #[test]
    fn every_other_complete_node_is_a_peer() {
        let incomplete = NodeInfo {
            public_key: None,
            ..node(3, &["10.42.3.0/24"], 4, "192.168.1.4:51820")
        };
        let set = compute_for(&[
            ("self", node(0, &["10.42.0.0/24"], 1, "192.168.1.1:51820")),
            ("b", node(1, &["10.42.1.0/24"], 2, "192.168.1.2:51820")),
            ("c", node(2, &["10.42.2.0/24"], 3, "[fd00::3]:4000")),
            ("unpublished", incomplete),
            ("unassigned", node(4, &[], 5, "192.168.1.5:51820")),
        ]);
        assert!(set.rejected.is_empty());
        assert_eq!(
            set.peers,
            [
                Peer {
                    node: "b".to_owned(),
                    public_key: key(2),
                    endpoint: "192.168.1.2:51820".parse().unwrap(),
                    allowed_ips: vec!["10.42.1.0/24".parse().unwrap()],
                },
                Peer {
                    node: "c".to_owned(),
                    public_key: key(3),
                    endpoint: "[fd00::3]:4000".parse().unwrap(),
                    allowed_ips: vec!["10.42.2.0/24".parse().unwrap()],
                },
            ]
        );
    }

    #[test]
    fn a_node_cannot_take_over_addresses_of_another() {
        let set = compute_for(&[
            ("victim", node(1, &["10.42.1.0/24"], 2, "192.168.1.2:51820")),
            ("thief", node(9, &["10.42.1.0/24"], 3, "192.168.1.3:51820")),
            ("wide", node(9, &["10.42.0.0/16"], 4, "192.168.1.4:51820")),
            (
                "narrow",
                node(9, &["10.42.1.128/25"], 5, "192.168.1.5:51820"),
            ),
            ("ours", node(0, &["10.42.0.0/25"], 6, "192.168.1.6:51820")),
            (
                "outside",
                node(0, &["192.168.1.0/24"], 7, "192.168.1.7:51820"),
            ),
            ("world", node(0, &["0.0.0.0/0"], 8, "192.168.1.8:51820")),
            (
                "other-family",
                node(0, &["fd00::/64"], 9, "192.168.1.9:51820"),
            ),
            (
                "same-key",
                node(9, &["10.42.9.0/24"], 2, "192.168.1.10:51820"),
            ),
            (
                "our-key",
                node(0, &["10.42.10.0/24"], 1, "192.168.1.11:51820"),
            ),
            (
                "twice",
                node(
                    0,
                    &["10.42.11.0/24", "10.42.11.0/25"],
                    10,
                    "192.168.1.12:51820",
                ),
            ),
        ]);
        assert_eq!(set.peers.len(), 1);
        assert_eq!(set.peers[0].node, "victim");
        let rejected: BTreeMap<_, _> = set.rejected.into_iter().collect();
        let cidr = |text: &str| text.parse::<Cidr>().unwrap();
        assert_eq!(
            rejected["thief"],
            Rejection::Overlap(cidr("10.42.1.0/24"), "victim".to_owned())
        );
        assert_eq!(
            rejected["wide"],
            Rejection::Overlap(cidr("10.42.0.0/16"), "self".to_owned())
        );
        assert_eq!(
            rejected["narrow"],
            Rejection::Overlap(cidr("10.42.1.128/25"), "victim".to_owned())
        );
        assert_eq!(
            rejected["ours"],
            Rejection::Overlap(cidr("10.42.0.0/25"), "self".to_owned())
        );
        assert_eq!(
            rejected["outside"],
            Rejection::OutsideCluster(cidr("192.168.1.0/24"))
        );
        assert_eq!(
            rejected["world"],
            Rejection::OutsideCluster(cidr("0.0.0.0/0"))
        );
        assert_eq!(
            rejected["other-family"],
            Rejection::OutsideCluster(cidr("fd00::/64"))
        );
        assert_eq!(
            rejected["same-key"],
            Rejection::DuplicateKey("victim".to_owned())
        );
        assert_eq!(
            rejected["our-key"],
            Rejection::DuplicateKey("self".to_owned())
        );
        assert_eq!(
            rejected["twice"],
            Rejection::Overlap(cidr("10.42.11.0/25"), "twice".to_owned())
        );
    }

    #[test]
    fn the_node_that_registered_first_keeps_a_contested_range() {
        let late_victim_name = compute_for(&[
            (
                "a-thief",
                node(5, &["10.42.1.0/24"], 3, "192.168.1.3:51820"),
            ),
            (
                "z-victim",
                node(1, &["10.42.1.0/24"], 2, "192.168.1.2:51820"),
            ),
        ]);
        assert_eq!(late_victim_name.peers[0].node, "z-victim");
        assert_eq!(late_victim_name.rejected[0].0, "a-thief");
    }

    #[test]
    fn malformed_publications_are_rejected() {
        let mut bad_key = node(0, &["10.42.1.0/24"], 2, "192.168.1.2:51820");
        bad_key.public_key = Some("AAAA".to_owned());
        let set = compute_for(&[
            ("bad-key", bad_key),
            ("no-port", node(0, &["10.42.2.0/24"], 3, "192.168.1.3")),
            ("name", node(0, &["10.42.3.0/24"], 4, "example.org:51820")),
            ("port-0", node(0, &["10.42.4.0/24"], 5, "192.168.1.5:0")),
            ("in-pods", node(0, &["10.42.5.0/24"], 6, "10.42.0.9:51820")),
            ("loopback", node(0, &["10.42.6.0/24"], 7, "127.0.0.1:51820")),
            ("any", node(0, &["10.42.7.0/24"], 8, "0.0.0.0:51820")),
            (
                "bad-cidr",
                node(0, &["10.42.8.0/24; x"], 9, "192.168.1.9:51820"),
            ),
        ]);
        assert!(set.peers.is_empty());
        assert_eq!(set.rejected.len(), 8);
    }

    /// A small deterministic generator, enough to vary the inputs.
    struct Random(u64);

    impl Random {
        fn next(&mut self, below: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % below
        }
    }

    #[test]
    fn no_set_of_nodes_yields_overlapping_or_foreign_routes() {
        let pool = [
            "10.42.0.0/24",
            "10.42.1.0/24",
            "10.42.1.0/25",
            "10.42.2.0/24",
            "10.42.0.0/16",
            "10.42.2.128/25",
            "10.43.0.0/24",
            "0.0.0.0/0",
            "10.42.3.0/24",
            "10.0.0.0/8",
            "fd00::/64",
            "10.42.4.0/23",
            "10.42.5.0/24",
            "bogus",
        ];
        let mut random = Random(42);
        for _ in 0..500 {
            let count = random.next(8) as usize;
            let nodes: Vec<(String, NodeInfo)> = (0..count)
                .map(|i| {
                    let cidrs: Vec<&str> = (0..=random.next(2))
                        .map(|_| pool[random.next(pool.len() as u64) as usize])
                        .collect();
                    let key = 1 + u8::try_from(random.next(6)).unwrap();
                    let created = u32::try_from(random.next(4)).unwrap();
                    (
                        format!("n{i}"),
                        node(created, &cidrs, key, "192.168.1.2:51820"),
                    )
                })
                .collect();
            let borrowed: Vec<(&str, NodeInfo)> =
                nodes.iter().map(|(n, i)| (n.as_str(), i.clone())).collect();
            let set = compute_for(&borrowed);
            let own: Cidr = "10.42.0.0/24".parse().unwrap();
            let mut seen: Vec<Cidr> = vec![own];
            let mut keys = vec![key(1)];
            for peer in &set.peers {
                assert!(!keys.contains(&peer.public_key));
                keys.push(peer.public_key);
                for cidr in &peer.allowed_ips {
                    assert!(cluster()[0].contains_range(cidr), "{cidr}");
                    assert!(seen.iter().all(|other| !other.overlaps(cidr)), "{cidr}");
                    seen.push(*cidr);
                }
            }
            assert_eq!(set.peers.len() + set.rejected.len(), count);
            // The decision depends on the set of nodes alone.
            let mut reversed = borrowed.clone();
            reversed.reverse();
            assert_eq!(compute_for(&reversed), set);
        }
    }
}
