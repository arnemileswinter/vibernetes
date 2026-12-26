mod agent;
mod contain;
mod random;
mod script;
mod truth;

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::{Value, json};
use v8s_api::meta::StringMap;

use super::super::cidr::Family;
use super::super::hostport::Protocol;
use super::Steps;
use super::cluster::{Cluster, Key, NamedPort, PodInfo, Sandbox};
use super::model::{End, Packet, allowed};
use super::ruleset::{self, Compiled, Ruleset};
use super::spec::Policy;

const FAMILIES: [Family; 2] = [Family::V4, Family::V6];

fn compile(cluster: &Cluster, families: &[Family]) -> Ruleset {
    let Compiled { ruleset, panicked } = ruleset::compile(cluster, families, Steps::default());
    assert!(panicked.is_empty(), "{panicked:?}");
    ruleset
}

fn key(namespace: &str, name: &str) -> Key {
    (namespace.into(), name.into())
}

fn labels(pairs: &[(&str, &str)]) -> StringMap {
    pairs.iter().copied().collect()
}

/// A cluster of several nodes, as each of them sees it.
#[derive(Clone, Default)]
struct World {
    cluster: Cluster,
    node_of: BTreeMap<Key, usize>,
    nodes: usize,
}

impl World {
    /// The cluster of the upstream policy tests: namespaces x, y and z, and in them the
    /// named pods (`x/a`), each serving ports 80 and 81 over every protocol, spread over
    /// two nodes.
    fn model(pods: &[&str]) -> Self {
        let mut world = Self {
            nodes: 2,
            ..Self::default()
        };
        for namespace in ["x", "y", "z"] {
            world.namespace(
                namespace,
                &[
                    ("ns", namespace),
                    ("kubernetes.io/metadata.name", namespace),
                ],
            );
        }
        for (i, pod) in pods.iter().enumerate() {
            let (namespace, name) = pod.split_once('/').unwrap();
            let node = i % 2;
            let ports = [80, 81]
                .into_iter()
                .flat_map(|port| {
                    [
                        (Protocol::Tcp, "tcp"),
                        (Protocol::Udp, "udp"),
                        (Protocol::Sctp, "sctp"),
                    ]
                    .map(|(protocol, text)| NamedPort {
                        name: format!("serve-{port}-{text}").into(),
                        protocol,
                        port,
                    })
                })
                .collect();
            world.pod(
                namespace,
                name,
                &[("pod", name)],
                &[
                    &format!("10.42.{node}.{}", i + 2),
                    &format!("fd00:42:{node}::{}", i + 2),
                ],
                ports,
                node,
            );
        }
        world
    }

    fn namespace(&mut self, name: &str, with: &[(&str, &str)]) {
        self.cluster.namespaces.insert(name.into(), labels(with));
    }

    fn pod(
        &mut self,
        namespace: &str,
        name: &str,
        with: &[(&str, &str)],
        ips: &[&str],
        ports: Vec<NamedPort>,
        node: usize,
    ) {
        self.cluster.pods.insert(
            key(namespace, name),
            PodInfo {
                labels: labels(with),
                ips: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                ports: ports.into(),
                local: false,
                uid: "".into(),
            },
        );
        self.node_of.insert(key(namespace, name), node);
    }

    fn policy(&mut self, namespace: &str, name: &str, spec: &Value) {
        let unread = self.policy_in_part(namespace, name, spec);
        assert!(unread.is_empty(), "{unread:?}");
    }

    /// Returns what of the policy cannot be read.
    fn policy_in_part(&mut self, namespace: &str, name: &str, spec: &Value) -> Vec<String> {
        let (policy, unread) = Policy::read(json!({ "spec": spec }).to_string().as_bytes());
        self.cluster.policies.insert(key(namespace, name), policy);
        unread
    }

    fn ips(&self, pod: &str) -> Vec<IpAddr> {
        let (namespace, name) = pod.split_once('/').unwrap();
        self.cluster.pods[&key(namespace, name)].ips.to_vec()
    }

    fn seen_from(&self, node: usize) -> Cluster {
        let mut cluster = self.cluster.clone();
        for (key, pod) in &mut cluster.pods {
            pod.local = self.node_of[key] == node;
            if pod.local {
                let sandbox = Sandbox {
                    pod: key.clone(),
                    uid: Some("".into()),
                    labels: StringMap::default(),
                    ports: Box::default(),
                    ips: std::mem::take(&mut pod.ips).into(),
                };
                let id = format!("{}/{}", key.0, key.1);
                cluster.sandboxes.insert(id, sandbox);
            }
        }
        cluster
    }

    fn rulesets(&self) -> Vec<Ruleset> {
        (0..self.nodes)
            .map(|node| compile(&self.seen_from(node), &FAMILIES))
            .collect()
    }

    fn end(&self, ip: IpAddr) -> (End<'_>, Option<usize>) {
        let pod = self
            .cluster
            .pods
            .iter()
            .find(|(_, pod)| pod.ips.contains(&ip));
        (
            End {
                ip,
                pod: pod.map(|(key, pod)| (&*key.0, pod)),
            },
            pod.map(|(key, _)| self.node_of[key]),
        )
    }

    /// Whether the nodes' rulesets let the packet through: the node of the sender, and
    /// the node of the receiver when that is another.
    fn delivers(&self, rulesets: &[Ruleset], packet: &Packet) -> bool {
        let (_, from) = self.end(packet.src);
        let (_, to) = self.end(packet.dst);
        from.is_none_or(|node| rulesets[node].forwards(packet))
            && to
                .filter(|node| Some(*node) != from)
                .is_none_or(|node| rulesets[node].forwards(packet))
    }

    /// Whether the API's rules allow the packet.
    fn allows(&self, packet: &Packet) -> bool {
        let (src, _) = self.end(packet.src);
        let (dst, _) = self.end(packet.dst);
        allowed(&self.cluster, &src, &dst, packet.protocol, packet.port)
    }
}
