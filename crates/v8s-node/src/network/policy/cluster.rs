//! What the node knows of the cluster to enforce policies: every pod's labels, addresses
//! and named ports, every namespace's labels, and the policies.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::Deserialize;
use v8s_api::meta::StringMap;

use super::super::hostport::Protocol;
use super::spec::Policy;
use crate::cri::v1;
use crate::pod::static_pods::CONFIG_SOURCE_ANNOTATION;

/// Namespace and name.
pub(crate) type Key = (Box<str>, Box<str>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NamedPort {
    pub name: Box<str>,
    pub protocol: Protocol,
    pub port: u16,
}

/// The few fields of a pod that policies look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PodInfo {
    pub labels: StringMap,
    /// None for a pod of this node: its addresses are those of its sandbox, whatever its
    /// status says.
    pub ips: Box<[IpAddr]>,
    pub ports: Box<[NamedPort]>,
    /// Whether the pod runs on this node.
    pub local: bool,
    /// Empty for a pod of another node.
    pub uid: Box<str>,
}

#[derive(Deserialize)]
struct RawPort<'a> {
    #[serde(default, borrow)]
    name: Option<Cow<'a, str>>,
    #[serde(default, rename = "containerPort")]
    container_port: i64,
    #[serde(default, borrow)]
    protocol: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct RawContainer<'a> {
    #[serde(default, borrow)]
    ports: Option<Vec<RawPort<'a>>>,
    #[serde(default, borrow, rename = "restartPolicy")]
    restart_policy: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RawSpec<'a> {
    #[serde(default, borrow)]
    node_name: Option<Cow<'a, str>>,
    #[serde(default)]
    host_network: Option<bool>,
    #[serde(default, borrow)]
    containers: Option<Vec<RawContainer<'a>>>,
    #[serde(default, borrow)]
    init_containers: Option<Vec<RawContainer<'a>>>,
}

#[derive(Deserialize)]
struct RawIp<'a> {
    #[serde(default, borrow)]
    ip: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RawStatus<'a> {
    #[serde(default, borrow)]
    phase: Option<Cow<'a, str>>,
    #[serde(default, borrow, rename = "podIP")]
    pod_ip: Option<Cow<'a, str>>,
    #[serde(default, borrow, rename = "podIPs")]
    pod_ips: Option<Vec<RawIp<'a>>>,
}

#[derive(Deserialize)]
struct RawMetadata<'a> {
    #[serde(default, borrow)]
    uid: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct RawPod<'a> {
    #[serde(default, borrow)]
    metadata: Option<RawMetadata<'a>>,
    #[serde(default, borrow)]
    spec: Option<RawSpec<'a>>,
    #[serde(default, borrow)]
    status: Option<RawStatus<'a>>,
}

fn named_ports(spec: &RawSpec<'_>) -> Box<[NamedPort]> {
    let sidecars = spec
        .init_containers
        .iter()
        .flatten()
        .filter(|container| container.restart_policy.as_deref() == Some("Always"));
    spec.containers
        .iter()
        .flatten()
        .chain(sidecars)
        .flat_map(|container| container.ports.iter().flatten())
        .filter_map(|port| {
            let name = port.name.as_deref().filter(|name| !name.is_empty())?;
            let protocol = match port.protocol.as_deref() {
                None | Some("TCP") => Protocol::Tcp,
                Some("UDP") => Protocol::Udp,
                Some("SCTP") => Protocol::Sctp,
                Some(_) => return None,
            };
            Some(NamedPort {
                name: name.into(),
                protocol,
                port: u16::try_from(port.container_port).ok()?,
            })
        })
        .collect()
}

impl PodInfo {
    /// The pod as policies see it, or `None` when they do not: a pod in the host network
    /// is its node, and a pod that has ended may have passed its addresses on.
    pub(crate) fn of(labels: &StringMap, pod: &[u8], node_name: &str) -> Option<Self> {
        Self::read(labels, pod, node_name, named_ports)
    }

    /// As [`PodInfo::of`], without looking at the container ports: no rule that names a port
    /// lets anything through to the pod.
    pub(crate) fn without_ports(labels: &StringMap, pod: &[u8], node_name: &str) -> Option<Self> {
        Self::read(labels, pod, node_name, |_| Box::default())
    }

    fn read(
        labels: &StringMap,
        pod: &[u8],
        node_name: &str,
        ports: fn(&RawSpec<'_>) -> Box<[NamedPort]>,
    ) -> Option<Self> {
        let raw: RawPod<'_> = serde_json::from_slice(pod).ok()?;
        let spec = raw.spec.unwrap_or_default();
        let status = raw.status.unwrap_or_default();
        if spec.host_network == Some(true)
            || matches!(status.phase.as_deref(), Some("Succeeded" | "Failed"))
        {
            return None;
        }
        let local = spec.node_name.as_deref() == Some(node_name);
        let mut addresses: Vec<IpAddr> = status
            .pod_ips
            .iter()
            .flatten()
            .filter_map(|entry| entry.ip.as_deref())
            .chain(status.pod_ip.as_deref())
            .filter(|_| !local)
            .filter_map(|text| text.parse().ok())
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        Some(Self {
            labels: labels.clone(),
            ips: addresses.into(),
            ports: ports(&spec),
            local,
            uid: raw
                .metadata
                .and_then(|metadata| metadata.uid)
                .filter(|_| local)
                .unwrap_or_default()
                .into(),
        })
    }
}

/// A sandbox of this node, with the pod it was made for as that was then.
#[derive(Debug, Clone)]
pub(crate) struct Sandbox {
    pub pod: Key,
    /// `None` for a static pod: its mirror in the API has another uid.
    pub uid: Option<Box<str>>,
    pub labels: StringMap,
    pub ports: Box<[NamedPort]>,
    pub ips: Vec<IpAddr>,
}

impl Sandbox {
    /// One that the runtime has. It does not know the names of ports: they are those of
    /// the pod in the API.
    pub(crate) fn found(sandbox: v1::PodSandbox, ips: Vec<IpAddr>) -> Self {
        let metadata = sandbox.metadata.unwrap_or_default();
        let source = sandbox.annotations.get(CONFIG_SOURCE_ANNOTATION);
        let is_static = source.is_some_and(|source| source != "api");
        Self {
            pod: (metadata.namespace.into(), metadata.name.into()),
            uid: (!is_static).then(|| metadata.uid.into()),
            labels: sandbox.labels.into_iter().collect(),
            ports: Box::default(),
            ips,
        }
    }

    fn is_of(&self, pod: &PodInfo) -> bool {
        pod.local && self.uid.as_ref().is_none_or(|uid| *uid == pod.uid)
    }
}

#[derive(Clone, Default)]
pub(crate) struct Cluster {
    pub pods: BTreeMap<Key, PodInfo>,
    pub namespaces: BTreeMap<Box<str>, StringMap>,
    pub policies: BTreeMap<Key, Policy>,
    /// By id.
    pub sandboxes: BTreeMap<String, Sandbox>,
}

/// A pod of another node with the addresses of its status, or a sandbox of this node.
pub(crate) struct PodView<'a> {
    pub namespace: &'a str,
    pub labels: &'a StringMap,
    pub ips: Vec<IpAddr>,
    pub ports: &'a [NamedPort],
    pub local: bool,
}

impl Cluster {
    /// Takes in a sandbox that the runtime just gave its addresses: no other has them now.
    pub(crate) fn hold(&mut self, id: &str, sandbox: Sandbox) {
        for other in self.sandboxes.values_mut() {
            other.ips.retain(|ip| !sandbox.ips.contains(ip));
        }
        self.sandboxes.insert(id.to_owned(), sandbox);
    }

    /// An address that a sandbox of this node has belongs to no other pod, whatever the
    /// status of that says.
    pub(crate) fn pod_views(&self) -> Vec<PodView<'_>> {
        let held: BTreeSet<IpAddr> = self
            .sandboxes
            .values()
            .flat_map(|sandbox| sandbox.ips.iter().copied())
            .collect();
        let elsewhere = self
            .pods
            .iter()
            .filter(|(_, pod)| !pod.local)
            .map(|(key, pod)| PodView {
                namespace: &key.0,
                labels: &pod.labels,
                ips: pod
                    .ips
                    .iter()
                    .copied()
                    .filter(|ip| !held.contains(ip))
                    .collect(),
                ports: &pod.ports,
                local: false,
            });
        let here = self.sandboxes.values().map(|sandbox| {
            let shown = self.pods.get(&sandbox.pod);
            let shown = shown.filter(|pod| sandbox.is_of(pod));
            PodView {
                namespace: &sandbox.pod.0,
                labels: shown.map_or(&sandbox.labels, |pod| &pod.labels),
                ips: sandbox.ips.clone(),
                ports: shown.map_or(&sandbox.ports, |pod| &pod.ports),
                local: true,
            }
        });
        elsewhere.chain(here).collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> StringMap {
        pairs.iter().copied().collect()
    }

    #[test]
    fn keeps_the_fields_policies_look_at() {
        let pod = json!({
            "spec": {
                "nodeName": "n1",
                "containers": [
                    {"ports": [
                        {"name": "http", "containerPort": 8080},
                        {"containerPort": 9090},
                        {"name": "dns", "containerPort": 53, "protocol": "UDP"},
                        {"name": "odd", "containerPort": 1, "protocol": "ICMP"},
                    ]},
                    {},
                ],
                "initContainers": [
                    {"ports": [{"name": "init", "containerPort": 1}]},
                    {"restartPolicy": "Always", "ports": [{"name": "mesh", "containerPort": 15000, "protocol": "SCTP"}]},
                ],
            },
            "status": {"phase": "Running", "podIP": "10.42.1.5",
                "podIPs": [{"ip": "10.42.1.5"}, {"ip": "fd00::5"}, {"ip": "bogus"}]},
        })
        .to_string();
        let info = PodInfo::of(&labels(&[("app", "web")]), pod.as_bytes(), "n2").unwrap();
        assert!(!info.local);
        assert_eq!(info.labels.get("app"), Some("web"));
        assert_eq!(
            &*info.ips,
            [
                "10.42.1.5".parse::<IpAddr>().unwrap(),
                "fd00::5".parse().unwrap()
            ]
        );
        let ports: Vec<(&str, Protocol, u16)> = info
            .ports
            .iter()
            .map(|p| (&*p.name, p.protocol, p.port))
            .collect();
        assert_eq!(
            ports,
            [
                ("http", Protocol::Tcp, 8080),
                ("dns", Protocol::Udp, 53),
                ("mesh", Protocol::Sctp, 15000)
            ]
        );
        let info = PodInfo::of(&labels(&[]), pod.as_bytes(), "n1").unwrap();
        assert!(info.local);
        assert!(info.ips.is_empty(), "those of its sandbox count");
    }

    #[test]
    fn host_network_and_ended_pods_are_not_pods_to_policies() {
        let of =
            |pod: serde_json::Value| PodInfo::of(&labels(&[]), pod.to_string().as_bytes(), "n1");
        assert!(
            of(json!({"spec": {"hostNetwork": true}, "status": {"podIP": "192.168.1.1"}}))
                .is_none()
        );
        assert!(of(json!({"status": {"phase": "Succeeded", "podIP": "10.42.1.5"}})).is_none());
        assert!(of(json!({"status": {"phase": "Failed"}})).is_none());
        assert!(of(json!({})).unwrap().ips.is_empty());
        assert!(PodInfo::of(&labels(&[]), b"[", "n1").is_none());
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn key(name: &str) -> Key {
        ("ns".into(), name.into())
    }

    /// The pod as the API has it, labelled `at: api`.
    fn shown(name: &str, node: &str, ips: &[&str]) -> (Key, PodInfo) {
        let ips: Vec<_> = ips.iter().map(|ip| json!({"ip": ip})).collect();
        let pod = json!({"metadata": {"uid": format!("uid-{name}")},
            "spec": {"nodeName": node}, "status": {"podIPs": ips}});
        let info = PodInfo::of(&labels(&[("at", "api")]), pod.to_string().as_bytes(), "n1");
        (key(name), info.unwrap())
    }

    fn sandbox(name: &str, uid: Option<&str>, ips: &[&str]) -> Sandbox {
        Sandbox {
            pod: key(name),
            uid: uid.map(Into::into),
            labels: labels(&[("at", "start")]),
            ports: Box::new([]),
            ips: ips.iter().map(|text| ip(text)).collect(),
        }
    }

    /// Addresses, what the labels are from, and whether the pod is local.
    fn views(cluster: &Cluster) -> Vec<(Vec<IpAddr>, &str, bool)> {
        cluster
            .pod_views()
            .into_iter()
            .map(|view| (view.ips, view.labels.get("at").unwrap(), view.local))
            .collect()
    }

    #[test]
    fn a_pod_of_this_node_has_the_addresses_of_its_sandbox_and_no_others() {
        let mut cluster = Cluster::default();
        cluster.pods.extend([
            shown("a", "n1", &["10.0.0.1"]),
            shown("b", "n2", &["10.0.1.1"]),
            shown("waiting", "n1", &["10.0.0.3"]),
        ]);
        cluster.hold("s1", sandbox("a", Some("uid-a"), &["10.0.0.9"]));
        cluster.hold("s2", sandbox("c", Some("uid-c"), &["10.0.0.3"]));
        assert_eq!(
            views(&cluster),
            [
                (vec![ip("10.0.1.1")], "api", false),
                (vec![ip("10.0.0.9")], "api", true),
                (vec![ip("10.0.0.3")], "start", true),
            ]
        );
    }

    #[test]
    fn an_address_belongs_to_the_sandbox_that_got_it_last() {
        let mut cluster = Cluster::default();
        cluster
            .pods
            .extend([shown("b", "n2", &["10.0.0.1", "10.0.1.1"])]);
        cluster.hold("s1", sandbox("a", Some("uid-a"), &["10.0.0.1", "fd00::1"]));
        cluster.hold("s0", sandbox("c", Some("uid-c"), &["10.0.0.1"]));
        assert_eq!(
            views(&cluster),
            [
                (vec![ip("10.0.1.1")], "api", false),
                (vec![ip("10.0.0.1")], "start", true),
                (vec![ip("fd00::1")], "start", true),
            ]
        );
    }

    #[test]
    fn a_sandbox_is_not_taken_for_that_of_a_later_pod_of_its_name() {
        let mut cluster = Cluster::default();
        cluster.pods.extend([
            shown("anew", "n1", &[]),
            shown("moved", "n2", &["10.0.1.1"]),
            shown("static", "n1", &[]),
        ]);
        cluster.hold("s1", sandbox("anew", Some("earlier"), &["10.0.0.1"]));
        cluster.hold("s2", sandbox("moved", Some("earlier"), &["10.0.0.2"]));
        cluster.hold("s3", sandbox("static", None, &["10.0.0.3"]));
        assert_eq!(
            views(&cluster),
            [
                (vec![ip("10.0.1.1")], "api", false),
                (vec![ip("10.0.0.1")], "start", true),
                (vec![ip("10.0.0.2")], "start", true),
                (vec![ip("10.0.0.3")], "api", true),
            ]
        );
    }
}
