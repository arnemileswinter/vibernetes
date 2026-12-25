//! What the node knows of the cluster to enforce policies: every pod's labels, addresses
//! and named ports, every namespace's labels, and the policies.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::Deserialize;
use v8s_api::meta::StringMap;

use super::super::hostport::Protocol;
use super::spec::Policy;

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
    pub ips: Box<[IpAddr]>,
    pub ports: Box<[NamedPort]>,
    /// Whether the pod runs on this node.
    pub local: bool,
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
struct RawPod<'a> {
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
    ///
    /// `ips` stands in for the addresses of a pod whose status does not have them yet.
    pub(crate) fn of(
        labels: &StringMap,
        pod: &[u8],
        node_name: &str,
        ips: &[IpAddr],
    ) -> Option<Self> {
        Self::read(labels, pod, node_name, ips, named_ports)
    }

    /// As [`PodInfo::of`], without looking at the container ports: no rule that names a port
    /// lets anything through to the pod.
    pub(crate) fn without_ports(
        labels: &StringMap,
        pod: &[u8],
        node_name: &str,
        ips: &[IpAddr],
    ) -> Option<Self> {
        Self::read(labels, pod, node_name, ips, |_| Box::default())
    }

    fn read(
        labels: &StringMap,
        pod: &[u8],
        node_name: &str,
        ips: &[IpAddr],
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
        let mut addresses: Vec<IpAddr> = status
            .pod_ips
            .iter()
            .flatten()
            .filter_map(|entry| entry.ip.as_deref())
            .chain(status.pod_ip.as_deref())
            .filter_map(|text| text.parse().ok())
            .chain(ips.iter().copied())
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        Some(Self {
            labels: labels.clone(),
            ips: addresses.into(),
            ports: ports(&spec),
            local: spec.node_name.as_deref() == Some(node_name),
        })
    }
}

#[derive(Clone, Default)]
pub(crate) struct Cluster {
    pub pods: BTreeMap<Key, PodInfo>,
    pub namespaces: BTreeMap<Box<str>, StringMap>,
    pub policies: BTreeMap<Key, Policy>,
    /// By sandbox id: pods of this node as their sandboxes were announced, which is
    /// before their addresses show in the API.
    pub sandboxes: BTreeMap<String, (Key, PodInfo)>,
}

/// A pod with every address known for it.
pub(crate) struct PodView<'a> {
    pub namespace: &'a str,
    pub labels: &'a StringMap,
    pub ips: Vec<IpAddr>,
    pub ports: &'a [NamedPort],
    pub local: bool,
}

impl Cluster {
    /// Every pod once. A pod of this node has the addresses of its sandboxes as well as
    /// those in its status, so that it is covered whichever is ahead.
    pub(crate) fn pod_views(&self) -> Vec<PodView<'_>> {
        let mut announced: BTreeMap<&Key, Vec<&PodInfo>> = BTreeMap::new();
        for (key, pod) in self.sandboxes.values() {
            announced.entry(key).or_default().push(pod);
        }
        let mut views = Vec::with_capacity(self.pods.len() + announced.len());
        for (key, pod) in &self.pods {
            let mut ips = pod.ips.to_vec();
            for sandbox in announced.remove(key).unwrap_or_default() {
                ips.extend(sandbox.ips.iter().copied());
            }
            views.push(PodView {
                namespace: &key.0,
                labels: &pod.labels,
                ips,
                ports: &pod.ports,
                local: pod.local,
            });
        }
        for (key, sandboxes) in announced {
            let Some(newest) = sandboxes.last() else {
                continue;
            };
            views.push(PodView {
                namespace: &key.0,
                labels: &newest.labels,
                ips: sandboxes
                    .iter()
                    .flat_map(|pod| pod.ips.iter().copied())
                    .collect(),
                ports: &newest.ports,
                local: true,
            });
        }
        views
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
        let info = PodInfo::of(&labels(&[("app", "web")]), pod.as_bytes(), "n1", &[]).unwrap();
        assert!(info.local);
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
        assert!(
            !PodInfo::of(&labels(&[]), pod.as_bytes(), "n2", &[])
                .unwrap()
                .local
        );
    }

    #[test]
    fn host_network_and_ended_pods_are_not_pods_to_policies() {
        let of = |pod: serde_json::Value| {
            PodInfo::of(&labels(&[]), pod.to_string().as_bytes(), "n1", &[])
        };
        assert!(
            of(json!({"spec": {"hostNetwork": true}, "status": {"podIP": "192.168.1.1"}}))
                .is_none()
        );
        assert!(of(json!({"status": {"phase": "Succeeded", "podIP": "10.42.1.5"}})).is_none());
        assert!(of(json!({"status": {"phase": "Failed"}})).is_none());
        assert!(of(json!({})).unwrap().ips.is_empty());
        assert!(PodInfo::of(&labels(&[]), b"[", "n1", &[]).is_none());
    }

    #[test]
    fn a_pod_has_the_addresses_of_its_status_and_of_its_sandboxes() {
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        let pod = |ips: &[&str], local| PodInfo {
            labels: labels(&[]),
            ips: ips.iter().map(|text| ip(text)).collect(),
            ports: Box::new([]),
            local,
        };
        let key = |name: &str| -> Key { ("ns".into(), name.into()) };
        let mut cluster = Cluster::default();
        cluster.pods.insert(key("a"), pod(&["10.0.0.1"], true));
        cluster.pods.insert(key("b"), pod(&["10.0.1.1"], false));
        cluster
            .sandboxes
            .insert("s1".to_owned(), (key("a"), pod(&["10.0.0.9"], true)));
        cluster
            .sandboxes
            .insert("s2".to_owned(), (key("c"), pod(&["10.0.0.3"], true)));
        let views: Vec<(Vec<IpAddr>, bool)> = cluster
            .pod_views()
            .into_iter()
            .map(|view| (view.ips, view.local))
            .collect();
        assert_eq!(
            views,
            [
                (vec![ip("10.0.0.1"), ip("10.0.0.9")], true),
                (vec![ip("10.0.1.1")], false),
                (vec![ip("10.0.0.3")], true),
            ]
        );
    }
}
