use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};

use k8s_openapi::api::core::v1::PodSpec;
use v8s_proxy::At;

use super::cidr::Family;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
    Sctp,
}

impl Protocol {
    pub(crate) const fn nft(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
        }
    }
}

/// One port of the node that leads to a port of a pod.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostPort {
    pub protocol: Protocol,
    /// The node address the port is open on; every local address when unset.
    pub host_ip: Option<IpAddr>,
    pub host_port: u16,
    pub container_port: u16,
}

impl HostPort {
    /// The host ports a pod asks for. A pod in the host network has none to forward: its
    /// containers bind the node's ports themselves.
    #[must_use]
    pub fn of_pod(spec: &PodSpec) -> Vec<Self> {
        if spec.host_network == Some(true) {
            return Vec::new();
        }
        let mut ports: Vec<Self> = spec
            .containers
            .iter()
            .flat_map(|container| container.ports.iter().flatten())
            .filter_map(|port| {
                let host_port = u16::try_from(port.host_port?).ok().filter(|p| *p != 0)?;
                let container_port = u16::try_from(port.container_port).ok()?;
                let protocol = match port.protocol.as_deref() {
                    None | Some("TCP") => Protocol::Tcp,
                    Some("UDP") => Protocol::Udp,
                    Some("SCTP") => Protocol::Sctp,
                    Some(_) => return None,
                };
                let host_ip = match port.host_ip.as_deref() {
                    None | Some("") => None,
                    Some(text) => {
                        Some(text.parse::<IpAddr>().ok()?).filter(|ip| !ip.is_unspecified())
                    }
                };
                Some(Self {
                    protocol,
                    host_ip,
                    host_port,
                    container_port,
                })
            })
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}

/// The host ports of one sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SandboxPorts {
    pub pod_ips: Vec<IpAddr>,
    pub ports: Vec<HostPort>,
}

/// The connection tracking table, as far as host ports need it. A UDP flow has no end:
/// while its client keeps sending, its entry keeps translating to the pod it was made
/// for, whatever the rules say by then.
pub trait UdpFlows: Send + Sync {
    /// Deletes every tracked UDP flow that was sent to `host_port` of this node and is
    /// translated to `target`.
    ///
    /// # Errors
    /// When the table cannot be read or a flow cannot be deleted.
    fn forget(&self, host_port: u16, target: SocketAddr) -> io::Result<()>;
}

/// The kernel's table, through the one conntrack codec in the tree.
impl UdpFlows for v8s_proxy::UdpFlows {
    fn forget(&self, host_port: u16, target: SocketAddr) -> io::Result<()> {
        self.forget_translated(host_port, target).map(drop)
    }
}

/// Every UDP host port with each pod address it leads to.
pub(crate) fn udp_targets(
    host_ports: &BTreeMap<String, SandboxPorts>,
) -> BTreeSet<(u16, SocketAddr)> {
    host_ports
        .values()
        .flat_map(|sandbox| {
            sandbox
                .ports
                .iter()
                .filter(|port| port.protocol == Protocol::Udp)
                .flat_map(|port| {
                    sandbox
                        .pod_ips
                        .iter()
                        .map(|ip| (port.host_port, SocketAddr::new(*ip, port.container_port)))
                })
        })
        .collect()
}

/// Every TCP host port with where on the node it leads to a pod.
pub(crate) fn tcp_places(host_ports: &BTreeMap<String, SandboxPorts>) -> BTreeSet<(u16, At)> {
    let mut places = BTreeSet::new();
    for sandbox in host_ports.values() {
        let families: BTreeSet<Family> = sandbox.pod_ips.iter().map(Family::of).collect();
        for port in &sandbox.ports {
            if port.protocol != Protocol::Tcp {
                continue;
            }
            match port.host_ip {
                None => places.extend(families.iter().map(|f| (port.host_port, At::Every(*f)))),
                Some(ip) if families.contains(&Family::of(&ip)) => {
                    places.insert((port.host_port, At::Address(ip)));
                }
                Some(_) => {}
            }
        }
    }
    places
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::{Container, ContainerPort};

    use super::*;

    fn port(
        host_port: Option<i32>,
        container_port: i32,
        protocol: Option<&str>,
        host_ip: Option<&str>,
    ) -> ContainerPort {
        ContainerPort {
            host_port,
            container_port,
            protocol: protocol.map(str::to_owned),
            host_ip: host_ip.map(str::to_owned),
            name: None,
        }
    }

    fn spec(ports: Vec<Vec<ContainerPort>>) -> PodSpec {
        PodSpec {
            containers: ports
                .into_iter()
                .map(|ports| Container {
                    ports: Some(ports),
                    ..Container::default()
                })
                .collect(),
            ..PodSpec::default()
        }
    }

    #[test]
    fn collects_host_ports_of_all_containers() {
        let spec = spec(vec![
            vec![
                port(Some(8080), 80, None, None),
                port(None, 81, None, None),
                port(Some(0), 82, None, None),
                port(Some(5353), 53, Some("UDP"), Some("192.168.1.7")),
            ],
            vec![
                port(Some(9000), 9000, Some("SCTP"), Some("0.0.0.0")),
                port(Some(8080), 80, Some("TCP"), Some("127.0.0.1")),
                port(Some(8080), 80, Some("TCP"), Some("")),
                port(Some(70000), 80, None, None),
                port(Some(1), 1, Some("ICMP"), None),
                port(Some(2), 2, None, Some("not-an-ip")),
            ],
        ]);
        let any = |protocol, host_port, container_port| HostPort {
            protocol,
            host_ip: None,
            host_port,
            container_port,
        };
        assert_eq!(
            HostPort::of_pod(&spec),
            [
                any(Protocol::Tcp, 8080, 80),
                HostPort {
                    host_ip: Some("127.0.0.1".parse().unwrap()),
                    ..any(Protocol::Tcp, 8080, 80)
                },
                HostPort {
                    host_ip: Some("192.168.1.7".parse().unwrap()),
                    ..any(Protocol::Udp, 5353, 53)
                },
                any(Protocol::Sctp, 9000, 9000),
            ]
        );
    }

    #[test]
    fn a_tcp_port_is_taken_only_where_it_leads_to_a_pod() {
        let ip = |ip: &str| ip.parse::<IpAddr>().unwrap();
        let port = |protocol, host_ip: Option<&str>, host_port| HostPort {
            protocol,
            host_ip: host_ip.map(ip),
            host_port,
            container_port: 80,
        };
        let sandbox = |pod_ips: &[&str], ports| SandboxPorts {
            pod_ips: pod_ips.iter().copied().map(ip).collect(),
            ports,
        };
        let both = vec![
            port(Protocol::Tcp, None, 1),
            port(Protocol::Udp, None, 2),
            port(Protocol::Tcp, Some("fd00::1"), 3),
        ];
        let v4 = vec![
            port(Protocol::Tcp, None, 4),
            port(Protocol::Tcp, Some("192.0.2.1"), 5),
            port(Protocol::Tcp, Some("fd00::1"), 6),
        ];
        let sandboxes = BTreeMap::from([
            ("a".to_owned(), sandbox(&["10.42.0.2", "fd42::2"], both)),
            ("b".to_owned(), sandbox(&["10.42.0.3"], v4)),
        ]);
        assert_eq!(
            tcp_places(&sandboxes),
            BTreeSet::from([
                (1, At::Every(Family::V4)),
                (1, At::Every(Family::V6)),
                (3, At::Address(ip("fd00::1"))),
                (4, At::Every(Family::V4)),
                (5, At::Address(ip("192.0.2.1"))),
            ])
        );
    }

    #[test]
    fn host_network_pods_have_nothing_to_forward() {
        let mut spec = spec(vec![vec![port(Some(8080), 8080, None, None)]]);
        spec.host_network = Some(true);
        assert!(HostPort::of_pod(&spec).is_empty());
    }
}
