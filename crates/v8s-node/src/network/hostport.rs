use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};

use k8s_openapi::api::core::v1::PodSpec;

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
    fn host_network_pods_have_nothing_to_forward() {
        let mut spec = spec(vec![vec![port(Some(8080), 8080, None, None)]]);
        spec.host_network = Some(true);
        assert!(HostPort::of_pod(&spec).is_empty());
    }
}
