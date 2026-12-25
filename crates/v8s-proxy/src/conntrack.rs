//! Removal of connection tracking entries that would keep sending UDP or SCTP to endpoints
//! that are gone.
//!
//! A UDP flow has no end: as long as the client keeps sending, its entry stays alive and
//! keeps translating to the endpoint it was created for, whatever the rules say by then.
//! After a sync, every UDP flow addressed to a service whose translation target no longer
//! serves is therefore deleted, so that the client's next packet is balanced afresh.

mod netlink;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;

pub use self::netlink::Netlink;
use crate::ruleset::{Family, Protocol};

/// The UDP addresses services are reached at, each with the endpoints that serve it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Frontends {
    pub addresses: BTreeMap<SocketAddr, BTreeSet<SocketAddr>>,
    pub node_ports: BTreeMap<u16, BTreeSet<SocketAddr>>,
    /// The same for SCTP: an association outlives its endpoint for as long as the client
    /// keeps retransmitting.
    pub sctp_addresses: BTreeMap<SocketAddr, BTreeSet<SocketAddr>>,
    pub sctp_node_ports: BTreeMap<u16, BTreeSet<SocketAddr>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuple {
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

/// A tracked UDP or SCTP flow: the packet as the client sent it and the reply as the endpoint
/// sends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    pub protocol: Protocol,
    pub original: Tuple,
    pub reply: Tuple,
}

pub trait Conntrack: Send + Sync {
    /// Calls `visit` with every UDP and SCTP flow of `family`.
    ///
    /// # Errors
    /// When the table cannot be read.
    fn flows(&self, family: Family, visit: &mut dyn FnMut(Flow)) -> io::Result<()>;

    /// Deletes one flow. A flow that is already gone is not an error.
    ///
    /// # Errors
    /// When the kernel refuses.
    fn delete(&self, flow: &Flow) -> io::Result<()>;
}

/// Frontends that `previous` had and `current` has not: every flow to them is stale. Node
/// ports are left out, because a bare port number would also match flows that never were
/// the proxy's.
fn with_removed(current: &Frontends, previous: Option<&Frontends>) -> Frontends {
    let mut frontends = current.clone();
    for address in previous
        .iter()
        .flat_map(|previous| previous.addresses.keys())
    {
        frontends.addresses.entry(*address).or_default();
    }
    for address in previous
        .iter()
        .flat_map(|previous| previous.sctp_addresses.keys())
    {
        frontends.sctp_addresses.entry(*address).or_default();
    }
    frontends
        .node_ports
        .retain(|_, serving| !serving.is_empty());
    frontends
        .sctp_node_ports
        .retain(|_, serving| !serving.is_empty());
    frontends
}

fn is_stale(flow: &Flow, frontends: &Frontends) -> bool {
    let target = flow.reply.src;
    let (addresses, node_ports) = match flow.protocol {
        Protocol::Sctp => (&frontends.sctp_addresses, &frontends.sctp_node_ports),
        Protocol::Udp | Protocol::Tcp => (&frontends.addresses, &frontends.node_ports),
    };
    addresses
        .get(&flow.original.dst)
        .or_else(|| node_ports.get(&flow.original.dst.port()))
        .is_some_and(|serving| !serving.contains(&target))
}

/// Deletes the stale flows of `family` and returns how many there were.
///
/// # Errors
/// When the table cannot be read or a flow cannot be deleted; flows before the failing one
/// are deleted.
pub fn clean(
    conntrack: &dyn Conntrack,
    family: Family,
    current: &Frontends,
    previous: Option<&Frontends>,
) -> io::Result<usize> {
    let frontends = with_removed(current, previous);
    let mut stale = Vec::new();
    conntrack.flows(family, &mut |flow| {
        if is_stale(&flow, &frontends) {
            stale.push(flow);
        }
    })?;
    for flow in &stale {
        conntrack.delete(flow)?;
    }
    Ok(stale.len())
}

fn forget_translated(
    conntrack: &dyn Conntrack,
    port: u16,
    target: SocketAddr,
) -> io::Result<usize> {
    let mut stale = Vec::new();
    conntrack.flows(Family::of(&target.ip()), &mut |flow| {
        let udp = flow.protocol == Protocol::Udp;
        if udp && flow.original.dst.port() == port && flow.reply.src == target {
            stale.push(flow);
        }
    })?;
    for flow in &stale {
        conntrack.delete(flow)?;
    }
    Ok(stale.len())
}

/// The kernel's tracked UDP flows, for whoever translates addresses beside the proxy and
/// has to end the flows of a translation it removed.
#[derive(Debug, Default)]
pub struct UdpFlows;

impl UdpFlows {
    /// Deletes every UDP flow that was sent to `port` and is translated to `target`, and
    /// returns how many there were. Blocks while it reads the table.
    ///
    /// # Errors
    /// When the table cannot be read or a flow cannot be deleted.
    pub fn forget_translated(&self, port: u16, target: SocketAddr) -> io::Result<usize> {
        forget_translated(&Netlink, port, target)
    }
}

#[cfg(test)]
pub mod fake {
    use std::sync::Mutex;

    use super::{Conntrack, Family, Flow, io};

    #[derive(Default)]
    pub struct FakeConntrack {
        pub flows: Mutex<Vec<Flow>>,
    }

    impl Conntrack for FakeConntrack {
        fn flows(&self, family: Family, visit: &mut dyn FnMut(Flow)) -> io::Result<()> {
            for flow in self.flows.lock().unwrap().iter() {
                if Family::of(&flow.original.dst.ip()) == family {
                    visit(*flow);
                }
            }
            Ok(())
        }

        fn delete(&self, flow: &Flow) -> io::Result<()> {
            self.flows.lock().unwrap().retain(|other| other != flow);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeConntrack;
    use super::*;

    fn flow(client: &str, frontend: &str, endpoint: &str) -> Flow {
        let client: SocketAddr = client.parse().unwrap();
        let endpoint: SocketAddr = endpoint.parse().unwrap();
        Flow {
            protocol: Protocol::Udp,
            original: Tuple {
                src: client,
                dst: frontend.parse().unwrap(),
            },
            reply: Tuple {
                src: endpoint,
                dst: client,
            },
        }
    }

    fn serving(endpoints: &[&str]) -> BTreeSet<SocketAddr> {
        endpoints.iter().map(|e| e.parse().unwrap()).collect()
    }

    #[test]
    fn deletes_flows_to_endpoints_that_no_longer_serve() {
        let mut current = Frontends::default();
        current.addresses.insert(
            "172.30.0.10:53".parse().unwrap(),
            serving(&["10.0.1.1:53", "10.0.1.2:53"]),
        );
        // A service that lost every endpoint: all its flows go.
        current
            .addresses
            .insert("172.30.0.11:53".parse().unwrap(), serving(&[]));
        current.node_ports.insert(30053, serving(&["10.0.1.1:53"]));
        // A node port without endpoints is not matched at all.
        current.node_ports.insert(30054, serving(&[]));
        let mut previous = Frontends::default();
        previous
            .addresses
            .insert("172.30.0.12:53".parse().unwrap(), serving(&["10.0.1.9:53"]));

        let keep = [
            flow("10.0.2.1:1000", "172.30.0.10:53", "10.0.1.1:53"),
            flow("10.0.2.1:1001", "172.30.0.10:53", "10.0.1.2:53"),
            flow("10.0.2.1:1002", "192.168.0.2:30053", "10.0.1.1:53"),
            flow("10.0.2.1:1003", "192.168.0.2:30054", "10.0.1.7:53"),
            // Not a service at all.
            flow("10.0.2.1:1004", "8.8.8.8:53", "8.8.8.8:53"),
            // Same address, another port.
            flow("10.0.2.1:1005", "172.30.0.10:54", "10.0.1.7:54"),
        ];
        let stale = [
            flow("10.0.2.1:2000", "172.30.0.10:53", "10.0.1.3:53"),
            flow("10.0.2.1:2001", "172.30.0.10:53", "10.0.1.1:54"),
            flow("10.0.2.1:2002", "172.30.0.11:53", "10.0.1.4:53"),
            flow("10.0.2.1:2003", "192.168.0.2:30053", "10.0.1.5:53"),
            flow("10.0.2.1:2004", "172.30.0.12:53", "10.0.1.9:53"),
        ];
        let conntrack = FakeConntrack::default();
        conntrack
            .flows
            .lock()
            .unwrap()
            .extend(keep.iter().chain(&stale));

        let deleted = clean(&conntrack, Family::V4, &current, Some(&previous)).unwrap();
        assert_eq!(deleted, stale.len());
        assert_eq!(*conntrack.flows.lock().unwrap(), keep);
    }

    #[test]
    fn forgets_the_flows_of_one_translation() {
        let conntrack = FakeConntrack::default();
        let keep = [
            flow("10.0.2.1:1000", "192.168.0.2:5353", "10.0.1.2:53"),
            flow("10.0.2.1:1001", "192.168.0.2:5354", "10.0.1.1:53"),
            flow("10.0.2.1:1002", "192.168.0.2:5353", "10.0.1.1:54"),
        ];
        let stale = [
            flow("10.0.2.1:2000", "192.168.0.2:5353", "10.0.1.1:53"),
            flow("10.0.2.9:2001", "127.0.0.1:5353", "10.0.1.1:53"),
        ];
        conntrack
            .flows
            .lock()
            .unwrap()
            .extend(keep.iter().chain(&stale));
        let target = "10.0.1.1:53".parse().unwrap();
        assert_eq!(forget_translated(&conntrack, 5353, target).unwrap(), 2);
        assert_eq!(*conntrack.flows.lock().unwrap(), keep);
        assert_eq!(
            forget_translated(&conntrack, 5353, "[fd00::1]:53".parse().unwrap()).unwrap(),
            0
        );
    }

    #[test]
    fn a_removed_frontend_that_is_live_again_keeps_its_serving_flows() {
        let address: SocketAddr = "172.30.0.10:53".parse().unwrap();
        let mut current = Frontends::default();
        current.addresses.insert(address, serving(&["10.0.1.1:53"]));
        let mut previous = Frontends::default();
        previous
            .addresses
            .insert(address, serving(&["10.0.1.2:53"]));
        let conntrack = FakeConntrack::default();
        let kept = flow("10.0.2.1:1000", "172.30.0.10:53", "10.0.1.1:53");
        conntrack
            .flows
            .lock()
            .unwrap()
            .extend([kept, flow("10.0.2.1:1001", "172.30.0.10:53", "10.0.1.2:53")]);
        assert_eq!(
            clean(&conntrack, Family::V4, &current, Some(&previous)).unwrap(),
            1
        );
        assert_eq!(*conntrack.flows.lock().unwrap(), [kept]);
    }

    #[test]
    fn sctp_flows_are_judged_by_the_sctp_frontends() {
        let address: SocketAddr = "172.30.0.10:5000".parse().unwrap();
        let mut current = Frontends::default();
        current
            .addresses
            .insert(address, serving(&["10.0.1.1:5000"]));
        current
            .sctp_addresses
            .insert(address, serving(&["10.0.1.2:5000"]));
        current
            .sctp_node_ports
            .insert(30050, serving(&["10.0.1.2:5000"]));
        let sctp = |client: &str, frontend: &str, endpoint: &str| Flow {
            protocol: Protocol::Sctp,
            ..flow(client, frontend, endpoint)
        };
        let keep = [
            flow("10.0.2.1:1000", "172.30.0.10:5000", "10.0.1.1:5000"),
            sctp("10.0.2.1:1000", "172.30.0.10:5000", "10.0.1.2:5000"),
            sctp("10.0.2.1:1001", "192.168.0.2:30050", "10.0.1.2:5000"),
        ];
        let stale = [
            flow("10.0.2.1:1002", "172.30.0.10:5000", "10.0.1.2:5000"),
            sctp("10.0.2.1:1002", "172.30.0.10:5000", "10.0.1.1:5000"),
            sctp("10.0.2.1:1003", "192.168.0.2:30050", "10.0.1.1:5000"),
        ];
        let conntrack = FakeConntrack::default();
        conntrack
            .flows
            .lock()
            .unwrap()
            .extend(keep.iter().chain(&stale));
        assert_eq!(clean(&conntrack, Family::V4, &current, None).unwrap(), 3);
        assert_eq!(*conntrack.flows.lock().unwrap(), keep);
    }
}
