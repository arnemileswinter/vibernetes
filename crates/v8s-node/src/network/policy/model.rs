//! Two readings of the same policies for the tests to hold against each other: what a
//! packet meets in a compiled ruleset, and what the NetworkPolicy API says about it.

use std::net::IpAddr;

use super::super::cidr::Family;
use super::super::hostport::Protocol;
use super::cluster::{Cluster, PodInfo};
use super::ruleset::{
    Chain, Element, ISOLATED_EGRESS, ISOLATED_INGRESS, PeerMatch, PortMatch, Ruleset, SetKind,
};
use super::spec::{Peer, Policy, PortRef, Rule};

/// The first packet of a connection. No protocol stands for one without ports.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Packet {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: Option<Protocol>,
    pub port: u16,
}

impl Ruleset {
    fn has(&self, set: usize, element: &Element) -> bool {
        self.elements[set].contains(element)
    }

    fn judged(
        &self,
        chains: &[Chain],
        isolated: usize,
        subject: IpAddr,
        other: IpAddr,
        packet: &Packet,
    ) -> bool {
        if !self.structure.families.contains(&Family::of(&subject))
            || !self.has(isolated, &Element::Address(subject))
        {
            return true;
        }
        chains
            .iter()
            .filter(|chain| self.has(chain.subjects, &Element::Address(subject)))
            .flat_map(|chain| &chain.allows)
            .any(|allow| {
                let peer = match &allow.peer {
                    PeerMatch::Any => true,
                    PeerMatch::Set(set) => self.has(*set, &Element::Address(other)),
                    PeerMatch::Ranges(ranges) => ranges
                        .iter()
                        .any(|(first, last)| (*first..=*last).contains(&other)),
                };
                let ports = match &allow.ports {
                    PortMatch::Any => true,
                    PortMatch::Numbered(protocol, ranges) => {
                        packet.protocol == Some(*protocol)
                            && ranges
                                .iter()
                                .any(|(first, last)| (*first..=*last).contains(&packet.port))
                    }
                    PortMatch::Named(set) => {
                        packet
                            .protocol
                            .is_some_and(|p| self.structure.sets[*set] == SetKind::Ports(p))
                            && self.has(*set, &Element::Port(packet.dst, packet.port))
                    }
                };
                peer && ports
            })
    }

    /// Whether the node forwards the packet.
    pub(crate) fn forwards(&self, packet: &Packet) -> bool {
        self.takes(packet)
            && self.judged(
                &self.structure.ingress,
                ISOLATED_INGRESS,
                packet.dst,
                packet.src,
                packet,
            )
    }

    /// Whether the node takes the packet for itself.
    pub(crate) fn takes(&self, packet: &Packet) -> bool {
        self.judged(
            &self.structure.egress,
            ISOLATED_EGRESS,
            packet.src,
            packet.dst,
            packet,
        )
    }
}

/// One end of a connection: an address, and the pod that has it if one does.
#[derive(Clone, Copy)]
pub(crate) struct End<'a> {
    pub ip: IpAddr,
    pub pod: Option<(&'a str, &'a PodInfo)>,
}

fn peer_allows(cluster: &Cluster, namespace: &str, peer: &Peer, other: &End<'_>) -> bool {
    match peer {
        Peer::Nobody => false,
        Peer::Block { cidr, except } => {
            cidr.contains(other.ip) && !except.iter().any(|hole| hole.contains(other.ip))
        }
        Peer::Pods { namespaces, pods } => {
            let Some((other_namespace, pod)) = other.pod else {
                return false;
            };
            let in_namespace = match namespaces {
                None => other_namespace == namespace,
                Some(labels) => cluster
                    .namespaces
                    .get(other_namespace)
                    .is_some_and(|have| labels.selector.matches(have)),
            };
            in_namespace
                && pods
                    .as_ref()
                    .is_none_or(|labels| labels.selector.matches(&pod.labels))
        }
    }
}

fn rule_allows(
    cluster: &Cluster,
    namespace: &str,
    rule: &Rule,
    other: &End<'_>,
    dst: &End<'_>,
    protocol: Option<Protocol>,
    port: u16,
) -> bool {
    let peer = rule.peers.as_ref().is_none_or(|peers| {
        peers
            .iter()
            .any(|peer| peer_allows(cluster, namespace, peer, other))
    });
    let ports = rule.ports.as_ref().is_none_or(|ports| {
        ports.iter().any(|wanted| {
            protocol == Some(wanted.protocol)
                && match &wanted.port {
                    PortRef::All => true,
                    PortRef::Range(first, last) => (*first..=*last).contains(&port),
                    PortRef::Named(name) => dst.pod.is_some_and(|(_, pod)| {
                        pod.ports.iter().any(|have| {
                            *have.name == **name
                                && have.protocol == wanted.protocol
                                && have.port == port
                        })
                    }),
                    PortRef::Nothing => false,
                }
        })
    });
    peer && ports
}

fn direction_allows<'a>(
    cluster: &'a Cluster,
    subject: &End<'_>,
    rules_of: impl Fn(&'a Policy) -> Option<&'a Vec<Rule>>,
    mut allows: impl FnMut(&str, &Rule) -> bool,
) -> bool {
    let Some((namespace, pod)) = subject.pod else {
        return true;
    };
    let mut isolated = false;
    for ((policy_namespace, _), policy) in &cluster.policies {
        if **policy_namespace != *namespace || !policy.subject.selector.matches(&pod.labels) {
            continue;
        }
        let Some(rules) = rules_of(policy) else {
            continue;
        };
        isolated = true;
        if rules.iter().any(|rule| allows(namespace, rule)) {
            return true;
        }
    }
    !isolated
}

/// Whether the API's rules let a connection from `src` to `dst` be opened.
pub(crate) fn allowed(
    cluster: &Cluster,
    src: &End<'_>,
    dst: &End<'_>,
    protocol: Option<Protocol>,
    port: u16,
) -> bool {
    direction_allows(
        cluster,
        src,
        |policy| policy.egress.as_ref(),
        |namespace, rule| rule_allows(cluster, namespace, rule, dst, dst, protocol, port),
    ) && direction_allows(
        cluster,
        dst,
        |policy| policy.ingress.as_ref(),
        |namespace, rule| rule_allows(cluster, namespace, rule, src, dst, protocol, port),
    )
}
