//! Which endpoints of a service port this node sends traffic to.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use crate::cache::Slice;
use crate::ruleset::Protocol;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortEndpoint<'a> {
    pub addr: SocketAddr,
    pub ready: bool,
    pub serving: bool,
    pub terminating: bool,
    pub local: bool,
    pub has_node_hints: bool,
    pub hinted_for_this_node: bool,
    pub zone_hints: &'a [Box<str>],
}

/// The endpoints behind the service port `name`/`protocol`, ordered by address. An address
/// listed more than once counts once, and a terminating entry never replaces another.
#[must_use]
pub fn of_port<'a>(slices: &[&'a Slice], name: &str, protocol: Protocol) -> Vec<PortEndpoint<'a>> {
    let mut endpoints: BTreeMap<SocketAddr, PortEndpoint<'a>> = BTreeMap::new();
    for slice in slices {
        for port in &slice.ports {
            if *port.name != *name || port.protocol != protocol {
                continue;
            }
            for endpoint in &slice.endpoints {
                let addr = SocketAddr::new(endpoint.ip, port.port);
                if endpoints.contains_key(&addr) && endpoint.terminating {
                    continue;
                }
                endpoints.insert(
                    addr,
                    PortEndpoint {
                        addr,
                        ready: endpoint.ready,
                        serving: endpoint.serving,
                        terminating: endpoint.terminating,
                        local: endpoint.local,
                        has_node_hints: endpoint.has_node_hints,
                        hinted_for_this_node: endpoint.hinted_for_this_node,
                        zone_hints: &endpoint.zone_hints,
                    },
                );
            }
        }
    }
    endpoints.into_values().collect()
}

#[derive(Debug, PartialEq, Eq)]
pub struct Categorized<'a, 'b> {
    /// For traffic under the `Cluster` policy; empty when the port never uses it.
    pub cluster: Vec<&'b PortEndpoint<'a>>,
    /// For traffic under the `Local` policy; empty when the port never uses it.
    pub local: Vec<&'b PortEndpoint<'a>>,
    /// Union of the two.
    pub reachable: Vec<&'b PortEndpoint<'a>>,
    /// Whether any node could serve the port, even if this one cannot.
    pub has_any: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Topology {
    Any,
    SameNode,
    SameZone,
}

/// Hints apply only when every ready endpoint carries them and at least one points here;
/// otherwise following them could leave this node with nothing.
fn topology(endpoints: &[PortEndpoint<'_>], zone: &str) -> Topology {
    let mut ready = endpoints
        .iter()
        .filter(|endpoint| endpoint.ready)
        .peekable();
    if ready.peek().is_none() {
        return Topology::Any;
    }
    let mut all_node_hints = true;
    let mut for_node = false;
    let mut all_zone_hints = true;
    let mut for_zone = false;
    for endpoint in ready {
        all_node_hints &= endpoint.has_node_hints;
        for_node |= endpoint.hinted_for_this_node;
        all_zone_hints &= !endpoint.zone_hints.is_empty();
        for_zone |= in_zone(endpoint, zone);
    }
    if all_node_hints && for_node {
        Topology::SameNode
    } else if all_zone_hints && for_zone {
        Topology::SameZone
    } else {
        Topology::Any
    }
}

fn in_zone(endpoint: &PortEndpoint<'_>, zone: &str) -> bool {
    endpoint.zone_hints.iter().any(|hint| **hint == *zone)
}

/// Ready endpoints are used; where there is none, endpoints that still serve while
/// terminating stand in, separately for each policy.
#[must_use]
pub fn categorize<'a, 'b>(
    endpoints: &'b [PortEndpoint<'a>],
    uses_cluster: bool,
    uses_local: bool,
    zone: &str,
) -> Categorized<'a, 'b> {
    let serving_terminating =
        |endpoint: &PortEndpoint<'_>| endpoint.serving && endpoint.terminating;
    let mut out = Categorized {
        cluster: Vec::new(),
        local: Vec::new(),
        reachable: Vec::new(),
        has_any: false,
    };
    let mut mode = Topology::Any;
    if uses_cluster {
        mode = topology(endpoints, zone);
        out.cluster = endpoints
            .iter()
            .filter(|endpoint| {
                endpoint.ready
                    && match mode {
                        Topology::Any => true,
                        Topology::SameNode => endpoint.hinted_for_this_node,
                        Topology::SameZone => in_zone(endpoint, zone),
                    }
            })
            .collect();
        if out.cluster.is_empty() {
            out.cluster = endpoints
                .iter()
                .filter(|endpoint| serving_terminating(endpoint))
                .collect();
        }
        out.has_any = !out.cluster.is_empty();
    }
    if !uses_local {
        out.reachable.clone_from(&out.cluster);
        return out;
    }

    out.has_any |= endpoints
        .iter()
        .any(|endpoint| endpoint.ready || serving_terminating(endpoint));
    out.local = endpoints
        .iter()
        .filter(|endpoint| endpoint.local && endpoint.ready)
        .collect();
    let local_fallback = out.local.is_empty();
    if local_fallback {
        out.local = endpoints
            .iter()
            .filter(|endpoint| endpoint.local && serving_terminating(endpoint))
            .collect();
    }
    if !uses_cluster {
        out.reachable.clone_from(&out.local);
    } else if mode == Topology::Any && !local_fallback {
        out.reachable.clone_from(&out.cluster);
    } else {
        let mut union: BTreeMap<SocketAddr, &PortEndpoint<'_>> = BTreeMap::new();
        for endpoint in out.cluster.iter().chain(&out.local) {
            union.insert(endpoint.addr, endpoint);
        }
        out.reachable = union.into_values().collect();
    }
    out
}
