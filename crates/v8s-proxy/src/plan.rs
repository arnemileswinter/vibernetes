//! From cached API state to the desired table of one address family. Pure: the same state
//! always gives the same plan.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};

use v8s_api::contain::Panicked;

use crate::cache::{Service, ServiceName, ServicePort, Slice, State};
use crate::conntrack::Frontends;
use crate::endpoints::{self, PortEndpoint};
use crate::listeners::At;
use crate::ruleset::{
    BaseChain, Chain, ChainType, Cidr, Comment, Entry, Family, Hook, Key, MapKind, Name, Priority,
    Protocol, Rule, Ruleset, Set, SetKind, Stmt, Verdict, VerdictMap,
};

/// What does not come from the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataplane {
    pub family: Family,
    /// The packet mark that requests masquerading.
    pub mark: u32,
    /// The node's primary address in this family.
    pub node_ip: Option<IpAddr>,
    /// Local addresses that accept node ports; `None` for all, though IPv4 loopback addresses
    /// only for the node itself and the IPv6 one not at all.
    pub node_port_addresses: Option<Vec<Cidr>>,
    /// The port the container runtime serves streams on, once it is known.
    pub runtime_port: Option<u16>,
    /// The ports of the node's own services.
    pub own_ports: BTreeSet<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthCheck {
    pub port: u16,
    /// Ready endpoints of the service on this node.
    pub local_endpoints: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub ruleset: Ruleset,
    pub frontends: Frontends,
    pub health_checks: BTreeMap<ServiceName, HealthCheck>,
    /// Service ports whose internal or external traffic policy is `Local` and that have
    /// endpoints, but none on this node.
    pub no_local_endpoints_internal: u64,
    pub no_local_endpoints_external: u64,
    pub service_ports: usize,
    pub endpoints: usize,
    /// Load balancer addresses and node ports the table does not answer for.
    pub rejected: BTreeSet<Rejected>,
}

/// What a service asks for and does not get.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rejected {
    pub service: ServiceName,
    pub wanted: Wanted,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Wanted {
    /// A load balancer address.
    Address(IpAddr),
    /// A node port, that of the health checks included.
    NodePort(u16),
    /// The node port of the health checks, where it is a pod's.
    HealthCheck(u16, At),
}

const NODE_ADDRESS: &str = "is an address of a node";

/// Why no service may take `ip` as load balancer address: it belongs to the cluster
/// itself.
fn reserved(state: &State, ip: IpAddr) -> Option<&'static str> {
    let within = |nets: &[Cidr]| nets.iter().any(|net| net.contains(ip));
    if state.service_cidrs.values().any(|nets| within(&nets[..])) {
        Some("is inside a Service CIDR")
    } else if state
        .services
        .values()
        .any(|service| service.cluster_ips.contains(&ip))
    {
        Some("is the cluster IP of a Service")
    } else if within(&state.node.pod_cidrs[..])
        || state.nodes.values().any(|node| within(&node.pod_cidrs[..]))
    {
        Some("is inside a pod CIDR")
    } else if state
        .nodes
        .values()
        .any(|node| node.addresses.contains(&ip))
    {
        Some(NODE_ADDRESS)
    } else if state.slices.iter().any(|(name, slice)| {
        &*name.namespace == "default"
            && &*slice.service == "kubernetes"
            && slice.endpoints.iter().any(|endpoint| endpoint.ip == ip)
    }) {
        Some("is an address of the API server")
    } else {
        None
    }
}

type Frontend = (IpAddr, Protocol, u16);

/// Which service answers for each load balancer address and port. Of two services that
/// ask for the same one, the older wins, then the one that sorts first.
fn owners(family: Family, state: &State) -> (BTreeMap<Frontend, &ServiceName>, BTreeSet<Rejected>) {
    let mut order: Vec<(&ServiceName, &Service)> = state.services.iter().collect();
    order.sort_by_key(|(name, service)| (service.created, *name));
    let mut owners: BTreeMap<Frontend, &ServiceName> = BTreeMap::new();
    let mut rejected = BTreeSet::new();
    for (name, service) in order {
        let addresses = service.load_balancer_ips.iter().copied();
        for address in addresses.filter(|ip| Family::of(ip) == family) {
            if let Some(reason) = reserved(state, address) {
                // A load balancer that listens on the nodes themselves reports their
                // addresses; its own host ports answer there, not the proxy.
                if reason == NODE_ADDRESS {
                    continue;
                }
                rejected.insert(Rejected {
                    service: name.clone(),
                    wanted: Wanted::Address(address),
                    reason,
                });
                continue;
            }
            for port in &service.ports {
                let owner = *owners
                    .entry((address, port.protocol, port.port))
                    .or_insert(name);
                if owner != name {
                    rejected.insert(Rejected {
                        service: name.clone(),
                        wanted: Wanted::Address(address),
                        reason: "is taken for the same port by an older Service",
                    });
                }
            }
        }
    }
    (owners, rejected)
}

// The literals are valid names: every plan uses all of them, so a bad one fails every test.
macro_rules! names {
    ($($ident:ident = $name:literal;)*) => {
        $(
            pub(crate) fn $ident() -> Name {
                Name::new($name).expect("valid name")
            }
        )*
    };
}

names! {
    filter_prerouting_pre_dnat = "filter-prerouting-pre-dnat";
    filter_output_pre_dnat = "filter-output-pre-dnat";
    filter_input = "filter-input";
    filter_forward = "filter-forward";
    filter_output = "filter-output";
    nat_prerouting = "nat-prerouting";
    nat_output = "nat-output";
    nat_postrouting = "nat-postrouting";
    services = "services";
    service_ips = "service-ips";
    service_nodeports = "service-nodeports";
    cluster_ips = "cluster-ips";
    service_endpoints_check = "service-endpoints-check";
    nodeport_endpoints_check = "nodeport-endpoints-check";
    no_endpoint_services = "no-endpoint-services";
    no_endpoint_nodeports = "no-endpoint-nodeports";
    reject_chain = "reject-chain";
    cluster_ips_check = "cluster-ips-check";
    firewall_ips = "firewall-ips";
    firewall_check = "firewall-check";
    masquerading = "masquerading";
    hairpin_connections = "hairpin-connections";
}

/// Every name the proxy derives from one service port. The parts come from API objects, so
/// each is checked to be a plain token; that also keeps the joined name unambiguous.
struct PortNames {
    base: String,
    comment: Option<Comment>,
}

impl PortNames {
    fn new(service: &ServiceName, port: &ServicePort) -> Option<Self> {
        let token = |s: &str, may_be_empty: bool| {
            (may_be_empty || !s.is_empty())
                && s.len() <= 63
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        if !(token(&service.namespace, false)
            && token(&service.name, false)
            && token(&port.name, true))
        {
            return None;
        }
        Some(Self {
            base: format!(
                "{}/{}/{}/{}",
                service.namespace,
                service.name,
                port.protocol.as_str(),
                port.name
            ),
            comment: Comment::new(&format!(
                "{}/{}:{}",
                service.namespace, service.name, port.name
            )),
        })
    }

    fn chain(&self, prefix: &str) -> Name {
        #[expect(
            clippy::expect_used,
            reason = "prefix and checked tokens form a valid name"
        )]
        Name::new(&format!("{prefix}-{}", self.base)).expect("valid name")
    }

    fn endpoint(&self, prefix: &str, endpoint: SocketAddr) -> Name {
        let ip = endpoint.ip().to_string().replace(':', ".");
        #[expect(
            clippy::expect_used,
            reason = "prefix, checked tokens and an address form a valid name"
        )]
        Name::new(&format!("{prefix}-{}__{ip}/{}", self.base, endpoint.port())).expect("valid name")
    }
}

fn jump_new(target: Name) -> Rule {
    Rule::new(vec![Stmt::CtStateNew, Stmt::Jump(target)])
}

fn base_chain(chain_type: ChainType, hook: Hook, priority: Priority, rules: Vec<Rule>) -> Chain {
    Chain {
        base: Some(BaseChain {
            chain_type,
            hook,
            priority,
        }),
        rules,
    }
}

const fn plain(rules: Vec<Rule>) -> Chain {
    Chain { base: None, rules }
}

/// The part of the table that exists whatever services there are.
#[expect(
    clippy::too_many_lines,
    reason = "the fixed chains, one after the other"
)]
fn skeleton(dataplane: &Dataplane, state: &State, local: Option<Cidr>) -> Ruleset {
    let family = dataplane.family;
    let mut ruleset = Ruleset::new(family, dataplane.mark);
    let not_loopback = Stmt::Daddr {
        negate: true,
        net: family.loopback(),
    };
    let node_port_addresses = dataplane
        .node_port_addresses
        .as_ref()
        .map(|nets| {
            nets.iter()
                .copied()
                .filter(|net| net.family() == family)
                .collect::<Vec<_>>()
        })
        .filter(|nets| !nets.is_empty() && !nets.iter().any(Cidr::is_zero));

    let chains = &mut ruleset.chains;
    // Source range filtering has to see the service address, so it runs before the
    // destination NAT.
    for (name, hook) in [
        (filter_prerouting_pre_dnat(), Hook::Prerouting),
        (filter_output_pre_dnat(), Hook::Output),
    ] {
        chains.insert(
            name,
            base_chain(
                ChainType::Filter,
                hook,
                Priority::BeforeDstnat,
                vec![jump_new(firewall_check())],
            ),
        );
    }
    chains.insert(
        filter_input(),
        base_chain(
            ChainType::Filter,
            Hook::Input,
            Priority::Filter,
            vec![
                jump_new(nodeport_endpoints_check()),
                jump_new(service_endpoints_check()),
            ],
        ),
    );
    for (name, hook) in [
        (filter_forward(), Hook::Forward),
        (filter_output(), Hook::Output),
    ] {
        chains.insert(
            name,
            base_chain(
                ChainType::Filter,
                hook,
                Priority::Filter,
                vec![
                    jump_new(service_endpoints_check()),
                    jump_new(cluster_ips_check()),
                ],
            ),
        );
    }
    for (name, hook) in [
        (nat_prerouting(), Hook::Prerouting),
        (nat_output(), Hook::Output),
    ] {
        chains.insert(
            name,
            base_chain(
                ChainType::Nat,
                hook,
                Priority::Dstnat,
                vec![Rule::new(vec![Stmt::Jump(services())])],
            ),
        );
    }
    chains.insert(
        nat_postrouting(),
        base_chain(
            ChainType::Nat,
            Hook::Postrouting,
            Priority::Srcnat,
            vec![Rule::new(vec![Stmt::Jump(masquerading())])],
        ),
    );
    // What the node sends to 127.0.0.0/8 can go to a pod, given a new source address. The
    // kernel has no such way out for ::1.
    let on_loopback =
        (node_port_addresses.is_none() && family == Family::V4).then(|| Stmt::Daddr {
            negate: false,
            net: family.loopback(),
        });
    if let Some(loopback) = &on_loopback
        && let Some(output) = chains.get_mut(&nat_output())
    {
        output.rules.push(Rule::new(vec![
            loopback.clone(),
            Stmt::DispatchPort(service_nodeports()),
        ]));
    }
    chains.insert(
        masquerading(),
        plain(vec![
            Rule::new(vec![Stmt::TakeMasqueradeMark, Stmt::Masquerade]),
            Rule::new(vec![
                Stmt::CtStatusDnat,
                Stmt::Hairpin(hairpin_connections()),
                Stmt::Masquerade,
            ]),
        ]),
    );

    // Whatever still carries a cluster IP after the NAT hooks went to a port no service
    // has, or to an address no service has.
    let mut cluster_ips_rules = vec![Rule::commented(
        vec![Stmt::DaddrInSet(cluster_ips()), Stmt::Reject],
        "Reject traffic to invalid ports of ClusterIPs",
    )];
    let service_cidrs: BTreeSet<Cidr> = state
        .service_cidrs
        .values()
        .flatten()
        .copied()
        .filter(|net| net.family() == family)
        .collect();
    if !service_cidrs.is_empty() {
        cluster_ips_rules.push(Rule::commented(
            vec![
                Stmt::DaddrIn(service_cidrs.into_iter().collect()),
                Stmt::Drop,
            ],
            "Drop traffic to unallocated ClusterIPs",
        ));
    }
    chains.insert(cluster_ips_check(), plain(cluster_ips_rules));
    chains.insert(reject_chain(), plain(vec![Rule::new(vec![Stmt::Reject])]));
    chains.insert(
        service_endpoints_check(),
        plain(vec![Rule::new(vec![Stmt::DispatchDest(
            no_endpoint_services(),
        )])]),
    );
    let node_port_destination = node_port_addresses
        .clone()
        .map_or_else(|| not_loopback.clone(), Stmt::DaddrIn);
    chains.insert(
        nodeport_endpoints_check(),
        plain(
            [node_port_destination.clone()]
                .into_iter()
                .chain(on_loopback)
                .map(|destination| {
                    Rule::new(vec![
                        destination,
                        Stmt::DispatchPort(no_endpoint_nodeports()),
                    ])
                })
                .collect(),
        ),
    );
    chains.insert(
        firewall_check(),
        plain(vec![Rule::new(vec![Stmt::DispatchDest(firewall_ips())])]),
    );

    let mut services_rules = Vec::new();
    if let Some(net) = local {
        services_rules.push(Rule::commented(
            vec![
                Stmt::DaddrInSet(cluster_ips()),
                Stmt::Saddr { negate: true, net },
                Stmt::MarkMasquerade,
            ],
            "masquerade clusterIP traffic from outside cluster",
        ));
    }
    services_rules.push(Rule::new(vec![Stmt::DispatchDest(service_ips())]));
    let mut node_ports = vec![Stmt::FibDaddrLocal, not_loopback];
    if node_port_addresses.is_some() {
        node_ports.push(node_port_destination);
    }
    node_ports.push(Stmt::DispatchPort(service_nodeports()));
    services_rules.push(Rule::new(node_ports));
    chains.insert(services(), plain(services_rules));

    ruleset
        .sets
        .insert(hairpin_connections(), Set::new(SetKind::Hairpins));
    ruleset.sets.insert(cluster_ips(), Set::new(SetKind::Addrs));
    for (name, kind) in [
        (no_endpoint_services(), MapKind::Dest),
        (no_endpoint_nodeports(), MapKind::Port),
        (firewall_ips(), MapKind::Dest),
        (service_ips(), MapKind::Dest),
        (service_nodeports(), MapKind::Port),
    ] {
        ruleset.maps.insert(name, VerdictMap::new(kind));
    }
    ruleset
}

struct Builder<'a> {
    dataplane: &'a Dataplane,
    owners: BTreeMap<Frontend, &'a ServiceName>,
    local: Option<Cidr>,
    zone: &'a str,
    plan: Plan,
}

fn endpoint_rules(
    names: &PortNames,
    protocol: Protocol,
    affinity: bool,
    endpoints: &[&PortEndpoint<'_>],
) -> Vec<Rule> {
    if affinity {
        let mut rules: Vec<Rule> = endpoints
            .iter()
            .map(|endpoint| {
                Rule::new(vec![
                    Stmt::SaddrInSet(names.endpoint("affinity", endpoint.addr)),
                    Stmt::Goto(names.endpoint("endpoint", endpoint.addr)),
                ])
            })
            .collect();
        rules.push(Rule::new(vec![Stmt::GotoRandom(
            endpoints
                .iter()
                .map(|endpoint| names.endpoint("endpoint", endpoint.addr))
                .collect(),
        )]));
        rules
    } else if let [endpoint] = endpoints {
        vec![Rule::new(vec![
            Stmt::L4Proto(protocol),
            Stmt::Dnat(endpoint.addr),
        ])]
    } else {
        vec![Rule::new(vec![
            Stmt::L4Proto(protocol),
            Stmt::DnatRandom(endpoints.iter().map(|endpoint| endpoint.addr).collect()),
        ])]
    }
}

impl Builder<'_> {
    /// `port`, or 0 for none when the node itself answers on it.
    fn unless_own(&mut self, service: &ServiceName, port: u16) -> u16 {
        if !self.dataplane.own_ports.contains(&port) {
            return port;
        }
        self.plan.rejected.insert(Rejected {
            service: service.clone(),
            wanted: Wanted::NodePort(port),
            reason: "belongs to the node itself",
        });
        0
    }

    fn map(&mut self, map: &Name, key: Key, verdict: Verdict, comment: Option<&Comment>) {
        if let Some(map) = self.plan.ruleset.maps.get_mut(map) {
            map.elements.insert(
                key,
                Entry {
                    verdict,
                    comment: comment.cloned(),
                },
            );
        }
    }

    fn set(&mut self, set: &Name, key: Key) {
        if let Some(set) = self.plan.ruleset.sets.get_mut(set) {
            set.elements.insert(key);
        }
    }

    fn chain(&mut self, name: Name, rules: Vec<Rule>) {
        self.plan.ruleset.chains.insert(name, plain(rules));
    }

    #[expect(clippy::too_many_lines, reason = "one service port, top to bottom")]
    fn service_port(
        &mut self,
        name: &ServiceName,
        names: &PortNames,
        service: &Service,
        port: &ServicePort,
        cluster_ip: IpAddr,
        all_endpoints: &[PortEndpoint<'_>],
    ) {
        let family = self.dataplane.family;
        let protocol = port.protocol;
        let node_port = self.unless_own(name, port.node_port);
        let owners = &self.owners;
        let of_family = |ips: &[IpAddr]| -> Vec<IpAddr> {
            ips.iter()
                .copied()
                .filter(|ip| Family::of(ip) == family)
                .filter(|ip| owners.get(&(*ip, protocol, port.port)) == Some(&name))
                .collect()
        };
        let load_balancer_ips = of_family(&service.load_balancer_ips);
        let externally_accessible = node_port != 0 || !load_balancer_ips.is_empty();
        let external_policy_local = service.external_policy_local;
        let internal_policy_local = service.internal_policy_local;
        let uses_cluster_endpoints = !internal_policy_local || externally_accessible;
        let uses_local_endpoints =
            internal_policy_local || (external_policy_local && externally_accessible);

        let categorized = endpoints::categorize(
            all_endpoints,
            uses_cluster_endpoints,
            uses_local_endpoints,
            self.zone,
        );
        let has_endpoints = categorized.has_any;
        let affinity = service.affinity_timeout;

        for endpoint in &categorized.reachable {
            if endpoint.local {
                self.set(
                    &hairpin_connections(),
                    Key::Hairpin(endpoint.addr.ip(), protocol, endpoint.addr.port()),
                );
            }
        }

        let cluster_chain = names.chain("service");
        let local_chain = names.chain("local");
        let external_chain = names.chain("external");
        let firewall_chain = names.chain("firewall");
        let uses_cluster_chain = !categorized.cluster.is_empty() && uses_cluster_endpoints;
        let uses_local_chain = !categorized.local.is_empty() && uses_local_endpoints;

        let has_internal_endpoints =
            has_endpoints && !(internal_policy_local && categorized.local.is_empty());
        let internal_chain = if internal_policy_local {
            &local_chain
        } else {
            &cluster_chain
        };
        let has_external_endpoints =
            has_endpoints && !(external_policy_local && categorized.local.is_empty());
        let external_policy_chain = if external_policy_local {
            &local_chain
        } else {
            &cluster_chain
        };
        // The external chain is needed for its short-circuit rules even when no endpoint
        // is usable for traffic from outside.
        let uses_external_chain = has_endpoints && externally_accessible;

        // Without any endpoint the connection is refused; with endpoints that the traffic
        // policy keeps out of reach it is dropped, as the same packet may be welcome on
        // another node.
        let filter_verdict = |reachable: bool| {
            if !has_endpoints {
                Some(Verdict::Goto(reject_chain()))
            } else if reachable {
                None
            } else {
                Some(Verdict::Drop)
            }
        };
        let internal_verdict = filter_verdict(has_internal_endpoints);
        let external_verdict = filter_verdict(has_external_endpoints);
        if has_endpoints {
            self.plan.no_local_endpoints_internal += u64::from(!has_internal_endpoints);
            self.plan.no_local_endpoints_external += u64::from(!has_external_endpoints);
        }

        self.set(&cluster_ips(), Key::Addr(cluster_ip));
        let cluster_key = Key::Dest(cluster_ip, protocol, port.port);
        match internal_verdict {
            None => self.map(
                &service_ips(),
                cluster_key,
                Verdict::Goto(internal_chain.clone()),
                None,
            ),
            Some(verdict) => self.map(
                &no_endpoint_services(),
                cluster_key,
                verdict,
                names.comment.as_ref(),
            ),
        }

        let source_ranges: Vec<Cidr> = service
            .source_ranges
            .iter()
            .copied()
            .filter(|net| net.family() == family)
            .collect();
        let uses_firewall_chain = !load_balancer_ips.is_empty()
            && !source_ranges.is_empty()
            && !source_ranges.iter().any(Cidr::is_zero);
        for ip in &load_balancer_ips {
            let key = Key::Dest(*ip, protocol, port.port);
            if has_endpoints {
                self.map(
                    &service_ips(),
                    key,
                    Verdict::Goto(external_chain.clone()),
                    None,
                );
            }
            if let Some(verdict) = &external_verdict {
                self.map(
                    &no_endpoint_services(),
                    key,
                    verdict.clone(),
                    names.comment.as_ref(),
                );
            }
        }
        if uses_firewall_chain {
            for ip in &load_balancer_ips {
                self.map(
                    &firewall_ips(),
                    Key::Dest(*ip, protocol, port.port),
                    Verdict::Goto(firewall_chain.clone()),
                    None,
                );
            }
        }
        if node_port != 0 {
            // Node ports are not subject to the load balancer's source ranges.
            let key = Key::Port(protocol, node_port);
            if has_endpoints {
                self.map(
                    &service_nodeports(),
                    key,
                    Verdict::Goto(external_chain.clone()),
                    None,
                );
            }
            // Refusing the port would refuse the node's own connections to the runtime,
            // which the pod network keeps out of the node port's way otherwise.
            if let Some(verdict) = &external_verdict
                && self.dataplane.runtime_port != Some(node_port)
            {
                self.map(
                    &no_endpoint_nodeports(),
                    key,
                    verdict.clone(),
                    names.comment.as_ref(),
                );
            }
        }

        if uses_external_chain {
            let mut rules = Vec::new();
            if external_policy_local {
                // Pods and the node itself reach an external address as if they had gone
                // out to the load balancer and come back: by cluster policy.
                if let Some(net) = self.local {
                    rules.push(Rule::commented(
                        vec![
                            Stmt::Saddr { negate: false, net },
                            Stmt::Goto(cluster_chain.clone()),
                        ],
                        "short-circuit pod traffic",
                    ));
                }
                rules.push(Rule::commented(
                    vec![Stmt::FibSaddrLocal, Stmt::MarkMasquerade],
                    "masquerade local traffic",
                ));
                rules.push(Rule::commented(
                    vec![Stmt::FibSaddrLocal, Stmt::Goto(cluster_chain.clone())],
                    "short-circuit local traffic",
                ));
            } else {
                rules.push(Rule::commented(vec![Stmt::MarkMasquerade], "masquerade"));
            }
            if has_external_endpoints {
                rules.push(Rule::new(vec![Stmt::Goto(external_policy_chain.clone())]));
            }
            self.chain(external_chain, rules);
        }

        if uses_firewall_chain {
            let mut sources = source_ranges;
            // A load balancer address held by the node itself makes the node's own
            // requests arrive from that address.
            let allow_from_node = self
                .dataplane
                .node_ip
                .is_some_and(|node_ip| sources.iter().any(|net| net.contains(node_ip)));
            if allow_from_node {
                sources.extend(load_balancer_ips.iter().copied().map(Cidr::host));
            }
            self.chain(
                firewall_chain,
                vec![Rule::new(vec![Stmt::SaddrNotIn(sources), Stmt::Drop])],
            );
        }

        if let Some(timeout_seconds) = affinity {
            // Affinity is per client address and service port, whichever service address
            // the client used.
            for endpoint in &categorized.reachable {
                let set = names.endpoint("affinity", endpoint.addr);
                self.plan
                    .ruleset
                    .sets
                    .insert(set.clone(), Set::new(SetKind::Affinity { timeout_seconds }));
                self.chain(
                    names.endpoint("endpoint", endpoint.addr),
                    vec![
                        Rule::new(vec![Stmt::UpdateAffinity(set)]),
                        Rule::new(vec![Stmt::L4Proto(protocol), Stmt::Dnat(endpoint.addr)]),
                    ],
                );
            }
        }
        if uses_cluster_chain {
            let rules = endpoint_rules(names, protocol, affinity.is_some(), &categorized.cluster);
            self.chain(cluster_chain, rules);
        }
        if uses_local_chain {
            let rules = endpoint_rules(names, protocol, affinity.is_some(), &categorized.local);
            self.chain(local_chain, rules);
        }

        if protocol != Protocol::Tcp {
            let frontends = &mut self.plan.frontends;
            let (addresses, node_ports) = if protocol == Protocol::Sctp {
                (
                    &mut frontends.sctp_addresses,
                    &mut frontends.sctp_node_ports,
                )
            } else {
                (&mut frontends.addresses, &mut frontends.node_ports)
            };
            let serving: BTreeSet<SocketAddr> = all_endpoints
                .iter()
                .filter(|endpoint| endpoint.serving)
                .map(|endpoint| endpoint.addr)
                .collect();
            for ip in [cluster_ip].iter().chain(&load_balancer_ips) {
                addresses.insert(SocketAddr::new(*ip, port.port), serving.clone());
            }
            if node_port != 0 {
                node_ports.insert(node_port, serving);
            }
        }
    }
}

/// The table `dataplane.family` should have for `state`.
#[must_use]
pub fn plan(dataplane: &Dataplane, state: &State) -> Plan {
    plan_by(add_service, dataplane, state)
}

/// Adds what one service needs to the table being planned.
type AddService = fn(&mut Builder<'_>, &ServiceName, &Service, &[&Slice]);

/// As [`plan`], with each service added by `add`. A service that panics it is left out as
/// if there were none of its name, and the others are planned afresh: it may have left
/// half of its rules behind.
fn plan_by(add: AddService, dataplane: &Dataplane, state: &State) -> Plan {
    let mut state = Cow::Borrowed(state);
    loop {
        let (name, error) = match try_plan(add, dataplane, &state) {
            Ok(plan) => return plan,
            Err(broken) => broken,
        };
        let (namespace, service) = (&*name.namespace, &*name.name);
        tracing::error!(namespace, service, %error, "the service is not programmed");
        state.to_mut().services.remove(&name);
    }
}

fn try_plan(
    add: AddService,
    dataplane: &Dataplane,
    state: &State,
) -> Result<Plan, (ServiceName, Panicked)> {
    let family = dataplane.family;
    let local = state
        .node
        .pod_cidrs
        .iter()
        .copied()
        .find(|net| net.family() == family);
    let (owners, rejected) = owners(family, state);
    let mut builder = Builder {
        dataplane,
        owners,
        local,
        zone: &state.node.zone,
        plan: Plan {
            ruleset: skeleton(dataplane, state, local),
            frontends: Frontends::default(),
            health_checks: BTreeMap::new(),
            no_local_endpoints_internal: 0,
            no_local_endpoints_external: 0,
            service_ports: 0,
            endpoints: 0,
            rejected,
        },
    };

    let mut slices: BTreeMap<ServiceName, Vec<&Slice>> = BTreeMap::new();
    for (name, slice) in &state.slices {
        if slice.family == family {
            slices
                .entry(ServiceName::new(&name.namespace, &slice.service))
                .or_default()
                .push(slice);
        }
    }

    for (name, service) in &state.services {
        let slices = slices.get(name).map(Vec::as_slice).unwrap_or_default();
        let adding = AssertUnwindSafe(|| add(&mut builder, name, service, slices));
        catch_unwind(adding).map_err(|panic| (name.clone(), Panicked::from(panic)))?;
    }
    Ok(builder.plan)
}

fn add_service(
    builder: &mut Builder<'_>,
    name: &ServiceName,
    service: &Service,
    slices: &[&Slice],
) {
    let Some(cluster_ip) = service.cluster_ip(builder.dataplane.family) else {
        return;
    };
    let health_check_port = builder.unless_own(name, service.health_check_node_port);
    if health_check_port != 0 {
        let local_ready: BTreeSet<IpAddr> = slices
            .iter()
            .flat_map(|slice| slice.endpoints.iter())
            .filter(|endpoint| endpoint.ready && endpoint.local)
            .map(|endpoint| endpoint.ip)
            .collect();
        builder.plan.health_checks.insert(
            name.clone(),
            HealthCheck {
                port: health_check_port,
                local_endpoints: local_ready.len(),
            },
        );
    }
    for port in &service.ports {
        let Some(names) = PortNames::new(name, port) else {
            tracing::warn!(
                namespace = &*name.namespace,
                service = &*name.name,
                port = &*port.name,
                "service port has a name the dataplane cannot carry; not programmed"
            );
            continue;
        };
        let endpoints = endpoints::of_port(slices, &port.name, port.protocol);
        builder.plan.service_ports += 1;
        builder.plan.endpoints += endpoints.len();
        builder.service_port(name, &names, service, port, cluster_ip, &endpoints);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tests::{Fixture, endpoint, service, slice, tcp};

    fn breaking(
        builder: &mut Builder<'_>,
        name: &ServiceName,
        service: &Service,
        slices: &[&Slice],
    ) {
        add_service(builder, name, service, slices);
        assert!(!name.name.starts_with("broken"), "it breaks its planning");
    }

    #[test]
    fn a_service_that_panics_its_planning_is_left_out_whole_and_alone() {
        let mut fixture = Fixture::new();
        let mut expected = None;
        for (name, ip) in [
            ("a", "172.30.0.1"),
            ("z", "172.30.0.4"),
            ("broken-1", "172.30.0.2"),
            ("broken-2", "172.30.0.3"),
        ] {
            if name == "broken-1" {
                expected = Some(plan(&fixture.dataplane, &fixture.state));
            }
            let spec = json!({"type": "ClusterIP", "clusterIP": ip, "ports": [tcp("p", 80, 0)]});
            let endpoints = json!([endpoint("10.180.0.1", "other")]);
            let state = &mut fixture.state;
            assert!(state.apply_service(&service("ns", name, spec, &[])));
            assert!(state.apply_slice(&slice("ns", name, "p", 80, endpoints)));
        }
        let planned = plan_by(breaking, &fixture.dataplane, &fixture.state);
        let expected = expected.unwrap();
        assert_eq!(planned.service_ports, 2);
        assert_eq!(planned.endpoints, 2);
        assert_eq!(planned.ruleset, expected.ruleset);
    }
}
