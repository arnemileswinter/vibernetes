//! What the kernel is to hold for the policies of a cluster, as values: address sets,
//! one chain of allow rules per policy and direction, and the elements of the sets.
//!
//! The split is what keeps updates small. Policies alone decide the [`Structure`]; pods and
//! namespaces only decide which addresses are in which set.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use v8s_api::selector::Selector;

use super::super::cidr::{self, Cidr, Family};
use super::super::hostport::Protocol;
use super::cluster::{Cluster, Key, PodView};
use super::spec::{Labels, Peer, Policy, PortRef, Rule};
use super::{Steps, TASK};
use crate::supervision::caught;

/// The set of this node's pods that at least one policy applies to for traffic they
/// receive, and the same for traffic they send.
pub(crate) const ISOLATED_INGRESS: usize = 0;
pub(crate) const ISOLATED_EGRESS: usize = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetKind {
    Addresses,
    /// Address and port of the pods that have a container port of one name and protocol.
    Ports(Protocol),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Element {
    Address(IpAddr),
    Port(IpAddr, u16),
}

impl Element {
    fn address(&self) -> IpAddr {
        match self {
            Self::Address(ip) | Self::Port(ip, _) => *ip,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PeerMatch {
    Any,
    /// The other end's address is in this set.
    Set(usize),
    /// The other end's address is in one of these ranges; sorted, apart, ends included.
    Ranges(Vec<(IpAddr, IpAddr)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortMatch {
    Any,
    /// Destination port ranges of one protocol; sorted, apart, ends included.
    Numbered(Protocol, Vec<(u16, u16)>),
    /// Destination address and port are in this set, with the set's protocol.
    Named(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Allow {
    pub peer: PeerMatch,
    pub ports: PortMatch,
}

/// One policy in one direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chain {
    /// The set of this node's pods the policy applies to.
    pub subjects: usize,
    pub allows: Vec<Allow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Structure {
    pub families: Vec<Family>,
    pub sets: Vec<SetKind>,
    pub ingress: Vec<Chain>,
    pub egress: Vec<Chain>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Ruleset {
    pub structure: Structure,
    /// By set.
    pub elements: Vec<BTreeSet<Element>>,
}

/// How the kernel gets from one ruleset to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Change {
    Nothing,
    /// Everything is replaced.
    Structure,
    /// By set: the elements to take out and to put in.
    Elements(Vec<(usize, Vec<Element>, Vec<Element>)>),
}

impl Ruleset {
    pub(crate) fn change_from(&self, loaded: Option<&Self>) -> Change {
        let Some(loaded) = loaded.filter(|loaded| loaded.structure == self.structure) else {
            return Change::Structure;
        };
        let changes: Vec<_> = self
            .elements
            .iter()
            .zip(&loaded.elements)
            .enumerate()
            .filter(|(_, (new, old))| new != old)
            .map(|(set, (new, old))| {
                (
                    set,
                    old.difference(new).cloned().collect(),
                    new.difference(old).cloned().collect(),
                )
            })
            .collect();
        if changes.is_empty() {
            Change::Nothing
        } else {
            Change::Elements(changes)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    Namespace(Box<str>),
    /// Namespaces by the key of a selector.
    Selected(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SetDef {
    Isolated,
    Pods {
        scope: Scope,
        /// The key of a selector; `None` for every pod.
        pods: Option<String>,
        local_only: bool,
    },
    NamedPort(String, Protocol),
}

#[derive(Default)]
struct Builder {
    defs: Vec<SetDef>,
    index: BTreeMap<SetDef, usize>,
    selectors: BTreeMap<String, Selector>,
    steps: Steps,
}

impl Builder {
    fn set(&mut self, def: SetDef) -> usize {
        if let Some(index) = self.index.get(&def) {
            return *index;
        }
        self.defs.push(def.clone());
        self.index.insert(def, self.defs.len() - 1);
        self.defs.len() - 1
    }

    fn selector(&mut self, labels: &Labels) -> String {
        self.selectors
            .entry(labels.key.clone())
            .or_insert_with(|| labels.selector.clone());
        labels.key.clone()
    }

    fn peers(&mut self, namespace: &str, peers: Option<&[Peer]>) -> Vec<PeerMatch> {
        let Some(peers) = peers else {
            return vec![PeerMatch::Any];
        };
        let mut matches = Vec::new();
        let mut ranges = Vec::new();
        for peer in peers {
            match peer {
                Peer::Pods { namespaces, pods } => {
                    let scope = match namespaces {
                        Some(labels) => Scope::Selected(self.selector(labels)),
                        None => Scope::Namespace(namespace.into()),
                    };
                    let pods = pods.as_ref().map(|labels| self.selector(labels));
                    let set = PeerMatch::Set(self.set(SetDef::Pods {
                        scope,
                        pods,
                        local_only: false,
                    }));
                    if !matches.contains(&set) {
                        matches.push(set);
                    }
                }
                Peer::Block { cidr, except } => ranges.extend((self.steps.ranges)(cidr, except)),
                Peer::Nobody => {}
            }
        }
        let ranges = merged(ranges);
        if !ranges.is_empty() {
            matches.push(PeerMatch::Ranges(ranges));
        }
        matches
    }

    fn ports(&mut self, ports: Option<&[super::spec::Port]>) -> Vec<PortMatch> {
        let Some(ports) = ports else {
            return vec![PortMatch::Any];
        };
        let mut matches = Vec::new();
        for protocol in [Protocol::Tcp, Protocol::Udp, Protocol::Sctp] {
            let ranges: Vec<(u16, u16)> = ports
                .iter()
                .filter(|port| port.protocol == protocol)
                .filter_map(|port| match port.port {
                    PortRef::All => Some((0, u16::MAX)),
                    PortRef::Range(first, last) => Some((first, last)),
                    PortRef::Named(_) | PortRef::Nothing => None,
                })
                .collect();
            let ranges = merged(ranges);
            if !ranges.is_empty() {
                matches.push(PortMatch::Numbered(protocol, ranges));
            }
        }
        for port in ports {
            if let PortRef::Named(name) = &port.port {
                let named =
                    PortMatch::Named(self.set(SetDef::NamedPort(name.clone(), port.protocol)));
                if !matches.contains(&named) {
                    matches.push(named);
                }
            }
        }
        matches
    }

    fn chain(&mut self, namespace: &str, policy: &Policy, rules: &[Rule]) -> Chain {
        let pods = Some(self.selector(&policy.subject));
        let subjects = self.set(SetDef::Pods {
            scope: Scope::Namespace(namespace.into()),
            pods,
            local_only: true,
        });
        let mut allows = Vec::new();
        for rule in rules {
            let ports = self.ports(rule.ports.as_deref());
            for peer in self.peers(namespace, rule.peers.as_deref()) {
                for ports in &ports {
                    let allow = Allow {
                        peer: peer.clone(),
                        ports: ports.clone(),
                    };
                    if !allows.contains(&allow) {
                        allows.push(allow);
                    }
                }
            }
        }
        Chain { subjects, allows }
    }

    fn has(&self, def: &SetDef, pod: &PodView<'_>, cluster: &Cluster) -> bool {
        let SetDef::Pods {
            scope,
            pods,
            local_only,
        } = def
        else {
            return false;
        };
        if *local_only && !pod.local {
            return false;
        }
        let selects = |key: &String, labels| {
            self.selectors
                .get(key)
                .is_some_and(|selector| (self.steps.selects)(selector, labels))
        };
        let in_scope = match scope {
            Scope::Namespace(namespace) => **namespace == *pod.namespace,
            Scope::Selected(key) => cluster
                .namespaces
                .get(pod.namespace)
                .is_some_and(|labels| selects(key, labels)),
        };
        in_scope && pods.as_ref().is_none_or(|key| selects(key, pod.labels))
    }

    /// What the pod adds to the set.
    fn elements(
        &self,
        def: &SetDef,
        pod: &PodView<'_>,
        cluster: &Cluster,
        families: &[Family],
    ) -> BTreeSet<Element> {
        let ips = addresses(pod, families);
        match def {
            SetDef::Pods { .. } if self.has(def, pod, cluster) => {
                ips.map(|ip| Element::Address(*ip)).collect()
            }
            SetDef::Isolated | SetDef::Pods { .. } => BTreeSet::new(),
            SetDef::NamedPort(name, protocol) => pod
                .ports
                .iter()
                .filter(|port| *port.name == **name && port.protocol == *protocol)
                .flat_map(|port| ips.clone().map(move |ip| Element::Port(*ip, port.port)))
                .collect(),
        }
    }
}

fn addresses<'a>(
    pod: &'a PodView<'_>,
    families: &'a [Family],
) -> impl Iterator<Item = &'a IpAddr> + Clone {
    pod.ips
        .iter()
        .filter(move |ip| families.contains(&Family::of(ip)))
}

trait Step: Copy + Ord {
    /// The value after this one, unless it is the last.
    fn next(self) -> Option<Self>;
}

impl Step for u16 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl Step for u128 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl Step for IpAddr {
    fn next(self) -> Option<Self> {
        match self {
            Self::V4(v4) => u32::from(v4).checked_add(1).map(|n| Self::V4(n.into())),
            Self::V6(v6) => u128::from(v6).checked_add(1).map(|n| Self::V6(n.into())),
        }
    }
}

/// The same values as sorted ranges that neither overlap nor touch.
fn merged<T: Step>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match out.last_mut() {
            // The last value of one address family is followed by nothing, not by the
            // first of the other.
            Some(open) if first <= open.1.next().unwrap_or(open.1) => {
                open.1 = open.1.max(last);
            }
            _ => out.push((first, last)),
        }
    }
    out
}

/// The addresses of a block without its exceptions.
pub(crate) fn block_ranges(cidr: &Cidr, except: &[Cidr]) -> Vec<(IpAddr, IpAddr)> {
    let family = cidr.family();
    let holes = merged(
        except
            .iter()
            .filter(|hole| hole.family() == family)
            .map(Cidr::bounds)
            .collect(),
    );
    let (mut first, last) = cidr.bounds();
    let address = |bits| cidr::address(family, bits);
    let mut ranges = Vec::new();
    for (hole_first, hole_last) in holes {
        if hole_last < first || hole_first > last {
            continue;
        }
        if hole_first > first {
            ranges.push((address(first), address(hole_first - 1)));
        }
        match hole_last.next().filter(|next| *next <= last) {
            Some(next) => first = next,
            None => return ranges,
        }
    }
    ranges.push((address(first), address(last)));
    ranges
}

pub(crate) struct Compiled {
    pub ruleset: Ruleset,
    /// The policies that panicked, for which every pod of their namespace is isolated.
    pub panicked: BTreeSet<Key>,
}

/// The ruleset for the cluster as this node knows it. Where it cannot be told whom a policy
/// applies to or what it allows, because that panics, this node's pods of its namespace are
/// all isolated in both directions; the other policies of the namespace still allow what
/// they allow. A pod that panics as somebody's peer is not let in.
pub(crate) fn compile(cluster: &Cluster, families: &[Family], steps: Steps) -> Compiled {
    // The two sets of isolated pods come first; see `ISOLATED_INGRESS`.
    let mut builder = Builder {
        defs: vec![SetDef::Isolated, SetDef::Isolated],
        steps,
        ..Builder::default()
    };
    let mut ingress = Vec::new();
    let mut egress = Vec::new();
    let mut panicked = BTreeSet::new();
    let mut subjects = Vec::new();
    for (key, policy) in &cluster.policies {
        let (namespace, name) = key;
        let chains = caught(TASK, &format!("{namespace}/{name}"), || {
            let mut chain = |rules: &[Rule]| builder.chain(namespace, policy, rules);
            let ingress = policy.ingress.as_deref().map(&mut chain);
            (ingress, policy.egress.as_deref().map(chain))
        });
        let Some((into, out)) = chains else {
            panicked.insert(key.clone());
            continue;
        };
        subjects.extend(into.iter().chain(&out).map(|chain| (chain.subjects, key)));
        ingress.extend(into);
        egress.extend(out);
    }

    let mut elements = vec![BTreeSet::new(); builder.defs.len()];
    let pods = cluster.pod_views();
    // Addresses that several pods of other nodes have by their statuses: which of them has
    // it only their node knows, so it is in a set when all of them belong there.
    let mut claims: BTreeMap<IpAddr, usize> = BTreeMap::new();
    for ip in pods.iter().flat_map(|pod| &pod.ips) {
        *claims.entry(*ip).or_default() += 1;
    }
    claims.retain(|_, pods| *pods > 1);
    let mut contested: BTreeMap<(usize, Element), usize> = BTreeMap::new();
    for pod in &pods {
        for (set, def) in builder.defs.iter().enumerate() {
            let found = caught(TASK, pod.namespace, || {
                builder.elements(def, pod, cluster, families)
            });
            if let Some(found) = found {
                for element in found {
                    if claims.contains_key(&element.address()) {
                        *contested.entry((set, element)).or_default() += 1;
                    } else {
                        elements[set].insert(element);
                    }
                }
                continue;
            }
            let concerned = subjects.iter().filter(|(subjects, _)| *subjects == set);
            panicked.extend(concerned.map(|(_, policy)| (*policy).clone()));
        }
    }
    for ((set, element), pods) in contested {
        if claims.get(&element.address()) == Some(&pods) {
            elements[set].insert(element);
        }
    }
    for (isolated, chains) in [(ISOLATED_INGRESS, &ingress), (ISOLATED_EGRESS, &egress)] {
        let all: BTreeSet<Element> = chains
            .iter()
            .flat_map(|chain| elements[chain.subjects].iter().cloned())
            .collect();
        elements[isolated] = all;
    }
    let closed: BTreeSet<&str> = panicked.iter().map(|(namespace, _)| &**namespace).collect();
    for pod in &pods {
        if pod.local && closed.contains(pod.namespace) {
            for isolated in [ISOLATED_INGRESS, ISOLATED_EGRESS] {
                let ips = addresses(pod, families);
                elements[isolated].extend(ips.map(|ip| Element::Address(*ip)));
            }
        }
    }

    let sets = builder
        .defs
        .iter()
        .map(|def| match def {
            SetDef::NamedPort(_, protocol) => SetKind::Ports(*protocol),
            SetDef::Isolated | SetDef::Pods { .. } => SetKind::Addresses,
        })
        .collect();
    let structure = Structure {
        families: families.to_vec(),
        sets,
        ingress,
        egress,
    };
    Compiled {
        ruleset: Ruleset {
            structure,
            elements,
        },
        panicked,
    }
}
