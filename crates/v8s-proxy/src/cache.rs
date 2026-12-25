//! What the proxy remembers of Services, EndpointSlices, its Node and the ServiceCIDRs: the
//! fields the dataplane is computed from and nothing else. The cache holds one record per
//! object the API serves, so the API's own limits bound it.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use serde::Deserialize;
use v8s_api::client::Object;
use v8s_api::contain::Panicked;

use crate::ruleset::{Cidr, Family, Protocol};

pub const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";
const ZONE_LABEL: &str = "topology.kubernetes.io/zone";
/// The taint a cluster autoscaler puts on a node it is about to remove.
const TO_BE_DELETED_TAINT: &str = "ToBeDeletedByClusterAutoscaler";
const DEFAULT_AFFINITY_TIMEOUT: u32 = 10800;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServiceName {
    pub namespace: Box<str>,
    pub name: Box<str>,
}

impl ServiceName {
    #[must_use]
    pub fn new(namespace: &str, name: &str) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePort {
    pub name: Box<str>,
    pub protocol: Protocol,
    pub port: u16,
    /// Zero when the port has none.
    pub node_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// At most one per family.
    pub cluster_ips: Box<[IpAddr]>,
    pub ports: Box<[ServicePort]>,
    /// Load balancer ingress addresses that the node itself must answer for.
    pub load_balancer_ips: Box<[IpAddr]>,
    pub source_ranges: Box<[Cidr]>,
    /// Seconds a client sticks to its endpoint; `None` without session affinity.
    pub affinity_timeout: Option<u32>,
    pub external_policy_local: bool,
    pub internal_policy_local: bool,
    /// Zero unless the service needs a health check responder.
    pub health_check_node_port: u16,
    /// Seconds since the epoch; the older of two services keeps a contested address.
    pub created: i64,
}

impl Service {
    #[must_use]
    pub fn cluster_ip(&self, family: Family) -> Option<IpAddr> {
        self.cluster_ips
            .iter()
            .copied()
            .find(|ip| Family::of(ip) == family)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlicePort {
    pub name: Box<str>,
    pub protocol: Protocol,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub ready: bool,
    pub serving: bool,
    pub terminating: bool,
    /// Runs on this node.
    pub local: bool,
    pub has_node_hints: bool,
    pub hinted_for_this_node: bool,
    pub zone_hints: Box<[Box<str>]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slice {
    pub service: Box<str>,
    pub family: Family,
    pub ports: Box<[SlicePort]>,
    pub endpoints: Box<[Endpoint]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Node {
    pub pod_cidrs: Box<[Cidr]>,
    pub zone: Box<str>,
    /// `InternalIP` and `ExternalIP` of the node's status.
    pub addresses: Box<[IpAddr]>,
}

#[derive(Debug, Clone, Default)]
pub struct State {
    pub services: BTreeMap<ServiceName, Service>,
    /// Keyed by the slice's own namespace and name.
    pub slices: BTreeMap<ServiceName, Slice>,
    pub node: Node,
    /// This node exists and is not about to go away.
    pub node_eligible: bool,
    /// Every node of the cluster by name, this one included.
    pub nodes: BTreeMap<Box<str>, Node>,
    pub service_cidrs: BTreeMap<Box<str>, Box<[Cidr]>>,
    node_name: Box<str>,
    families: Box<[Family]>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawService<'a> {
    #[serde(borrow)]
    spec: Option<RawServiceSpec<'a>>,
    #[serde(borrow)]
    status: Option<RawServiceStatus<'a>>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RawServiceSpec<'a> {
    #[serde(borrow, rename = "type")]
    service_type: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "clusterIP")]
    cluster_ip: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "clusterIPs")]
    cluster_ips: Option<Vec<Cow<'a, str>>>,
    #[serde(borrow)]
    ip_families: Option<Vec<Cow<'a, str>>>,
    #[serde(borrow)]
    ports: Option<Vec<RawPort<'a>>>,
    #[serde(borrow)]
    load_balancer_source_ranges: Option<Vec<Cow<'a, str>>>,
    #[serde(borrow)]
    session_affinity: Option<Cow<'a, str>>,
    session_affinity_config: Option<RawAffinityConfig>,
    #[serde(borrow)]
    external_traffic_policy: Option<Cow<'a, str>>,
    #[serde(borrow)]
    internal_traffic_policy: Option<Cow<'a, str>>,
    health_check_node_port: Option<i64>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RawPort<'a> {
    #[serde(borrow)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow)]
    protocol: Option<Cow<'a, str>>,
    port: Option<i64>,
    node_port: Option<i64>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawAffinityConfig {
    #[serde(rename = "clientIP")]
    client_ip: Option<RawClientIp>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RawClientIp {
    timeout_seconds: Option<u32>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RawServiceStatus<'a> {
    #[serde(borrow)]
    load_balancer: Option<RawLoadBalancer<'a>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawLoadBalancer<'a> {
    #[serde(borrow)]
    ingress: Option<Vec<RawIngress<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RawIngress<'a> {
    #[serde(borrow)]
    ip: Option<Cow<'a, str>>,
    #[serde(borrow)]
    ip_mode: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RawSlice<'a> {
    #[serde(borrow)]
    address_type: Option<Cow<'a, str>>,
    #[serde(borrow)]
    endpoints: Option<Vec<RawEndpoint<'a>>>,
    #[serde(borrow)]
    ports: Option<Vec<RawPort<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RawEndpoint<'a> {
    #[serde(borrow)]
    addresses: Option<Vec<Cow<'a, str>>>,
    conditions: Option<RawConditions>,
    #[serde(borrow)]
    node_name: Option<Cow<'a, str>>,
    #[serde(borrow)]
    hints: Option<RawHints<'a>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawConditions {
    ready: Option<bool>,
    serving: Option<bool>,
    terminating: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct RawHints<'a> {
    #[serde(borrow)]
    for_zones: Option<Vec<RawHint<'a>>>,
    #[serde(borrow)]
    for_nodes: Option<Vec<RawHint<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawHint<'a> {
    #[serde(borrow)]
    name: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawNode<'a> {
    #[serde(borrow)]
    spec: Option<RawNodeSpec<'a>>,
    #[serde(borrow)]
    status: Option<RawNodeStatus<'a>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawNodeStatus<'a> {
    #[serde(borrow)]
    addresses: Option<Vec<RawNodeAddress<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawNodeAddress<'a> {
    #[serde(borrow, rename = "type")]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow)]
    address: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawNodeSpec<'a> {
    #[serde(borrow, rename = "podCIDR")]
    pod_cidr: Option<Cow<'a, str>>,
    #[serde(borrow, rename = "podCIDRs")]
    pod_cidrs: Option<Vec<Cow<'a, str>>>,
    #[serde(borrow)]
    taints: Option<Vec<RawTaint<'a>>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawTaint<'a> {
    #[serde(borrow)]
    key: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawServiceCidr<'a> {
    #[serde(borrow)]
    spec: Option<RawServiceCidrSpec<'a>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawServiceCidrSpec<'a> {
    #[serde(borrow)]
    cidrs: Option<Vec<Cow<'a, str>>>,
}

fn port_number(n: Option<i64>) -> u16 {
    n.and_then(|n| u16::try_from(n).ok()).unwrap_or(0)
}

fn cidrs(strings: Option<Vec<Cow<'_, str>>>) -> Box<[Cidr]> {
    strings
        .unwrap_or_default()
        .iter()
        .filter_map(|s| Cidr::parse(s))
        .collect()
}

/// The service's cluster address of each family: by position when the families are
/// declared, by the address's own family otherwise.
fn cluster_ips(spec: &RawServiceSpec<'_>) -> Box<[IpAddr]> {
    let parse = |s: &Cow<'_, str>| s.parse::<IpAddr>().ok();
    let mut out: Vec<IpAddr> = Vec::new();
    let families = spec.ip_families.as_deref().unwrap_or_default();
    if families.is_empty() {
        out.extend(spec.cluster_ip.as_ref().and_then(parse));
    } else {
        let addresses = spec.cluster_ips.as_deref().unwrap_or_default();
        for (family, address) in families.iter().zip(addresses) {
            let family = match &**family {
                "IPv4" => Family::V4,
                "IPv6" => Family::V6,
                _ => continue,
            };
            if let Some(ip) = parse(address)
                && Family::of(&ip) == family
                && !out.iter().any(|other| Family::of(other) == family)
            {
                out.push(ip);
            }
        }
    }
    out.into()
}

/// What `read` makes of `object`. One that panics it is as good as undecodable, and the
/// others are read.
fn readable<T>(object: &Object, read: impl FnOnce() -> Option<T>) -> Option<T> {
    catch_unwind(AssertUnwindSafe(read)).unwrap_or_else(|panic| {
        let error = Panicked::from(panic);
        let (kind, namespace) = (&*object.meta.kind, &*object.meta.namespace);
        tracing::error!(kind, namespace, name = &*object.meta.name, %error, "not readable");
        None
    })
}

/// `None` for services without a dataplane: headless, ExternalName, or undecodable.
fn service(object: &Object) -> Option<Service> {
    let raw: RawService<'_> = serde_json::from_slice(&object.bytes).ok()?;
    let spec = raw.spec?;
    let service_type = spec.service_type.as_deref().unwrap_or("ClusterIP");
    let cluster_ip = spec.cluster_ip.as_deref().unwrap_or_default();
    if service_type == "ExternalName" || cluster_ip.is_empty() || cluster_ip == "None" {
        return None;
    }
    let cluster_ips = cluster_ips(&spec);
    if cluster_ips.is_empty() {
        return None;
    }
    let ports = spec
        .ports
        .unwrap_or_default()
        .iter()
        .filter_map(|port| {
            Some(ServicePort {
                name: port.name.as_deref().unwrap_or_default().into(),
                protocol: Protocol::from_api(port.protocol.as_deref())?,
                port: Some(port_number(port.port)).filter(|p| *p != 0)?,
                node_port: port_number(port.node_port),
            })
        })
        .collect();
    let externally_accessible = matches!(service_type, "LoadBalancer" | "NodePort");
    let external_policy_local =
        externally_accessible && spec.external_traffic_policy.as_deref() == Some("Local");
    let load_balancer_ips = raw
        .status
        .and_then(|status| status.load_balancer)
        .and_then(|lb| lb.ingress)
        .unwrap_or_default()
        .iter()
        .filter(|ingress| matches!(ingress.ip_mode.as_deref(), None | Some("VIP")))
        .filter_map(|ingress| ingress.ip.as_deref()?.parse().ok())
        .collect();
    let needs_health_check = service_type == "LoadBalancer" && external_policy_local;
    Some(Service {
        cluster_ips,
        ports,
        load_balancer_ips,
        source_ranges: cidrs(spec.load_balancer_source_ranges),
        affinity_timeout: (spec.session_affinity.as_deref() == Some("ClientIP")).then(|| {
            spec.session_affinity_config
                .and_then(|config| config.client_ip)
                .and_then(|client_ip| client_ip.timeout_seconds)
                .unwrap_or(DEFAULT_AFFINITY_TIMEOUT)
        }),
        external_policy_local,
        internal_policy_local: spec.internal_traffic_policy.as_deref() == Some("Local"),
        health_check_node_port: if needs_health_check {
            port_number(spec.health_check_node_port)
        } else {
            0
        },
        created: object
            .meta
            .creation_timestamp
            .map_or(i64::MAX, v8s_api::time::Time::unix),
    })
}

/// `None` for slices that carry no IP endpoints of a service.
fn slice(
    object: &Object,
    node_name: &str,
    family_enabled: impl Fn(Family) -> bool,
) -> Option<Slice> {
    let service = object.meta.labels.get(SERVICE_NAME_LABEL)?;
    if service.is_empty() {
        return None;
    }
    let raw: RawSlice<'_> = serde_json::from_slice(&object.bytes).ok()?;
    let family = match raw.address_type.as_deref()? {
        "IPv4" => Family::V4,
        "IPv6" => Family::V6,
        _ => return None,
    };
    if !family_enabled(family) {
        return None;
    }
    let ports = raw
        .ports
        .unwrap_or_default()
        .iter()
        .filter_map(|port| {
            Some(SlicePort {
                name: port.name.as_deref()?.into(),
                protocol: Protocol::from_api(port.protocol.as_deref())?,
                port: Some(port_number(port.port)).filter(|p| *p != 0)?,
            })
        })
        .collect();
    let endpoints = raw
        .endpoints
        .unwrap_or_default()
        .iter()
        .filter_map(|endpoint| {
            let ip: IpAddr = endpoint.addresses.as_ref()?.first()?.parse().ok()?;
            if Family::of(&ip) != family {
                return None;
            }
            let conditions = endpoint.conditions.as_ref();
            let hint_names = |hints: &Option<Vec<RawHint<'_>>>| -> Vec<Box<str>> {
                hints
                    .iter()
                    .flatten()
                    .filter_map(|hint| Some(hint.name.as_deref()?.into()))
                    .collect()
            };
            let node_hints = endpoint
                .hints
                .as_ref()
                .map(|hints| hint_names(&hints.for_nodes))
                .unwrap_or_default();
            Some(Endpoint {
                ip,
                ready: conditions.and_then(|c| c.ready).unwrap_or(true),
                serving: conditions.and_then(|c| c.serving).unwrap_or(true),
                terminating: conditions.and_then(|c| c.terminating).unwrap_or(false),
                local: !node_name.is_empty() && endpoint.node_name.as_deref() == Some(node_name),
                has_node_hints: !node_hints.is_empty(),
                hinted_for_this_node: node_hints.iter().any(|node| **node == *node_name),
                zone_hints: endpoint
                    .hints
                    .as_ref()
                    .map(|hints| hint_names(&hints.for_zones))
                    .unwrap_or_default()
                    .into(),
            })
        })
        .collect();
    Some(Slice {
        service: service.into(),
        family,
        ports,
        endpoints,
    })
}

fn object_name(object: &Object) -> ServiceName {
    ServiceName::new(&object.meta.namespace, &object.meta.name)
}

/// Replaces `map` with `items`, reporting whether anything differs.
fn replace<K: Ord, V: PartialEq>(map: &mut BTreeMap<K, V>, items: BTreeMap<K, V>) -> bool {
    let changed = *map != items;
    *map = items;
    changed
}

fn upsert<K: Ord, V: PartialEq>(map: &mut BTreeMap<K, V>, key: K, value: Option<V>) -> bool {
    match value {
        Some(value) if map.get(&key) == Some(&value) => false,
        Some(value) => {
            map.insert(key, value);
            true
        }
        None => map.remove(&key).is_some(),
    }
}

fn node(object: &Object) -> Node {
    readable(object, || Some(decoded_node(object))).unwrap_or_default()
}

fn decoded_node(object: &Object) -> Node {
    let raw: RawNode<'_> = serde_json::from_slice(&object.bytes).unwrap_or_default();
    let spec = raw.spec.unwrap_or_default();
    let mut pod_cidrs = cidrs(spec.pod_cidrs);
    if pod_cidrs.is_empty() {
        pod_cidrs = cidrs(spec.pod_cidr.map(|cidr| vec![cidr]));
    }
    let addresses = raw
        .status
        .and_then(|status| status.addresses)
        .unwrap_or_default()
        .iter()
        .filter(|address| matches!(address.kind.as_deref(), Some("InternalIP" | "ExternalIP")))
        .filter_map(|address| address.address.as_deref()?.parse().ok())
        .collect();
    Node {
        pod_cidrs,
        addresses,
        zone: object
            .meta
            .labels
            .get(ZONE_LABEL)
            .unwrap_or_default()
            .into(),
    }
}

/// Whether a load balancer may send the node new connections.
fn eligible(object: &Object) -> bool {
    let Ok(raw) = serde_json::from_slice::<RawNode<'_>>(&object.bytes) else {
        return false;
    };
    let taints = raw.spec.and_then(|spec| spec.taints).unwrap_or_default();
    object.meta.deletion_timestamp.is_none()
        && !taints
            .iter()
            .any(|taint| taint.key.as_deref() == Some(TO_BE_DELETED_TAINT))
}

fn service_cidr(object: &Object) -> Box<[Cidr]> {
    let raw: RawServiceCidr<'_> = serde_json::from_slice(&object.bytes).unwrap_or_default();
    cidrs(raw.spec.and_then(|spec| spec.cidrs))
}

/// Every method reports whether the state changed, so that events which do not concern the
/// dataplane cost no sync.
impl State {
    #[must_use]
    pub fn new(node_name: &str, families: &[Family]) -> Self {
        Self {
            node_name: node_name.into(),
            families: families.into(),
            ..Self::default()
        }
    }

    fn slice(&self, object: &Object) -> Option<Slice> {
        let served = |family| self.families.contains(&family);
        readable(object, || slice(object, &self.node_name, served))
    }

    pub fn replace_services(&mut self, objects: &[Object]) -> bool {
        let items = objects
            .iter()
            .filter_map(|object| Some((object_name(object), readable(object, || service(object))?)))
            .collect();
        replace(&mut self.services, items)
    }

    pub fn apply_service(&mut self, object: &Object) -> bool {
        let service = readable(object, || service(object));
        upsert(&mut self.services, object_name(object), service)
    }

    pub fn delete_service(&mut self, object: &Object) -> bool {
        self.services.remove(&object_name(object)).is_some()
    }

    pub fn replace_slices(&mut self, objects: &[Object]) -> bool {
        let items = objects
            .iter()
            .filter_map(|object| Some((object_name(object), self.slice(object)?)))
            .collect();
        replace(&mut self.slices, items)
    }

    /// Whether `object` says something other about its slice than what is known.
    pub fn is_new_slice(&self, object: &Object) -> bool {
        self.slices.get(&object_name(object)) != self.slice(object).as_ref()
    }

    pub fn apply_slice(&mut self, object: &Object) -> bool {
        let slice = self.slice(object);
        upsert(&mut self.slices, object_name(object), slice)
    }

    pub fn delete_slice(&mut self, object: &Object) -> bool {
        self.slices.remove(&object_name(object)).is_some()
    }

    /// The watch selects this node alone, so the first object, if any, is it.
    pub fn replace_nodes(&mut self, objects: &[Object]) -> bool {
        let items = objects
            .iter()
            .map(|object| (object.meta.name.clone(), node(object)))
            .collect();
        self.node_eligible = objects
            .iter()
            .any(|object| object.meta.name == self.node_name && eligible(object));
        let changed = replace(&mut self.nodes, items);
        self.own_node();
        changed
    }

    pub fn apply_node(&mut self, object: &Object) -> bool {
        if object.meta.name == self.node_name {
            self.node_eligible = eligible(object);
        }
        let changed = upsert(
            &mut self.nodes,
            object.meta.name.clone(),
            Some(node(object)),
        );
        self.own_node();
        changed
    }

    pub fn delete_node(&mut self, object: &Object) -> bool {
        if object.meta.name == self.node_name {
            self.node_eligible = false;
        }
        let changed = self.nodes.remove(&object.meta.name).is_some();
        self.own_node();
        changed
    }

    fn own_node(&mut self) {
        self.node = self.nodes.get(&self.node_name).cloned().unwrap_or_default();
    }

    pub fn replace_service_cidrs(&mut self, objects: &[Object]) -> bool {
        let items = objects
            .iter()
            .map(|object| (object.meta.name.clone(), service_cidr(object)))
            .collect();
        replace(&mut self.service_cidrs, items)
    }

    pub fn apply_service_cidr(&mut self, object: &Object) -> bool {
        upsert(
            &mut self.service_cidrs,
            object.meta.name.clone(),
            Some(service_cidr(object)),
        )
    }

    pub fn delete_service_cidr(&mut self, object: &Object) -> bool {
        self.service_cidrs.remove(&object.meta.name).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{NODE, node};

    #[test]
    fn an_object_that_panics_its_reader_counts_as_undecodable() {
        let object = node(&[], None);
        assert_eq!(readable(&object, || Some(1)), Some(1));
        let read = readable(&object, || {
            assert_ne!(&*object.meta.name, NODE, "it breaks its reader");
            Some(1)
        });
        assert_eq!(read, None);
    }
}
