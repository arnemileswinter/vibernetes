//! Cluster IPs and node ports of Services.
//!
//! Both live in the store and nowhere else, and every claim and release commits in the
//! transaction that writes the Service. A cluster IP is held by the `IPAddress` object named
//! after it; a node port by a marker key named after it. Two servers that pick the same
//! free address or port collide on the store's check that the key is absent, and the one
//! that loses picks again.

pub(super) mod repair;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;

use bytes::Bytes;
use serde_json::json;
use v8s_api::ident::GroupVersionResource;
use v8s_api::status::Status;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;
use v8s_store::{Expect, Op, Range};

use super::super::access::{self, set};
use super::super::apimachinery::{Cidr, parse_cidr_sloppy, parse_ip_sloppy};
use super::super::{BootstrapObject, Context, Effects};
use super::validation::cluster_ips_related_fields;
use super::{
    EXTERNAL_NAME, HEADLESS, LOAD_BALANCER, NODE_PORT, cluster_ips, health_check_node_port, kind,
    needs_health_check, node_port, node_ports, spec,
};
use crate::registry::objectmeta::{meta_str, new_uid};
use crate::registry::parse_stored;
use crate::registry::write::encode;

static SERVICE_CIDRS: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "servicecidrs");
static IP_ADDRESSES: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "ipaddresses");

const DEFAULT_SERVICE_CIDR: &str = "kubernetes";
/// Where cluster DNS runs.
const DNS_NAMESPACE: &str = "kube-system";
const NODE_PORT_PREFIX: &str = "/core/servicenodeports/";
const SINGLE_STACK: &str = "SingleStack";
const REQUIRE_DUAL_STACK: &str = "RequireDualStack";
const PREFER_DUAL_STACK: &str = "PreferDualStack";
/// Addresses or ports looked at for one dynamic allocation before the range counts as
/// full: enough to walk a whole IPv4 /12.
const MAX_PROBES: u128 = 1 << 20;

#[derive(Debug, thiserror::Error)]
#[error("service network: {0}")]
pub struct InvalidServiceNetwork(String);

/// Where Services get their cluster IPs and node ports from.
#[derive(Debug, Clone)]
pub struct ServiceNetwork {
    /// One range per IP family; the first is the cluster's primary family.
    cluster_ip_ranges: Vec<Cidr>,
    node_ports: RangeInclusive<u16>,
    /// Inside the range or not, none of these becomes a node port.
    own_ports: BTreeSet<u16>,
    cluster_dns: Option<IpAddr>,
}

impl Default for ServiceNetwork {
    fn default() -> Self {
        Self {
            cluster_ip_ranges: vec![Cidr::containing(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24)],
            node_ports: 30000..=32767,
            own_ports: BTreeSet::new(),
            cluster_dns: None,
        }
    }
}

impl ServiceNetwork {
    /// # Errors
    /// When there are not one or two ranges of different IP families in canonical form,
    /// an IPv6 range is wider than /64, or the port range is empty or starts at zero.
    pub fn new(
        cluster_ip_ranges: &[&str],
        node_ports: RangeInclusive<u16>,
    ) -> Result<Self, InvalidServiceNetwork> {
        let mut ranges = Vec::new();
        for text in cluster_ip_ranges {
            let cidr = text
                .parse::<Cidr>()
                .ok()
                .filter(|cidr| cidr.to_string() == *text)
                .ok_or_else(|| {
                    InvalidServiceNetwork(format!("{text:?} is not a CIDR in canonical form"))
                })?;
            if cidr.is_ipv6() && cidr.prefix() < 64 {
                return Err(InvalidServiceNetwork(format!(
                    "shortest allowed prefix length for service CIDR is 64, got {}",
                    cidr.prefix()
                )));
            }
            ranges.push(cidr);
        }
        let families: Vec<Family> = ranges.iter().map(|r| Family::of(r.address())).collect();
        if !matches!(
            families[..],
            [_] | [Family::V4, Family::V6] | [Family::V6, Family::V4]
        ) {
            return Err(InvalidServiceNetwork(
                "one cluster IP range, or two of different IP families, are required".to_owned(),
            ));
        }
        if node_ports.is_empty() || *node_ports.start() == 0 {
            return Err(InvalidServiceNetwork(
                "the node port range is empty or starts at 0".to_owned(),
            ));
        }
        Ok(Self {
            cluster_ip_ranges: ranges,
            node_ports,
            own_ports: BTreeSet::new(),
            cluster_dns: None,
        })
    }

    /// Keeps `address`, at which every pod asks for names, for a Service in
    /// `kube-system` that asks for it: whoever else had it could answer every pod.
    #[must_use]
    pub fn with_cluster_dns(mut self, address: Option<IpAddr>) -> Self {
        self.cluster_dns = address;
        self
    }

    /// Keeps `ports`, on which servers and nodes answer themselves, from being node ports.
    #[must_use]
    pub fn with_own_ports(mut self, ports: BTreeSet<u16>) -> Self {
        self.own_ports = ports;
        self
    }

    fn families(&self) -> Vec<Family> {
        self.cluster_ip_ranges
            .iter()
            .map(|range| Family::of(range.address()))
            .collect()
    }
}

/// The ServiceCIDR that carries the configured ranges.
pub(in super::super) fn bootstrap_objects(network: &ServiceNetwork) -> Vec<BootstrapObject> {
    let cidrs: Vec<String> = network
        .cluster_ip_ranges
        .iter()
        .map(ToString::to_string)
        .collect();
    vec![BootstrapObject {
        gvr: SERVICE_CIDRS.clone(),
        namespace: None,
        object: json!({
            "metadata": {"name": DEFAULT_SERVICE_CIDR},
            "spec": {"cidrs": cidrs},
        }),
    }]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() { Self::V4 } else { Self::V6 }
    }

    fn named(name: &str) -> Option<Self> {
        match name {
            "IPv4" => Some(Self::V4),
            "IPv6" => Some(Self::V6),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }

    fn other(self) -> Self {
        match self {
            Self::V4 => Self::V6,
            Self::V6 => Self::V4,
        }
    }

    fn address(self, number: u128) -> IpAddr {
        match self {
            Self::V4 => IpAddr::V4(Ipv4Addr::from(u32::try_from(number).unwrap_or(u32::MAX))),
            Self::V6 => IpAddr::V6(Ipv6Addr::from(number)),
        }
    }
}

fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn random() -> u128 {
    v8s_crypto::random::bytes::<16>().map_or(0, u128::from_le_bytes)
}

/// The number of leading addresses or ports left to requests that name one: dynamic
/// allocation takes from behind them first.
fn static_band(size: u128, step: u128, max: u128) -> u128 {
    const MIN: u128 = 16;
    if size <= MIN {
        0
    } else {
        (size / step).clamp(MIN, max)
    }
}

/// The first free number in `first..=last`, starting at a random one.
fn pick(first: u128, last: u128, free: &dyn Fn(u128) -> bool) -> Option<u128> {
    if first > last {
        return None;
    }
    let size = last - first + 1;
    let start = random() % size;
    (0..size.min(MAX_PROBES))
        .map(|step| first + (start + step) % size)
        .find(|candidate| free(*candidate))
}

/// The usable addresses of a range: without the network address and, for IPv4, the
/// broadcast address.
struct Pool {
    cidr: Cidr,
    family: Family,
    first: u128,
    last: u128,
    /// Addresses from here on are preferred for dynamic allocation.
    upper: u128,
}

impl Pool {
    fn new(cidr: Cidr) -> Self {
        let family = Family::of(cidr.address());
        let bits: u32 = if family == Family::V4 { 32 } else { 128 };
        let host_bits = bits - u32::from(cidr.prefix()).min(bits);
        let span = 1u128
            .checked_shl(host_bits)
            .map_or(u128::MAX, |size| size - 1);
        let network = number(cidr.address());
        let first = network.saturating_add(1);
        let mut last = network.saturating_add(span);
        if family == Family::V4 {
            last = last.saturating_sub(1);
        }
        let upper = first.saturating_add(static_band(span.saturating_add(1), 16, 256));
        Self {
            cidr,
            family,
            first,
            last,
            upper,
        }
    }

    fn allocates(&self, ip: IpAddr) -> bool {
        Family::of(ip) == self.family && (self.first..=self.last).contains(&number(ip))
    }

    fn next(&self, free: &dyn Fn(IpAddr) -> bool) -> Option<IpAddr> {
        let free = |candidate: u128| free(self.family.address(candidate));
        let upper = self.upper.min(self.last.saturating_add(1));
        pick(upper, self.last, &free)
            .or_else(|| pick(self.first, upper.checked_sub(1)?, &free))
            .map(|found| self.family.address(found))
    }
}

fn policy(service: &Value) -> Option<&str> {
    access::opt_string(spec(service), "ipFamilyPolicy")
}

fn families(service: &Value) -> Vec<&str> {
    access::strings(spec(service), "ipFamilies").collect()
}

fn policy_value(service: &Value) -> BadValue {
    BadValue::Json(policy(service).map_or(Value::Null, Value::from))
}

fn ips_value(ips: &[String]) -> BadValue {
    BadValue::Json(ips.iter().map(|ip| Value::from(ip.as_str())).collect())
}

/// An update that leaves a Service that prefers dual stack as it is must not grow it by
/// a family the cluster has gained since.
fn matching_prefer_dual_stack(service: &Value, old: Option<&Value>) -> bool {
    let Some(old) = old else {
        return false;
    };
    kind(old) == kind(service)
        && kind(service) != EXTERNAL_NAME
        && policy(service) == Some(PREFER_DUAL_STACK)
        && policy(old).is_none_or(|policy| policy == PREFER_DUAL_STACK)
        && cluster_ips(old) == cluster_ips(service)
        && families(old) == families(service)
}

fn invalid(ctx: &Context<'_>, service: &Value, errors: &ErrorList) -> Status {
    Status::invalid(&ctx.info.group_kind(), meta_str(service, "name"), errors)
}

/// Completes `ipFamilyPolicy` and `ipFamilies` from what the client gave, the stored
/// Service and the families the cluster has.
pub(super) fn init_ip_family_fields(
    ctx: &Context<'_>,
    service: &mut Value,
    old: Option<&Value>,
) -> Result<(), Status> {
    if kind(service) == EXTERNAL_NAME || matching_prefer_dual_stack(service, old) {
        return Ok(());
    }
    let configured = ctx.registry.service_network().families();
    let unselected_headless = access::string(spec(service), "clusterIP") == HEADLESS
        && access::map(spec(service), "selector").is_empty();

    if policy(service).is_none() {
        let default = match old.and_then(policy) {
            Some(policy) => policy,
            None if unselected_headless => REQUIRE_DUAL_STACK,
            None => SINGLE_STACK,
        }
        .to_owned();
        if let Some(spec) = access::child_mut(service, "spec") {
            set(spec, "ipFamilyPolicy", default);
        }
    }

    let errors = cluster_ips_related_fields(service, old);
    if !errors.is_empty() {
        return Err(invalid(ctx, service, &errors));
    }

    let policy_path = Path::new("spec").child("ipFamilyPolicy");
    let single = policy(service) == Some(SINGLE_STACK);
    let mut ips: Vec<String> = cluster_ips(service)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut families: Vec<String> = families(service).into_iter().map(str::to_owned).collect();
    let mut errors = ErrorList::new();

    if let Some(old) = old {
        let (old_ips, old_families) = (cluster_ips(old), self::families(old));
        if single {
            if old_ips == ips && ips.len() > 1 {
                ips.truncate(1);
            }
            if old_families == families && families.len() > 1 {
                families.truncate(1);
            }
        } else {
            if !ips.is_empty() && ips.len() < old_ips.len() {
                errors.push(Error::invalid(
                    &policy_path,
                    policy_value(service),
                    "must be 'SingleStack' to release the secondary cluster IP",
                ));
            }
            if !families.is_empty() && families.len() < old_families.len() {
                errors.push(Error::invalid(
                    &policy_path,
                    policy_value(service),
                    "must be 'SingleStack' to release the secondary IP family",
                ));
            }
        }
    }
    if single {
        if ips.len() == 2 {
            errors.push(Error::invalid(
                &policy_path,
                policy_value(service),
                "must be 'RequireDualStack' or 'PreferDualStack' when multiple cluster IPs are \
                 specified",
            ));
        }
        if families.len() == 2 {
            errors.push(Error::invalid(
                &policy_path,
                policy_value(service),
                "must be 'RequireDualStack' or 'PreferDualStack' when multiple IP families are \
                 specified",
            ));
        }
    }
    for (i, ip) in ips.iter().enumerate() {
        if ip == HEADLESS {
            break;
        }
        let Some(family) = parse_ip_sloppy(ip).map(Family::of) else {
            continue;
        };
        if i < families.len() {
            continue;
        }
        if configured.contains(&family) {
            families.push(family.name().to_owned());
        } else {
            errors.push(Error::invalid(
                &Path::new("spec").child("clusterIPs").index(i),
                ips_value(&ips),
                format!("{} is not configured on this cluster", family.name()),
            ));
        }
    }
    if !errors.is_empty() {
        return Err(invalid(ctx, service, &errors));
    }

    let default_family = configured.first().copied().unwrap_or(Family::V4);
    let grow = |families: &mut Vec<String>| {
        if let Some(first) = families.first().and_then(|name| Family::named(name)) {
            families.push(first.other().name().to_owned());
        }
    };
    if unselected_headless {
        if families.is_empty() {
            families.push(default_family.name().to_owned());
        }
        if families.len() < 2 && !single {
            grow(&mut families);
        }
    } else {
        if policy(service) == Some(REQUIRE_DUAL_STACK) && configured.len() < 2 {
            errors.push(Error::invalid(
                &policy_path,
                policy_value(service),
                "this cluster is not configured for dual-stack services",
            ));
        }
        for (i, family) in families.iter().enumerate() {
            if !Family::named(family).is_some_and(|family| configured.contains(&family)) {
                errors.push(Error::invalid(
                    &Path::new("spec").child("ipFamilies").index(i),
                    family.as_str(),
                    "not configured on this cluster",
                ));
            }
        }
        if !errors.is_empty() {
            return Err(invalid(ctx, service, &errors));
        }
        if families.is_empty() {
            families.push(default_family.name().to_owned());
        }
        if !single && families.len() == 1 && configured.len() == 2 {
            grow(&mut families);
        }
    }

    if let Some(spec) = access::child_mut(service, "spec") {
        if !ips.is_empty() {
            set(spec, "clusterIPs", ips);
        }
        set(spec, "ipFamilies", families);
    }
    Ok(())
}

fn set_cluster_ips(service: &mut Value, ips: Vec<String>) {
    if let Some(spec) = access::child_mut(service, "spec") {
        if let Some(first) = ips.first() {
            set(spec, "clusterIP", first.as_str());
        }
        set(spec, "clusterIPs", ips);
    }
}

fn should_allocate_node_ports(service: &Value) -> bool {
    match kind(service) {
        NODE_PORT => true,
        LOAD_BALANCER => {
            access::boolean(spec(service), "allocateLoadBalancerNodePorts") != Some(false)
        }
        _ => false,
    }
}

fn has_node_ports(service: &Value) -> bool {
    matches!(kind(service), NODE_PORT | LOAD_BALANCER)
}

fn set_node_port(service: &mut Value, index: usize, port: i64) {
    if let Some(entry) = access::existing_mut(service, "spec")
        .and_then(|spec| access::list_mut(spec, "ports").get_mut(index))
    {
        set(entry, "nodePort", port);
    }
}

enum PortError {
    NotInRange,
    Own,
    Allocated,
    Full,
}

/// The claims and releases one write of a Service makes.
struct Plan<'a> {
    ctx: &'a Context<'a>,
    claimed_ips: Vec<(Family, IpAddr)>,
    released_ips: Vec<String>,
    claimed_ports: Vec<i64>,
    released_ports: Vec<i64>,
}

impl Plan<'_> {
    fn network(&self) -> &ServiceNetwork {
        self.ctx.registry.service_network()
    }

    /// The ranges of the ServiceCIDRs that are ready and not being deleted.
    fn pools(&self) -> Result<Vec<Pool>, Status> {
        let registry = self.ctx.registry;
        let prefix = registry.resource(&SERVICE_CIDRS)?.prefix(None);
        let page = registry
            .store()
            .range(Range {
                prefix: &prefix,
                ..Range::default()
            })
            .map_err(Status::internal_error)?;
        let mut pools: Vec<Pool> = Vec::new();
        for item in page.items {
            let object = parse_stored(&item.value.bytes)?;
            let deleting = !meta_str(&object, "deletionTimestamp").is_empty();
            let not_ready = object
                .pointer("/status/conditions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find(|condition| access::string(condition, "type") == "Ready")
                .is_some_and(|condition| access::string(condition, "status") != "True");
            if deleting || not_ready {
                continue;
            }
            for (_, cidr) in access::strings(spec(&object), "cidrs").filter_map(parse_cidr_sloppy) {
                if !pools.iter().any(|pool| pool.cidr == cidr) {
                    pools.push(Pool::new(cidr));
                }
            }
        }
        Ok(pools)
    }

    fn ip_key(&self, ip: IpAddr) -> Result<Bytes, Status> {
        Ok(self
            .ctx
            .registry
            .resource(&IP_ADDRESSES)?
            .key(None, &ip.to_string()))
    }

    fn ip_is_free(&self, ip: IpAddr) -> bool {
        !self.claimed_ips.iter().any(|(_, claimed)| *claimed == ip)
            && self
                .ip_key(ip)
                .is_ok_and(|key| self.ctx.registry.store().get(&key).is_none())
    }

    /// Whether `ip` is the address of cluster DNS and `service` is not one that may have it.
    fn is_kept_from(&self, service: &Value, ip: IpAddr) -> bool {
        self.network().cluster_dns == Some(ip) && meta_str(service, "namespace") != DNS_NAMESPACE
    }

    /// Claims the address asked for, or a free one of the family when `wanted` is empty.
    fn allocate_ip(
        &mut self,
        service: &Value,
        family: Family,
        wanted: &str,
        ips: &[String],
    ) -> Result<String, Status> {
        let pools = self.pools()?;
        if wanted.is_empty() {
            let dns = self.network().cluster_dns;
            let found = pools
                .iter()
                .filter(|pool| pool.family == family)
                .find_map(|pool| pool.next(&|ip| dns != Some(ip) && self.ip_is_free(ip)));
            let Some(ip) = found else {
                return Err(Status::internal_error(format!(
                    "failed to allocate a serviceIP for Service {:?}: range is full",
                    meta_str(service, "name")
                )));
            };
            self.claimed_ips.push((family, ip));
            return Ok(ip.to_string());
        }
        let Some(ip) = parse_ip_sloppy(wanted) else {
            return Err(Status::internal_error(format!(
                "failed to parse service IP {wanted:?}"
            )));
        };
        let refused = match pools.iter().find(|pool| pool.cidr.contains(ip)) {
            None => Some("the provided network does not match the current range".to_owned()),
            Some(pool) if !pool.allocates(ip) => Some(format!(
                "the provided IP ({ip}) is not in the valid range. The range of valid IPs is {}",
                pool.cidr
            )),
            Some(_) if self.is_kept_from(service, ip) || !self.ip_is_free(ip) => {
                Some("provided IP is already allocated".to_owned())
            }
            Some(_) => None,
        };
        if let Some(reason) = refused {
            let error = Error::invalid(
                &Path::new("spec").child("clusterIPs"),
                ips_value(ips),
                format!("failed to allocate IP {wanted}: {reason}"),
            );
            return Err(invalid(self.ctx, service, &error.into()));
        }
        self.claimed_ips.push((family, ip));
        Ok(wanted.to_owned())
    }

    /// Gives a Service that has none its cluster IPs, one per family.
    fn allocate_cluster_ips(&mut self, service: &mut Value) -> Result<(), Status> {
        let mut ips: Vec<String> = cluster_ips(service)
            .into_iter()
            .map(str::to_owned)
            .collect();
        if kind(service) == EXTERNAL_NAME || ips.first().is_some_and(|ip| ip == HEADLESS) {
            return Ok(());
        }
        let families: Vec<Family> = families(service)
            .into_iter()
            .filter_map(Family::named)
            .collect();
        for (i, family) in families.into_iter().enumerate() {
            if i >= ips.len() {
                ips.push(String::new());
            }
            let wanted = ips[i].clone();
            ips[i] = self.allocate_ip(service, family, &wanted, &ips)?;
        }
        set_cluster_ips(service, ips);
        Ok(())
    }

    fn release_cluster_ips(&mut self, service: &Value) {
        let ips = cluster_ips(service);
        if kind(service) == EXTERNAL_NAME || ips.first() == Some(&HEADLESS) {
            return;
        }
        self.released_ips.extend(ips.into_iter().map(str::to_owned));
    }

    fn update_cluster_ips(&mut self, service: &mut Value, old: &Value) -> Result<(), Status> {
        if matching_prefer_dual_stack(service, Some(old)) {
            return Ok(());
        }
        let (was_external, is_external) =
            (kind(old) == EXTERNAL_NAME, kind(service) == EXTERNAL_NAME);
        if was_external && !is_external {
            return self.allocate_cluster_ips(service);
        }
        let old_ips = cluster_ips(old);
        if old_ips.first() == Some(&HEADLESS) {
            return Ok(());
        }
        if !was_external && is_external {
            self.release_cluster_ips(old);
            return Ok(());
        }
        let (old_families, new_families) = (families(old), families(service));
        match (old_families.len(), new_families.len()) {
            (1, 2) => {
                let Some(family) = Family::named(new_families[1]) else {
                    return Ok(());
                };
                let mut ips: Vec<String> = cluster_ips(service)
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                if ips.len() < 2 {
                    ips.push(String::new());
                }
                let wanted = ips[1].clone();
                ips[1] = self.allocate_ip(service, family, &wanted, &ips)?;
                set_cluster_ips(service, ips);
            }
            (2, 1) => self
                .released_ips
                .extend(old_ips.get(1).map(|ip| (*ip).to_owned())),
            _ => {}
        }
        Ok(())
    }

    fn port_key(port: i64) -> Bytes {
        Bytes::from(format!("{NODE_PORT_PREFIX}{port}"))
    }

    fn port_is_own(&self, port: i64) -> bool {
        u16::try_from(port).is_ok_and(|port| self.network().own_ports.contains(&port))
    }

    fn port_is_free(&self, port: i64) -> bool {
        !self.port_is_own(port)
            && !self.claimed_ports.contains(&port)
            && self
                .ctx
                .registry
                .store()
                .get(&Self::port_key(port))
                .is_none()
    }

    fn allocate_port(&mut self, port: i64) -> Result<(), PortError> {
        let range = self.network().node_ports.clone();
        if !u16::try_from(port).is_ok_and(|port| range.contains(&port)) {
            return Err(PortError::NotInRange);
        }
        if self.port_is_own(port) {
            return Err(PortError::Own);
        }
        if !self.port_is_free(port) {
            return Err(PortError::Allocated);
        }
        self.claimed_ports.push(port);
        Ok(())
    }

    fn allocate_next_port(&mut self) -> Result<i64, PortError> {
        let range = self.network().node_ports.clone();
        let (first, last) = (u128::from(*range.start()), u128::from(*range.end()));
        let upper = first + static_band(last - first + 1, 32, 128);
        let free = |port: u128| i64::try_from(port).is_ok_and(|port| self.port_is_free(port));
        let found = pick(upper, last, &free)
            .or_else(|| pick(first, upper.checked_sub(1)?, &free))
            .and_then(|port| i64::try_from(port).ok())
            .ok_or(PortError::Full)?;
        self.claimed_ports.push(found);
        Ok(found)
    }

    fn port_error(&self, error: &PortError) -> String {
        match error {
            PortError::NotInRange => {
                let range = &self.network().node_ports;
                format!(
                    "provided port is not in the valid range. The range of valid ports is {}-{}",
                    range.start(),
                    range.end()
                )
            }
            PortError::Own => {
                "provided port belongs to the servers or nodes of the cluster themselves".to_owned()
            }
            PortError::Allocated => "provided port is already allocated".to_owned(),
            PortError::Full => "range is full".to_owned(),
        }
    }

    fn refused_node_port(
        &self,
        service: &Value,
        index: usize,
        port: i64,
        error: &PortError,
    ) -> Status {
        let error = Error::invalid(
            &Path::new("spec")
                .child("ports")
                .index(index)
                .child("nodePort"),
            port,
            self.port_error(error),
        );
        invalid(self.ctx, service, &error.into())
    }

    fn next_node_port(&mut self) -> Result<i64, Status> {
        self.allocate_next_port().map_err(|error| {
            Status::internal_error(format!(
                "failed to allocate a nodePort: {}",
                self.port_error(&error)
            ))
        })
    }

    /// Node ports of a new Service: ports that share a port number share the node port.
    fn init_node_ports(&mut self, service: &mut Value) -> Result<(), Status> {
        let ports = access::list(spec(service), "ports").to_vec();
        let allocate = should_allocate_node_ports(service);
        let mut by_port: Vec<(i64, i64)> = Vec::new();
        for (i, port) in ports.iter().enumerate() {
            let wanted = node_port(port);
            if wanted == 0 && !allocate {
                continue;
            }
            let number = access::int(port, "port").unwrap_or(0);
            let shared = by_port
                .iter()
                .find(|(port, _)| *port == number)
                .map(|(_, node)| *node);
            match shared {
                None => {
                    let requested = ports
                        .iter()
                        .filter(|p| access::int(p, "port").unwrap_or(0) == number)
                        .map(node_port)
                        .find(|node| *node != 0);
                    let node = match requested {
                        Some(node) => {
                            self.allocate_port(node).map_err(|error| {
                                self.refused_node_port(service, i, node, &error)
                            })?;
                            node
                        }
                        None => self.next_node_port()?,
                    };
                    set_node_port(service, i, node);
                    by_port.push((number, node));
                }
                Some(node) if wanted == 0 => set_node_port(service, i, node),
                Some(node) if wanted != node => {
                    self.allocate_port(wanted)
                        .map_err(|error| self.refused_node_port(service, i, wanted, &error))?;
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    fn allocate_health_check_node_port(&mut self, service: &mut Value) -> Result<(), Status> {
        let wanted = health_check_node_port(service);
        if wanted != 0 {
            return self.allocate_port(wanted).map_err(|error| {
                Status::internal_error(format!(
                    "failed to allocate requested HealthCheck NodePort {wanted}: {}",
                    self.port_error(&error)
                ))
            });
        }
        let port = self.allocate_next_port().map_err(|error| {
            Status::internal_error(format!(
                "failed to allocate a HealthCheck NodePort 0: {}",
                self.port_error(&error)
            ))
        })?;
        if let Some(spec) = access::child_mut(service, "spec") {
            set(spec, "healthCheckNodePort", port);
        }
        Ok(())
    }

    fn update_node_ports(&mut self, service: &mut Value, old: &Value) -> Result<(), Status> {
        let held = node_ports(old);
        if has_node_ports(old) && !has_node_ports(service) {
            self.released_ports.extend(&held);
        }
        if has_node_ports(service) {
            let allocate = should_allocate_node_ports(service);
            let ports = access::list(spec(service), "ports").to_vec();
            for (i, port) in ports.iter().enumerate() {
                let wanted = node_port(port);
                if wanted == 0 && !allocate {
                    continue;
                }
                if wanted == 0 {
                    let node = self.next_node_port()?;
                    set_node_port(service, i, node);
                } else if !held.contains(&wanted) && !self.claimed_ports.contains(&wanted) {
                    self.allocate_port(wanted)
                        .map_err(|error| self.refused_node_port(service, i, wanted, &error))?;
                }
            }
            let kept = node_ports(service);
            self.released_ports
                .extend(held.iter().filter(|port| !kept.contains(port)));
        }
        match (needs_health_check(old), needs_health_check(service)) {
            (false, true) => self.allocate_health_check_node_port(service)?,
            (true, false) => self.released_ports.push(health_check_node_port(old)),
            _ => {}
        }
        Ok(())
    }

    fn release_all(&mut self, service: &Value) {
        self.release_cluster_ips(service);
        self.released_ports.extend(node_ports(service));
        if needs_health_check(service) {
            self.released_ports.push(health_check_node_port(service));
        }
    }

    fn ops(mut self, service: &Value) -> Result<Vec<Op>, Status> {
        let registry = self.ctx.registry;
        let mut ops = Vec::new();
        for (family, ip) in &self.claimed_ips {
            let mut parent = json!({
                "resource": "services",
                "name": meta_str(service, "name"),
            });
            let namespace = meta_str(service, "namespace");
            if !namespace.is_empty() {
                set(&mut parent, "namespace", namespace);
            }
            let address = json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "IPAddress",
                "metadata": {
                    "name": ip.to_string(),
                    "uid": new_uid()?,
                    "creationTimestamp": self.ctx.now.to_string(),
                    "labels": {
                        "ipaddress.kubernetes.io/ip-family": family.name(),
                        "ipaddress.kubernetes.io/managed-by": "ipallocator.k8s.io",
                    },
                },
                "spec": {"parentRef": parent},
            });
            let encoding = encode(&address)?;
            ops.push(Op::Put {
                key: self.ip_key(*ip)?,
                value: encoding.bytes.clone(),
                revision_at: Some(encoding.rv_offset),
                expect: Expect::Absent,
                ttl: None,
            });
        }
        self.released_ips.sort_unstable();
        self.released_ips.dedup();
        for ip in self
            .released_ips
            .iter()
            .filter_map(|ip| parse_ip_sloppy(ip))
        {
            let key = self.ip_key(ip)?;
            let Some(current) = registry.store().get(&key) else {
                continue;
            };
            let encoding = encode(&parse_stored(&current.bytes)?)?;
            ops.push(Op::Delete {
                key,
                last: Some(encoding.bytes.clone()),
                revision_at: Some(encoding.rv_offset),
                expect: Expect::ModRevision(current.mod_revision),
            });
        }
        let holder = format!(
            "{}/{}",
            meta_str(service, "namespace"),
            meta_str(service, "name")
        );
        for port in &self.claimed_ports {
            ops.push(Op::Put {
                key: Self::port_key(*port),
                value: Bytes::from(holder.clone()),
                revision_at: None,
                expect: Expect::Absent,
                ttl: None,
            });
        }
        self.released_ports.sort_unstable();
        self.released_ports.dedup();
        for port in self.released_ports.iter().filter(|port| **port > 0) {
            ops.push(Op::Delete {
                key: Self::port_key(*port),
                last: None,
                revision_at: None,
                expect: Expect::Any,
            });
        }
        Ok(ops)
    }
}

/// The claims for what `object` needs and does not hold yet, and the releases for what only
/// `old` held; the object comes back with what was allocated to it.
pub(super) fn effects(
    ctx: &Context<'_>,
    object: Option<&Value>,
    old: Option<&Value>,
) -> Result<Effects, Status> {
    let mut plan = Plan {
        ctx,
        claimed_ips: Vec::new(),
        released_ips: Vec::new(),
        claimed_ports: Vec::new(),
        released_ports: Vec::new(),
    };
    let Some(object) = object else {
        let Some(old) = old else {
            return Ok(Effects::default());
        };
        plan.release_all(old);
        return Ok(Effects {
            ops: plan.ops(old)?,
            object: None,
        });
    };
    let mut service = object.clone();
    match old {
        None => {
            plan.allocate_cluster_ips(&mut service)?;
            if has_node_ports(&service) {
                plan.init_node_ports(&mut service)?;
            }
            if needs_health_check(&service) {
                plan.allocate_health_check_node_port(&mut service)?;
            }
        }
        Some(old) => {
            plan.update_cluster_ips(&mut service, old)?;
            plan.update_node_ports(&mut service, old)?;
        }
    }
    Ok(Effects {
        ops: plan.ops(&service)?,
        object: (service != *object).then_some(service),
    })
}
