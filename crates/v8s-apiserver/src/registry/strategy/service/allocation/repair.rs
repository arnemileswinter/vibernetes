//! Compares what every Service holds with the claims on cluster IPs and node ports.
//!
//! A claim commits with the Service it is for, so the two differ only where somebody wrote
//! past the Service: deleted or changed an `IPAddress`, or gave the servers other ranges.
//! Everything is read at one revision, and a repair commits only if the claim still is as
//! it was read, whichever server leads by then; what changed meanwhile is for the next
//! pass.
//!
//! Nobody knows what a Service holds that cannot be read. While there is one, claims are
//! made and set right, but none is released.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use bytes::Bytes;
use serde::Deserialize;
use serde_json::json;
use v8s_api::ident::GroupVersionResource;
use v8s_api::meta::ObjectMeta;
use v8s_api::status::Status;
use v8s_api::time::{Time, TimeError};
use v8s_metrics::CounterVec;
use v8s_store::{Expect, KeyValue, Op, Range, TxnError};

use super::super::{HEADLESS, spec};
use super::{Family, IP_ADDRESSES, NODE_PORT_PREFIX, Plan, Pool, SERVICE_CIDRS};
use crate::metrics;
use crate::registry::strategy::Context;
use crate::registry::strategy::access::{child_mut, set, strings};
use crate::registry::strategy::apimachinery::{parse_cidr_sloppy, parse_ip_sloppy};
use crate::registry::write::encode;
use crate::registry::{
    Registry, ResourceInfo, parse_stored, store_error, stored_meta, system_user,
};

static SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");

const FAMILY_LABEL: &str = "ipaddress.kubernetes.io/ip-family";
const MANAGED_BY_LABEL: &str = "ipaddress.kubernetes.io/managed-by";
const ALLOCATOR: &str = "ipallocator.k8s.io";
const UNKNOWN_ERROR: &str = "UnknownError";
const LEAK: &str = "leak";
/// How long an address may name a Service that does not exist.
const ORPHAN_GRACE_SECONDS: i64 = 60;
/// Objects read or compared before others get a turn.
const CHUNK: usize = 256;

/// Something that was wrong with a claim, to be told in an Event on `object`.
#[derive(Debug, Clone)]
pub struct ClaimFinding {
    pub object: ObjectMeta,
    pub reason: &'static str,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct ClaimFindings {
    pub cluster_ips: Vec<ClaimFinding>,
    pub node_ports: Vec<ClaimFinding>,
    /// Why the pass did not get to its end. What was repaired by then stays repaired.
    pub failure: Option<Status>,
}

/// Namespace and name of a Service.
type Name = (String, String);

#[derive(Deserialize)]
struct StoredService {
    metadata: ServiceMeta,
    spec: ServiceSpec,
}

#[derive(Deserialize)]
struct ServiceMeta {
    uid: Option<Box<str>>,
}

#[derive(Deserialize)]
struct ServiceSpec {
    #[serde(rename = "clusterIP")]
    cluster_ip: Option<String>,
    #[serde(rename = "clusterIPs")]
    cluster_ips: Option<Vec<String>>,
    ports: Option<Vec<ServicePort>>,
    #[serde(rename = "healthCheckNodePort")]
    health_check_node_port: Option<i64>,
}

#[derive(Deserialize)]
struct ServicePort {
    #[serde(rename = "nodePort")]
    node_port: Option<i64>,
    protocol: Option<String>,
}

impl ServiceSpec {
    /// The node ports, where ports of different protocols may share one. One that is there
    /// twice for the same protocol is there twice in the result.
    fn node_ports(&self) -> Vec<i64> {
        let mut seen: Vec<(i64, &str)> = Vec::new();
        let mut claimed = Vec::new();
        for port in self.ports.iter().flatten() {
            let number = port.node_port.unwrap_or(0);
            if number == 0 {
                continue;
            }
            let entry = (number, port.protocol.as_deref().unwrap_or_default());
            let shared = seen.iter().any(|(other, _)| *other == number);
            if !shared || seen.contains(&entry) {
                claimed.push(number);
            }
            seen.push(entry);
        }
        let health = self.health_check_node_port.unwrap_or(0);
        let shared = seen.iter().any(|(other, _)| *other == health);
        if health != 0 && (!shared || seen.contains(&(health, "TCP"))) {
            claimed.push(health);
        }
        claimed
    }
}

fn object(namespace: &str, name: &str, uid: &str, revision: u64) -> ObjectMeta {
    ObjectMeta {
        namespace: namespace.into(),
        name: name.into(),
        uid: uid.into(),
        resource_version: revision.to_string().into(),
        ..ObjectMeta::default()
    }
}

struct Held {
    uid: Box<str>,
    revision: u64,
    cluster_ips: Vec<String>,
    node_ports: Vec<i64>,
}

impl Held {
    fn read(item: &KeyValue) -> Result<Self, serde_json::Error> {
        let service: StoredService = serde_json::from_slice(&item.value.bytes)?;
        let spec = service.spec;
        let node_ports = spec.node_ports();
        let ips = match spec.cluster_ips {
            Some(ips) if !ips.is_empty() => ips,
            _ => spec.cluster_ip.into_iter().collect(),
        };
        Ok(Self {
            uid: service.metadata.uid.unwrap_or_default(),
            revision: item.value.mod_revision,
            cluster_ips: ips
                .into_iter()
                .filter(|ip| !ip.is_empty() && ip != HEADLESS)
                .collect(),
            node_ports,
        })
    }

    fn holds(&self, ip: IpAddr) -> bool {
        self.cluster_ips
            .iter()
            .any(|held| parse_ip_sloppy(held) == Some(ip))
    }

    fn object(&self, (namespace, name): &Name) -> ObjectMeta {
        object(namespace, name, &self.uid, self.revision)
    }
}

#[derive(Deserialize)]
struct StoredAddress {
    metadata: AddressMeta,
    spec: AddressSpec,
}

#[derive(Deserialize)]
struct AddressMeta {
    uid: Option<Box<str>>,
    labels: Option<BTreeMap<String, Option<String>>>,
    #[serde(rename = "creationTimestamp")]
    created: Option<String>,
}

#[derive(Deserialize)]
struct AddressSpec {
    #[serde(rename = "parentRef")]
    parent: Option<Parent>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Parent {
    group: Option<String>,
    resource: Option<String>,
    namespace: Option<String>,
    name: Option<String>,
}

#[derive(Debug, thiserror::Error)]
enum Unreadable {
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Time(#[from] TimeError),
}

/// What an address is for.
enum Target {
    Service(Name),
    /// Something else, as an Event shows it.
    Other(String),
    /// The address cannot be read.
    Unknown,
}

struct Address {
    uid: Box<str>,
    /// Nothing once this pass has written it.
    revision: Option<u64>,
    target: Target,
    managed: bool,
    labelled: bool,
    created: i64,
}

impl Address {
    fn read(ip: IpAddr, item: &KeyValue) -> Result<Self, Unreadable> {
        let address: StoredAddress = serde_json::from_slice(&item.value.bytes)?;
        let meta = address.metadata;
        let created = match meta.created {
            Some(created) => created.parse::<Time>()?.unix(),
            None => 0,
        };
        let parent = address.spec.parent.unwrap_or_default();
        let [group, resource, namespace, name] =
            [parent.group, parent.resource, parent.namespace, parent.name]
                .map(Option::unwrap_or_default);
        let target = if group.is_empty() && resource == "services" {
            Target::Service((namespace, name))
        } else {
            Target::Other(format!(
                "&ParentReference{{Group:{group},Resource:{resource},Namespace:{namespace},\
                 Name:{name},}}"
            ))
        };
        let labels = meta.labels.unwrap_or_default();
        let label = |key: &str, value: &str| {
            let found = labels.get(key).and_then(Option::as_deref);
            found == Some(value)
        };
        let managed = label(MANAGED_BY_LABEL, ALLOCATOR);
        Ok(Self {
            uid: meta.uid.unwrap_or_default(),
            revision: Some(item.value.mod_revision),
            target,
            managed,
            labelled: managed && label(FAMILY_LABEL, Family::of(ip).name()),
            created,
        })
    }

    fn unreadable(item: &KeyValue) -> Self {
        Self {
            uid: Box::default(),
            revision: Some(item.value.mod_revision),
            target: Target::Unknown,
            managed: false,
            labelled: false,
            created: 0,
        }
    }

    fn written_for(service: &Name) -> Self {
        Self {
            uid: Box::default(),
            revision: None,
            target: Target::Service(service.clone()),
            managed: true,
            labelled: true,
            created: 0,
        }
    }
}

/// Everything a pass compares, as of one revision, and no more of each object than that.
struct Claims {
    /// Nothing for a Service that cannot be read.
    services: BTreeMap<Name, Option<Held>>,
    ranges: Vec<Pool>,
    /// Whether there is nothing unread that could hold a claim.
    complete: bool,
    /// Whether every ServiceCIDR could be read.
    ranges_complete: bool,
    addresses: BTreeMap<IpAddr, Address>,
    /// The revision of the claim on each node port.
    ports: BTreeMap<i64, u64>,
}

/// Hands every key under `prefix` to `read`, as of `revision` or, if that is none yet, the
/// current one.
async fn each(
    registry: &Registry,
    prefix: &[u8],
    revision: &mut Option<u64>,
    mut read: impl FnMut(&str, &KeyValue),
) -> Result<(), Status> {
    let mut after: Option<Bytes> = None;
    loop {
        let range = Range {
            prefix,
            after: after.as_deref(),
            revision: *revision,
            limit: CHUNK,
            count: false,
        };
        let page = registry
            .store()
            .range(range)
            .map_err(Status::internal_error)?;
        *revision = Some(page.revision);
        for item in &page.items {
            let name = item.key.strip_prefix(prefix).unwrap_or_default();
            read(&String::from_utf8_lossy(name), item);
        }
        if !page.more {
            return Ok(());
        }
        after = page.items.last().map(|item| item.key.clone());
        drop(page);
        tokio::task::yield_now().await;
    }
}

impl Claims {
    async fn read(registry: &Registry) -> Result<Self, Status> {
        let mut claims = Self {
            services: BTreeMap::new(),
            ranges: Vec::new(),
            complete: true,
            ranges_complete: true,
            addresses: BTreeMap::new(),
            ports: BTreeMap::new(),
        };
        let mut revision = None;
        let prefix = registry.resource(&SERVICES)?.prefix(None);
        each(registry, &prefix, &mut revision, |key, item| {
            let held = Held::read(item)
                .inspect_err(|error| {
                    tracing::error!(service = key, %error, "a stored Service cannot be read");
                })
                .ok();
            claims.complete &= held.is_some();
            let (namespace, name) = key.split_once('/').unwrap_or(("", key));
            let name = (namespace.to_owned(), name.to_owned());
            claims.services.insert(name, held);
        })
        .await?;
        let prefix = registry.resource(&SERVICE_CIDRS)?.prefix(None);
        each(
            registry,
            &prefix,
            &mut revision,
            |key, item| match parse_stored(&item.value.bytes) {
                Ok(object) => {
                    let ranges = strings(spec(&object), "cidrs").filter_map(parse_cidr_sloppy);
                    claims
                        .ranges
                        .extend(ranges.map(|(_, cidr)| Pool::new(cidr)));
                }
                Err(error) => {
                    claims.ranges_complete = false;
                    tracing::error!(name = key, %error, "a stored ServiceCIDR cannot be read");
                }
            },
        )
        .await?;
        let prefix = registry.resource(&IP_ADDRESSES)?.prefix(None);
        each(registry, &prefix, &mut revision, |key, item| {
            let Ok(ip) = key.parse::<IpAddr>() else {
                return;
            };
            let address = Address::read(ip, item).unwrap_or_else(|error| {
                tracing::error!(name = key, %error, "a stored IPAddress cannot be read");
                Address::unreadable(item)
            });
            claims.addresses.insert(ip, address);
        })
        .await?;
        let prefix = NODE_PORT_PREFIX.as_bytes();
        each(registry, prefix, &mut revision, |key, item| {
            if let Ok(port) = key.parse::<i64>() {
                claims.ports.insert(port, item.value.mod_revision);
            }
        })
        .await?;
        Ok(claims)
    }
}

/// The type of error under which the metrics count a finding.
fn error_type(reason: &str) -> &'static str {
    match reason {
        "ClusterIPNotValid" => "invalid",
        "ClusterIPOutOfRange" | "PortOutOfRange" => "outOfRange",
        "ClusterIPNotAllocated" | "PortNotAllocated" => "repair",
        "ClusterIPAlreadyAllocated" | "PortAlreadyAllocated" => "duplicate",
        "IPAddressNotAllocated" | "IPAddressWrongReference" => LEAK,
        _ => "unknown",
    }
}

struct Report {
    errors: &'static CounterVec<1>,
    found: Vec<ClaimFinding>,
}

impl Report {
    fn new(errors: &'static CounterVec<1>) -> Self {
        Self {
            errors,
            found: Vec::new(),
        }
    }

    fn tell(&mut self, object: ObjectMeta, reason: &'static str, message: impl Into<String>) {
        let message = message.into();
        tracing::warn!(namespace = %object.namespace, name = %object.name, reason, "{message}");
        self.errors.with(&[error_type(reason)]).inc();
        self.found.push(ClaimFinding {
            object,
            reason,
            message,
        });
    }
}

fn unallocatable(ip: IpAddr) -> String {
    let family = Family::of(ip).name();
    format!("Unable to allocate ClusterIP [{family}]: {ip} due to an unknown error")
}

/// One pass over all Services and all claims.
struct Pass<'a> {
    registry: &'a Registry,
    info: Arc<ResourceInfo>,
    now: Time,
    go_on: &'a (dyn Fn() -> bool + Sync),
    services: BTreeMap<Name, Option<Held>>,
    ranges: Vec<Pool>,
    complete: bool,
    ranges_complete: bool,
}

impl Pass<'_> {
    /// Whether to go on with object number `at`.
    async fn goes_on(&self, at: usize) -> bool {
        if at % CHUNK == CHUNK - 1 {
            tokio::task::yield_now().await;
        }
        (self.go_on)()
    }

    /// Whether the claim was still as it had been read.
    async fn commit(&self, ops: Vec<Op>) -> Result<bool, Status> {
        match self.registry.commit(ops).await {
            Ok(_) => Ok(true),
            Err(TxnError::Conflict { .. }) => Ok(false),
            Err(error) => Err(store_error(&error)),
        }
    }

    async fn claim(
        &self,
        (namespace, name): &Name,
        ip: Option<IpAddr>,
        port: Option<i64>,
    ) -> Result<bool, Status> {
        let ops = {
            let user = system_user("system:apiserver");
            let ctx = Context {
                registry: self.registry,
                info: &self.info,
                user: &user,
                verb: "update",
                alias: None,
                subresource: None,
                now: self.now,
            };
            let plan = Plan {
                ctx: &ctx,
                claimed_ips: ip.map(|ip| (Family::of(ip), ip)).into_iter().collect(),
                released_ips: Vec::new(),
                claimed_ports: port.into_iter().collect(),
                released_ports: Vec::new(),
            };
            plan.ops(&json!({"metadata": {"namespace": namespace, "name": name}}))?
        };
        self.commit(ops).await
    }

    /// The address as it is stored, if that still is what was read.
    fn stored(&self, ip: IpAddr, revision: u64) -> Result<Option<KeyValue>, Status> {
        let info = self.registry.resource(&IP_ADDRESSES)?;
        let key = info.key(None, &ip.to_string());
        let value = self.registry.store().get(&key);
        Ok(value
            .filter(|value| value.mod_revision == revision)
            .map(|value| KeyValue { key, value }))
    }

    /// Makes the address the one of the Service. It is claimed all the while.
    async fn hand_over(
        &self,
        (namespace, name): &Name,
        ip: IpAddr,
        revision: u64,
    ) -> Result<bool, Status> {
        let Some(stored) = self.stored(ip, revision)? else {
            return Ok(false);
        };
        let mut address = parse_stored(&stored.value.bytes)?;
        if let Some(spec) = child_mut(&mut address, "spec") {
            let parent = json!({"resource": "services", "namespace": namespace, "name": name});
            set(spec, "parentRef", parent);
        }
        if let Some(labels) =
            child_mut(&mut address, "metadata").and_then(|meta| child_mut(meta, "labels"))
        {
            set(labels, FAMILY_LABEL, Family::of(ip).name());
            set(labels, MANAGED_BY_LABEL, ALLOCATOR);
        }
        let encoding = encode(&address)?;
        let put = Op::Put {
            key: stored.key,
            value: encoding.bytes.clone(),
            revision_at: Some(encoding.rv_offset),
            expect: Expect::ModRevision(revision),
            ttl: None,
        };
        self.commit(vec![put]).await
    }

    /// The address that was released, if it still was as it had been read.
    async fn release(&self, ip: IpAddr, revision: u64) -> Result<Option<ObjectMeta>, Status> {
        let Some(stored) = self.stored(ip, revision)? else {
            return Ok(None);
        };
        let encoding = encode(&parse_stored(&stored.value.bytes)?)?;
        let delete = Op::Delete {
            key: stored.key,
            last: Some(encoding.bytes.clone()),
            revision_at: Some(encoding.rv_offset),
            expect: Expect::ModRevision(revision),
        };
        if self.commit(vec![delete]).await? {
            return stored_meta(&stored.value.bytes).map(Some);
        }
        Ok(None)
    }

    async fn cluster_ip(
        &self,
        service: &Name,
        held: &Held,
        text: &str,
        addresses: &mut BTreeMap<IpAddr, Address>,
        report: &mut Report,
    ) -> Result<(), Status> {
        let Some(ip) = parse_ip_sloppy(text) else {
            let message = format!("Cluster IP {text} is not a valid IP; please recreate Service");
            report.tell(held.object(service), "ClusterIPNotValid", message);
            return Ok(());
        };
        let family = Family::of(ip).name();
        if self.ranges_complete && !self.ranges.iter().any(|range| range.allocates(ip)) {
            let message = format!(
                "Cluster IP [{family}]: {ip} is not within any configured Service CIDR; please \
                 recreate service"
            );
            report.tell(held.object(service), "ClusterIPOutOfRange", message);
            return Ok(());
        }
        let (own, revision) = match addresses.get(&ip) {
            None => (false, None),
            Some(address) => {
                let own = match &address.target {
                    Target::Service(holder) if holder == service => true,
                    Target::Service(holder) => match self.services.get(holder) {
                        Some(None) => {
                            report.tell(held.object(service), UNKNOWN_ERROR, unallocatable(ip));
                            return Ok(());
                        }
                        Some(Some(other)) if other.holds(ip) => {
                            let message = format!(
                                "Cluster IP [{family}]:{ip} was assigned to multiple services; \
                                 please recreate service"
                            );
                            let object = held.object(service);
                            report.tell(object, "ClusterIPAlreadyAllocated", message);
                            return Ok(());
                        }
                        _ => false,
                    },
                    Target::Other(_) => false,
                    Target::Unknown => {
                        report.tell(held.object(service), UNKNOWN_ERROR, unallocatable(ip));
                        return Ok(());
                    }
                };
                if address.revision.is_none() || own && address.labelled {
                    return Ok(());
                }
                (own, address.revision)
            }
        };
        let repaired = match revision {
            None => self.claim(service, Some(ip), None).await,
            Some(revision) => self.hand_over(service, ip, revision).await,
        };
        match repaired {
            Ok(false) => return Ok(()),
            Ok(true) => {}
            Err(error) => {
                if (self.go_on)() {
                    report.tell(held.object(service), UNKNOWN_ERROR, unallocatable(ip));
                }
                return Err(error);
            }
        }
        addresses.insert(ip, Address::written_for(service));
        if own {
            return Ok(());
        }
        let message = if revision.is_none() {
            format!("Cluster IP [{family}]: {ip} is not allocated; repairing")
        } else {
            let (namespace, name) = service;
            format!(
                "the ClusterIP [{family}]: {ip} for Service {namespace}/{name} has a wrong \
                 reference; repairing"
            )
        };
        report.tell(held.object(service), "ClusterIPNotAllocated", message);
        Ok(())
    }

    /// Why an address nobody corrected is to be released, if it is.
    fn release_reason(&self, ip: IpAddr, address: &Address) -> Option<(&'static str, String)> {
        let service = match &address.target {
            Target::Unknown => return None,
            Target::Other(reference) => {
                let message = format!(
                    "IPAddress {ip} appears to have been modified, not referencing a Service \
                     {reference}: cleaning up"
                );
                return Some(("IPAddressNotAllocated", message));
            }
            Target::Service(service) => service,
        };
        let (namespace, name) = service;
        match self.services.get(service) {
            Some(None) => {
                let message = format!(
                    "Unable to get parent Service for IPAddress {ip} due to an unknown error"
                );
                Some((UNKNOWN_ERROR, message))
            }
            Some(Some(held)) if held.holds(ip) => None,
            Some(Some(_)) => {
                let message = format!(
                    "IPAddress: {ip} for Service {namespace}/{name} has a wrong reference; \
                     cleaning up"
                );
                Some(("IPAddressWrongReference", message))
            }
            None => {
                let age = self.now.unix().saturating_sub(address.created);
                (age > ORPHAN_GRACE_SECONDS).then(|| {
                    let message = format!(
                        "IPAddress: {ip} for Service {namespace}/{name} appears to have leaked: \
                         cleaning up"
                    );
                    ("IPAddressNotAllocated", message)
                })
            }
        }
    }

    async fn cluster_ips(
        &self,
        mut addresses: BTreeMap<IpAddr, Address>,
        report: &mut Report,
    ) -> Result<(), Status> {
        for (at, (service, held)) in self.services.iter().enumerate() {
            if !self.goes_on(at).await {
                return Ok(());
            }
            let Some(held) = held else {
                let message = "The Service cannot be read from the store; no cluster IP is \
                               released while that is so";
                report.tell(
                    object(&service.0, &service.1, "", 0),
                    UNKNOWN_ERROR,
                    message,
                );
                continue;
            };
            for text in &held.cluster_ips {
                self.cluster_ip(service, held, text, &mut addresses, report)
                    .await?;
            }
        }
        for (at, (ip, address)) in addresses.iter().enumerate() {
            if !self.goes_on(at).await {
                return Ok(());
            }
            let Some(revision) = address.revision.filter(|_| address.managed) else {
                continue;
            };
            let Some((reason, message)) = self.release_reason(*ip, address) else {
                continue;
            };
            if reason == UNKNOWN_ERROR {
                let object = object("", &ip.to_string(), &address.uid, revision);
                report.tell(object, reason, message);
            } else if self.complete
                && let Some(released) = self.release(*ip, revision).await?
            {
                report.tell(released, reason, message);
            }
        }
        Ok(())
    }

    async fn node_ports(
        &self,
        claimed: &BTreeMap<i64, u64>,
        report: &mut Report,
    ) -> Result<(), Status> {
        let range = self.registry.service_network().node_ports.clone();
        let mut used = BTreeSet::new();
        let mut out_of_range = BTreeSet::new();
        for (at, (service, held)) in self.services.iter().enumerate() {
            if !self.goes_on(at).await {
                return Ok(());
            }
            let Some(held) = held else {
                let message = "The Service cannot be read from the store; no node port is \
                               released while that is so";
                report.tell(
                    object(&service.0, &service.1, "", 0),
                    UNKNOWN_ERROR,
                    message,
                );
                continue;
            };
            for port in &held.node_ports {
                if !u16::try_from(*port).is_ok_and(|port| range.contains(&port)) {
                    out_of_range.insert(*port);
                    let message = format!(
                        "Port {port} is not within the port range {}-{}; please recreate service",
                        range.start(),
                        range.end()
                    );
                    report.tell(held.object(service), "PortOutOfRange", message);
                } else if !used.insert(*port) {
                    let message = format!(
                        "Port {port} was assigned to multiple services; please recreate service"
                    );
                    report.tell(held.object(service), "PortAlreadyAllocated", message);
                } else if !claimed.contains_key(port) {
                    match self.claim(service, None, Some(*port)).await {
                        Ok(false) => {}
                        Ok(true) => {
                            let message = format!("Port {port} is not allocated; repairing");
                            report.tell(held.object(service), "PortNotAllocated", message);
                        }
                        Err(error) => {
                            if (self.go_on)() {
                                let message = format!(
                                    "Unable to allocate port {port} due to an unknown error"
                                );
                                report.tell(held.object(service), UNKNOWN_ERROR, message);
                            }
                            return Err(error);
                        }
                    }
                }
            }
        }
        if !self.complete {
            return Ok(());
        }
        for (at, (port, revision)) in claimed.iter().enumerate() {
            if !self.goes_on(at).await {
                return Ok(());
            }
            if used.contains(port) || out_of_range.contains(port) {
                continue;
            }
            let released = Op::Delete {
                key: Plan::port_key(*port),
                last: None,
                revision_at: None,
                expect: Expect::ModRevision(*revision),
            };
            if self.commit(vec![released]).await? {
                report.errors.with(&[LEAK]).inc();
                tracing::warn!(port, "a node port no Service holds was still claimed");
            }
        }
        Ok(())
    }
}

pub(in super::super) async fn repair(
    registry: &Registry,
    now: Time,
    go_on: &(dyn Fn() -> bool + Sync),
) -> ClaimFindings {
    let read = async {
        let info = registry.resource(&SERVICES)?;
        Ok::<_, Status>((info, Claims::read(registry).await?))
    };
    let (info, claims) = match read.await {
        Ok(read) => read,
        Err(failure) => {
            metrics::CLUSTER_IP_REPAIR_FAILURES.get().inc();
            metrics::NODE_PORT_REPAIR_FAILURES.get().inc();
            return ClaimFindings {
                failure: Some(failure),
                ..ClaimFindings::default()
            };
        }
    };
    let pass = Pass {
        registry,
        info,
        now,
        go_on,
        services: claims.services,
        ranges: claims.ranges,
        complete: claims.complete,
        ranges_complete: claims.ranges_complete,
    };
    let (mut cluster_ips, mut node_ports) = (
        Report::new(&metrics::CLUSTER_IP_REPAIR_ERRORS),
        Report::new(&metrics::NODE_PORT_REPAIR_ERRORS),
    );
    let ips = pass.cluster_ips(claims.addresses, &mut cluster_ips).await;
    let ports = pass.node_ports(&claims.ports, &mut node_ports).await;
    if ips.is_err() {
        metrics::CLUSTER_IP_REPAIR_FAILURES.get().inc();
    }
    if ports.is_err() {
        metrics::NODE_PORT_REPAIR_FAILURES.get().inc();
    }
    ClaimFindings {
        cluster_ips: cluster_ips.found,
        node_ports: node_ports.found,
        failure: ips.and(ports).err(),
    }
}

impl Registry {
    /// Gives every Service the claims on the cluster IPs and node ports it holds, takes
    /// away those that no Service holds, and says what was wrong. Ends early once `go_on`
    /// says no: it is asked before every object.
    pub async fn repair_service_claims(&self, go_on: &(dyn Fn() -> bool + Sync)) -> ClaimFindings {
        repair(self, crate::registry::now(), go_on).await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[test]
    fn node_ports_of_a_service_as_upstream() {
        let (tcp, udp) = ("TCP", "UDP");
        type Case<'a> = (&'a [(i64, &'a str)], i64, &'a [i64]);
        let cases: [Case<'_>; 7] = [
            (&[(111, tcp), (112, udp), (113, udp)], 0, &[111, 112, 113]),
            (&[(111, tcp), (111, tcp), (112, udp)], 0, &[111, 111, 112]),
            (&[(111, udp), (111, udp), (112, tcp)], 0, &[111, 111, 112]),
            (&[(111, tcp), (112, tcp), (111, udp)], 0, &[111, 112]),
            (&[(111, tcp), (112, udp)], 113, &[111, 112, 113]),
            (&[(111, udp), (112, tcp)], 111, &[111, 112]),
            (&[(111, udp), (112, tcp)], 112, &[111, 112, 112]),
        ];
        for (ports, health, expected) in cases {
            let ports: Vec<Value> = ports
                .iter()
                .map(|(port, protocol)| json!({"nodePort": port, "protocol": protocol}))
                .collect();
            let service =
                json!({"metadata": {}, "spec": {"ports": ports, "healthCheckNodePort": health}});
            let read: StoredService = serde_json::from_value(service).unwrap();
            assert_eq!(read.spec.node_ports(), expected);
        }
    }
}
