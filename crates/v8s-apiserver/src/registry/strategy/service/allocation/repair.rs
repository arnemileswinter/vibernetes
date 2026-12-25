//! Compares what every Service holds with the claims on cluster IPs and node ports.
//!
//! A claim commits with the Service it is for, so the two differ only where somebody wrote
//! past the Service: deleted or changed an `IPAddress`, or gave the servers other ranges.
//! Everything is read at one revision, and a repair commits only if the claim still is as
//! it was read; what changed meanwhile is for the next pass.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use bytes::Bytes;
use serde_json::json;
use v8s_api::ident::GroupVersionResource;
use v8s_api::meta::ObjectMeta;
use v8s_api::status::Status;
use v8s_api::time::Time;
use v8s_api::value::Value;
use v8s_store::{Expect, KeyValue, Op, Page, Range, TxnError};

use super::super::{HEADLESS, cluster_ips, health_check_node_port, node_port, spec};
use super::{Family, IP_ADDRESSES, NODE_PORT_PREFIX, Plan, Pool, SERVICE_CIDRS};
use crate::registry::strategy::apimachinery::{parse_cidr_sloppy, parse_ip_sloppy};
use crate::registry::strategy::{Context, access};
use crate::registry::write::encode;
use crate::registry::{Registry, parse_stored, store_error, stored_meta, system_user};

static SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");

const FAMILY_LABEL: &str = "ipaddress.kubernetes.io/ip-family";
const MANAGED_BY_LABEL: &str = "ipaddress.kubernetes.io/managed-by";
const ALLOCATOR: &str = "ipallocator.k8s.io";
/// How long an address may name a Service that does not exist.
const ORPHAN_GRACE_SECONDS: i64 = 60;
/// Services read before others get a turn.
const CHUNK: usize = 64;

/// Something that was wrong with a claim, to be told in an Event on `object`.
#[derive(Debug, Clone)]
pub struct ClaimFinding {
    pub object: ObjectMeta,
    pub reason: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct ClaimFindings {
    pub cluster_ips: Vec<ClaimFinding>,
    pub node_ports: Vec<ClaimFinding>,
}

/// Namespace and name of a Service.
type Name = (String, String);

struct Held {
    stored: Bytes,
    cluster_ips: Vec<String>,
    node_ports: Vec<i64>,
}

/// The node ports of a Service. Ports of different protocols may share one; one that is
/// there twice for the same protocol is there twice in the result.
fn claimed_node_ports(service: &Value) -> Vec<i64> {
    let mut seen: Vec<(i64, &str)> = Vec::new();
    let mut claimed = Vec::new();
    let ports = access::list(spec(service), "ports")
        .iter()
        .map(|port| (node_port(port), access::string(port, "protocol")));
    for (port, protocol) in ports.filter(|(port, _)| *port != 0) {
        let shared = seen.iter().any(|(other, _)| *other == port);
        if !shared || seen.contains(&(port, protocol)) {
            claimed.push(port);
        }
        seen.push((port, protocol));
    }
    let health = health_check_node_port(service);
    let shared = seen.iter().any(|(other, _)| *other == health);
    if health != 0 && (!shared || seen.contains(&(health, "TCP"))) {
        claimed.push(health);
    }
    claimed
}

impl Held {
    fn read(item: &KeyValue) -> Result<(Name, Self), Status> {
        let service = parse_stored(&item.value.bytes)?;
        let meta = stored_meta(&item.value.bytes)?;
        let held = match access::string(spec(&service), "clusterIP") {
            "" | HEADLESS => Vec::new(),
            _ => cluster_ips(&service)
                .into_iter()
                .map(str::to_owned)
                .collect(),
        };
        Ok((
            (meta.namespace.into(), meta.name.into()),
            Self {
                stored: item.value.bytes.clone(),
                cluster_ips: held,
                node_ports: claimed_node_ports(&service),
            },
        ))
    }

    fn holds(&self, ip: IpAddr) -> bool {
        self.cluster_ips
            .iter()
            .any(|held| parse_ip_sloppy(held) == Some(ip))
    }
}

struct Address {
    /// Nothing once this pass has written it.
    stored: Option<KeyValue>,
    /// The Service it is for, if it is for one.
    service: Option<Name>,
    /// What it is for, as an Event shows it.
    reference: String,
    managed: bool,
    labelled: bool,
    created: Option<Time>,
}

impl Address {
    fn read(item: KeyValue) -> Result<Option<(IpAddr, Self)>, Status> {
        let object = parse_stored(&item.value.bytes)?;
        let meta = stored_meta(&item.value.bytes)?;
        let Ok(ip) = meta.name.parse::<IpAddr>() else {
            return Ok(None);
        };
        let parent = access::field(spec(&object), "parentRef").unwrap_or(&Value::Null);
        let [group, resource, namespace, name] =
            ["group", "resource", "namespace", "name"].map(|key| access::string(parent, key));
        let label = |key: &str, value: &str| meta.labels.get(key) == Some(value);
        let managed = label(MANAGED_BY_LABEL, ALLOCATOR);
        let address = Self {
            service: (group.is_empty() && resource == "services")
                .then(|| (namespace.to_owned(), name.to_owned())),
            reference: format!(
                "&ParentReference{{Group:{group},Resource:{resource},Namespace:{namespace},\
                 Name:{name},}}"
            ),
            managed,
            labelled: managed && label(FAMILY_LABEL, Family::of(ip).name()),
            created: meta.creation_timestamp,
            stored: Some(item),
        };
        Ok(Some((ip, address)))
    }

    fn written_for(service: &Name) -> Self {
        Self {
            stored: None,
            service: Some(service.clone()),
            reference: String::new(),
            managed: true,
            labelled: true,
            created: None,
        }
    }
}

fn read(registry: &Registry, prefix: &[u8], revision: Option<u64>) -> Result<Page, Status> {
    let range = Range {
        prefix,
        revision,
        ..Range::default()
    };
    registry
        .store()
        .range(range)
        .map_err(Status::internal_error)
}

fn finding(
    stored: &[u8],
    reason: &'static str,
    message: impl Into<String>,
) -> Result<ClaimFinding, Status> {
    let (object, message) = (stored_meta(stored)?, message.into());
    tracing::warn!(namespace = %object.namespace, name = %object.name, reason, "{message}");
    Ok(ClaimFinding {
        object,
        reason,
        message,
    })
}

/// Makes the address the one of `service`. It is claimed all the while.
fn hand_over(address: &KeyValue, ip: IpAddr, service: &Name) -> Result<Op, Status> {
    let mut object = parse_stored(&address.value.bytes)?;
    let (namespace, name) = service;
    object["spec"]["parentRef"] =
        json!({"resource": "services", "namespace": namespace, "name": name});
    let labels = &mut object["metadata"]["labels"];
    labels[FAMILY_LABEL] = Family::of(ip).name().into();
    labels[MANAGED_BY_LABEL] = ALLOCATOR.into();
    let encoding = encode(&object)?;
    Ok(Op::Put {
        key: address.key.clone(),
        value: encoding.bytes.clone(),
        revision_at: Some(encoding.rv_offset),
        expect: Expect::ModRevision(address.value.mod_revision),
        ttl: None,
    })
}

fn release(address: &KeyValue) -> Result<Op, Status> {
    let encoding = encode(&parse_stored(&address.value.bytes)?)?;
    Ok(Op::Delete {
        key: address.key.clone(),
        last: Some(encoding.bytes.clone()),
        revision_at: Some(encoding.rv_offset),
        expect: Expect::ModRevision(address.value.mod_revision),
    })
}

/// Whether the claim was still as it had been read.
async fn commit(registry: &Registry, ops: Vec<Op>) -> Result<bool, Status> {
    match registry.commit(ops).await {
        Ok(_) => Ok(true),
        Err(TxnError::Conflict { .. }) => Ok(false),
        Err(error) => Err(store_error(&error)),
    }
}

/// One pass over all Services and all claims.
struct Pass<'a> {
    ctx: &'a Context<'a>,
    services: BTreeMap<Name, Held>,
    findings: ClaimFindings,
}

impl Pass<'_> {
    fn claim(
        &self,
        service: &Name,
        ip: Option<IpAddr>,
        port: Option<i64>,
    ) -> Result<Vec<Op>, Status> {
        let (namespace, name) = service;
        let plan = Plan {
            ctx: self.ctx,
            claimed_ips: ip.map(|ip| (Family::of(ip), ip)).into_iter().collect(),
            released_ips: Vec::new(),
            claimed_ports: port.into_iter().collect(),
            released_ports: Vec::new(),
        };
        plan.ops(&json!({"metadata": {"namespace": namespace, "name": name}}))
    }

    async fn cluster_ips(
        &mut self,
        pools: &[Pool],
        mut addresses: BTreeMap<IpAddr, Address>,
    ) -> Result<(), Status> {
        let registry = self.ctx.registry;
        let mut found = Vec::new();
        for (service, held) in &self.services {
            let (namespace, name) = service;
            for text in &held.cluster_ips {
                let Some(ip) = parse_ip_sloppy(text) else {
                    let message =
                        format!("Cluster IP {text} is not a valid IP; please recreate Service");
                    found.push(finding(&held.stored, "ClusterIPNotValid", message)?);
                    continue;
                };
                let family = Family::of(ip).name();
                if !pools.iter().any(|pool| pool.allocates(ip)) {
                    let message = format!(
                        "Cluster IP [{family}]: {ip} is not within any configured Service CIDR; \
                         please recreate service"
                    );
                    found.push(finding(&held.stored, "ClusterIPOutOfRange", message)?);
                    continue;
                }
                let Some(address) = addresses.get(&ip) else {
                    let claim = self.claim(service, Some(ip), None)?;
                    if commit(registry, claim).await? {
                        addresses.insert(ip, Address::written_for(service));
                        let message =
                            format!("Cluster IP [{family}]: {ip} is not allocated; repairing");
                        found.push(finding(&held.stored, "ClusterIPNotAllocated", message)?);
                    }
                    continue;
                };
                let own = address.service.as_ref() == Some(service);
                let holder = address.service.as_ref();
                let holder = holder.and_then(|holder| self.services.get(holder));
                if !own && holder.is_some_and(|holder| holder.holds(ip)) {
                    let message = format!(
                        "Cluster IP [{family}]:{ip} was assigned to multiple services; please \
                         recreate service"
                    );
                    found.push(finding(&held.stored, "ClusterIPAlreadyAllocated", message)?);
                    continue;
                }
                let Some(stored) = address.stored.as_ref() else {
                    continue;
                };
                if own && address.labelled {
                    continue;
                }
                let handed_over = hand_over(stored, ip, service)?;
                if commit(registry, vec![handed_over]).await? {
                    addresses.insert(ip, Address::written_for(service));
                    if !own {
                        let message = format!(
                            "the ClusterIP [{family}]: {ip} for Service {namespace}/{name} has \
                             a wrong reference; repairing"
                        );
                        found.push(finding(&held.stored, "ClusterIPNotAllocated", message)?);
                    }
                }
            }
        }
        for (ip, address) in &addresses {
            let Some(stored) = address.stored.as_ref().filter(|_| address.managed) else {
                continue;
            };
            let (reason, message) = match &address.service {
                None => (
                    "IPAddressNotAllocated",
                    format!(
                        "IPAddress {ip} appears to have been modified, not referencing a \
                         Service {}: cleaning up",
                        address.reference
                    ),
                ),
                Some(service) => {
                    let (namespace, name) = service;
                    match self.services.get(service) {
                        Some(held) if held.holds(*ip) => continue,
                        Some(_) => (
                            "IPAddressWrongReference",
                            format!(
                                "IPAddress: {ip} for Service {namespace}/{name} has a wrong \
                                 reference; cleaning up"
                            ),
                        ),
                        None => {
                            let created = address.created.map_or(0, Time::unix);
                            if self.ctx.now.unix().saturating_sub(created) <= ORPHAN_GRACE_SECONDS {
                                continue;
                            }
                            (
                                "IPAddressNotAllocated",
                                format!(
                                    "IPAddress: {ip} for Service {namespace}/{name} appears to \
                                     have leaked: cleaning up"
                                ),
                            )
                        }
                    }
                }
            };
            if commit(registry, vec![release(stored)?]).await? {
                found.push(finding(&stored.value.bytes, reason, message)?);
            }
        }
        self.findings.cluster_ips = found;
        Ok(())
    }

    async fn node_ports(&mut self, markers: &[KeyValue]) -> Result<(), Status> {
        let registry = self.ctx.registry;
        let range = registry.service_network().node_ports.clone();
        let port_of = |marker: &KeyValue| {
            let text = marker.key.strip_prefix(NODE_PORT_PREFIX.as_bytes())?;
            std::str::from_utf8(text).ok()?.parse::<i64>().ok()
        };
        let claimed: BTreeSet<i64> = markers.iter().filter_map(port_of).collect();
        let mut used = BTreeSet::new();
        let mut out_of_range = BTreeSet::new();
        let mut found = Vec::new();
        for (service, held) in &self.services {
            for port in &held.node_ports {
                if !u16::try_from(*port).is_ok_and(|port| range.contains(&port)) {
                    out_of_range.insert(*port);
                    let message = format!(
                        "Port {port} is not within the port range {}-{}; please recreate service",
                        range.start(),
                        range.end()
                    );
                    found.push(finding(&held.stored, "PortOutOfRange", message)?);
                } else if !used.insert(*port) {
                    let message = format!(
                        "Port {port} was assigned to multiple services; please recreate service"
                    );
                    found.push(finding(&held.stored, "PortAlreadyAllocated", message)?);
                } else if !claimed.contains(port) {
                    let claim = self.claim(service, None, Some(*port))?;
                    if commit(registry, claim).await? {
                        let message = format!("Port {port} is not allocated; repairing");
                        found.push(finding(&held.stored, "PortNotAllocated", message)?);
                    }
                }
            }
        }
        for marker in markers {
            let Some(port) = port_of(marker) else {
                continue;
            };
            if used.contains(&port) || out_of_range.contains(&port) {
                continue;
            }
            let released = Op::Delete {
                key: marker.key.clone(),
                last: None,
                revision_at: None,
                expect: Expect::ModRevision(marker.value.mod_revision),
            };
            if commit(registry, vec![released]).await? {
                tracing::warn!(port, "a node port no Service holds was still claimed");
            }
        }
        self.findings.node_ports = found;
        Ok(())
    }
}

pub(in super::super) async fn repair(
    registry: &Registry,
    now: Time,
) -> Result<ClaimFindings, Status> {
    let info = registry.resource(&SERVICES)?;
    let user = system_user("system:apiserver");
    let ctx = Context {
        registry,
        info: &info,
        user: &user,
        verb: "update",
        subresource: None,
        now,
    };
    let page = read(registry, &info.prefix(None), None)?;
    let revision = Some(page.revision);
    let mut services = BTreeMap::new();
    for chunk in page.items.chunks(CHUNK) {
        for item in chunk {
            // One that cannot be read could hold any claim, so nothing is repaired then.
            let (name, held) = Held::read(item)?;
            services.insert(name, held);
        }
        tokio::task::yield_now().await;
    }
    let cidrs = registry.resource(&SERVICE_CIDRS)?.prefix(None);
    let mut pools = Vec::new();
    for item in read(registry, &cidrs, revision)?.items {
        let object = parse_stored(&item.value.bytes)?;
        let ranges = access::strings(spec(&object), "cidrs").filter_map(parse_cidr_sloppy);
        pools.extend(ranges.map(|(_, cidr)| Pool::new(cidr)));
    }
    let stored = registry.resource(&IP_ADDRESSES)?.prefix(None);
    let mut addresses = BTreeMap::new();
    for item in read(registry, &stored, revision)?.items {
        addresses.extend(Address::read(item)?);
    }
    let markers = read(registry, NODE_PORT_PREFIX.as_bytes(), revision)?.items;

    let mut pass = Pass {
        ctx: &ctx,
        services,
        findings: ClaimFindings::default(),
    };
    pass.cluster_ips(&pools, addresses).await?;
    pass.node_ports(&markers).await?;
    Ok(pass.findings)
}

impl Registry {
    /// Gives every Service the claims on the cluster IPs and node ports it holds, takes
    /// away those that no Service holds, and says what was wrong.
    ///
    /// # Errors
    /// When something cannot be read or the store refuses a write; what is repaired by
    /// then stays repaired.
    pub async fn repair_service_claims(&self) -> Result<ClaimFindings, Status> {
        repair(self, crate::registry::now()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_ports_of_a_service_as_upstream() {
        let (tcp, udp) = ("TCP", "UDP");
        let cases: [(&[(i64, &str)], i64, &[i64]); 7] = [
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
            let service = json!({"spec": {"ports": ports, "healthCheckNodePort": health}});
            assert_eq!(claimed_node_ports(&service), expected, "{service}");
        }
    }
}
