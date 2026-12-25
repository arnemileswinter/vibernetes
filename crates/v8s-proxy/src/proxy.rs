//! The proxy's loop: follow the API, keep the kernel's tables in step.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use v8s_api::client::{Client, ListWatch, ListWatchEvent, ListWatchOptions, Object, WriteOptions};
use v8s_api::contain::contained;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::time::MicroTime;

use crate::cache::{ServiceName, State};
use crate::conntrack::{self, Conntrack, Frontends, Netlink};
use crate::healthcheck::HealthChecks;
use crate::latency::Waiting;
use crate::listeners::{At, Listeners};
use crate::nft::{Nft, NftCommand, NftError};
use crate::plan::{self, Dataplane, Plan, Wanted};
use crate::proxy_health;
use crate::ruleset::{self, Cidr, Family, Name, Op, Ruleset};
use crate::status::{Status, unix_seconds};
use crate::tables::{Owner, Stage, TableId, Tables};
use crate::transaction::{replace, rewrite, transaction};

/// Set to `true` to stop the proxy.
pub type Shutdown = watch::Receiver<bool>;

/// Every rule and element is rewritten this often, to repair a table that something else
/// has touched.
const FULL_SYNC_PERIOD: Duration = Duration::from_secs(300);
/// A chain is deleted no sooner than this after its last reference went away; older
/// kernels release the reference late.
const STALE_CHAIN_GRACE: Duration = Duration::from_secs(1);
/// Events buffered between the watches and the loop; the watches wait when it is full.
const EVENT_BUFFER: usize = 64;
const WATCH_BACKOFF_MIN: Duration = Duration::from_secs(1);
const WATCH_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// Services and slices that another proxy handles, or that are headless.
const PROXIED: &str = "!service.kubernetes.io/service-proxy-name,!service.kubernetes.io/headless";

const SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");
const SLICES: GroupVersionResource =
    GroupVersionResource::from_static("discovery.k8s.io", "v1", "endpointslices");
const EVENTS: GroupVersionResource =
    GroupVersionResource::from_static("events.k8s.io", "v1", "events");
const NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
const SERVICE_CIDRS: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "servicecidrs");

/// Which of the node's addresses accept node ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePortAddresses {
    /// The node's primary address of each family.
    Primary,
    /// Local addresses inside the network.
    Cidr(Cidr),
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// The name of this node's Node object.
    pub node_name: String,
    /// The node's primary address of each family to proxy for: one or two addresses.
    pub node_ips: Vec<IpAddr>,
    /// Empty: every local address, IPv4 loopback addresses for the node itself, but not ::1.
    pub node_port_addresses: Vec<NodePortAddresses>,
    /// The dataplane is written at most this often; changes in between are batched.
    pub min_sync_period: Duration,
    /// A failed sync is retried after this long. Twice this is the time a change may wait
    /// before the proxy reports itself unhealthy.
    pub sync_period: Duration,
    /// The bit of the packet mark that requests masquerading. No other component may use
    /// it.
    pub masquerade_bit: u8,
    /// Where `/healthz` and `/livez` of the proxy answer anyone, without TLS; nowhere when
    /// `None`.
    pub healthz_address: Option<SocketAddr>,
    /// Where the proxy reports health and counters; the caller keeps a clone.
    pub status: Arc<Status>,
    /// Tells the proxy when to look whether its tables are still there. The caller keeps a
    /// clone and has it [followed](Tables::follow).
    pub tables: Arc<Tables>,
    /// What the node itself answers on, shared with the pod network.
    pub listeners: Arc<Listeners>,
}

impl ProxyConfig {
    #[must_use]
    pub fn new(node_name: impl Into<String>, node_ips: Vec<IpAddr>) -> Self {
        Self {
            node_name: node_name.into(),
            node_ips,
            node_port_addresses: Vec::new(),
            min_sync_period: Duration::from_secs(1),
            sync_period: Duration::from_secs(30),
            masquerade_bit: 14,
            healthz_address: None,
            status: Arc::new(Status::new()),
            tables: Arc::new(Tables::default()),
            listeners: Arc::new(Listeners::default()),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("node name is empty")]
    NoNodeName,
    #[error("node addresses must be one per address family, at least one")]
    NodeIps,
    #[error("masquerade bit {0} is not a bit of a 32-bit mark")]
    MasqueradeBit(u8),
    #[error("the minimum sync period exceeds the sync period")]
    SyncPeriods,
    #[error("node ports cannot be limited to loopback addresses")]
    LoopbackNodePorts,
}

fn dataplanes(config: &ProxyConfig) -> Result<Vec<Dataplane>, ConfigError> {
    if config.node_name.is_empty() {
        return Err(ConfigError::NoNodeName);
    }
    let families: Vec<Family> = config.node_ips.iter().map(Family::of).collect();
    if families.is_empty()
        || families.len() > 2
        || (families.len() == 2 && families[0] == families[1])
    {
        return Err(ConfigError::NodeIps);
    }
    if config.masquerade_bit >= 32 {
        return Err(ConfigError::MasqueradeBit(config.masquerade_bit));
    }
    if config.min_sync_period > config.sync_period {
        return Err(ConfigError::SyncPeriods);
    }
    let node_port_addresses = if config.node_port_addresses.is_empty() {
        None
    } else {
        let nets: Vec<Cidr> = config
            .node_port_addresses
            .iter()
            .flat_map(|addresses| match addresses {
                NodePortAddresses::Primary => {
                    config.node_ips.iter().copied().map(Cidr::host).collect()
                }
                NodePortAddresses::Cidr(net) => vec![*net],
            })
            .collect();
        let loopback = [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        if nets
            .iter()
            .any(|net| !net.is_zero() && loopback.iter().any(|ip| net.contains(*ip)))
        {
            return Err(ConfigError::LoopbackNodePorts);
        }
        Some(nets)
    };
    Ok(config
        .node_ips
        .iter()
        .map(|ip| Dataplane {
            family: Family::of(ip),
            mark: 1 << config.masquerade_bit,
            node_ip: Some(*ip),
            node_port_addresses: node_port_addresses.clone(),
            runtime_port: None,
            own_ports: config.listeners.own().clone(),
        })
        .collect())
}

/// Runs the service proxy for this node until `shutdown`. The tables stay in the kernel
/// afterwards, so services keep working while the agent restarts.
///
/// # Errors
/// When `config` is invalid. Failures at run time are retried, never returned.
pub async fn run(
    client: Arc<dyn Client>,
    config: ProxyConfig,
    shutdown: Shutdown,
) -> Result<(), ConfigError> {
    run_with(
        client,
        config,
        shutdown,
        Box::new(NftCommand),
        Arc::new(Netlink),
    )
    .await
}

#[derive(Debug, Clone, Copy)]
enum Source {
    Services,
    Slices,
    Node,
    ServiceCidrs,
}

async fn follow(
    mut watch: ListWatch,
    source: Source,
    events: mpsc::Sender<(Source, ListWatchEvent)>,
) {
    let mut backoff = WATCH_BACKOFF_MIN;
    loop {
        match watch.next().await {
            Ok(event) => {
                backoff = WATCH_BACKOFF_MIN;
                if events.send((source, event)).await.is_err() {
                    return;
                }
            }
            Err(status) => {
                tracing::warn!(
                    resource = watch.scope().gvr.resource.as_str(),
                    reason = ?status.reason,
                    "watch failed; retrying"
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(WATCH_BACKOFF_MAX);
            }
        }
    }
}

struct FamilyState {
    dataplane: Dataplane,
    /// The table as the kernel has it, as far as the proxy knows; `None` when unknown.
    applied: Option<Ruleset>,
    /// The table `applied` went into.
    written: TableId,
    /// Something else took the table away and it is not back yet.
    lost: bool,
    /// Emptied chains awaiting deletion, with the time they were emptied.
    stale_chains: BTreeMap<Name, Instant>,
    last_full_sync: Instant,
    force_full_sync: bool,
    /// Whether a table of unknown content is to be rewritten in place, not replaced.
    adopt: bool,
    frontends: Option<Frontends>,
}

struct Proxy {
    state: State,
    families: Vec<FamilyState>,
    nft: Box<dyn Nft>,
    conntrack: Arc<dyn Conntrack>,
    health_checks: HealthChecks,
    status: Arc<Status>,
    owner: Owner,
    runtime_streams: watch::Receiver<Option<SocketAddr>>,
    host_ports: watch::Receiver<BTreeSet<(u16, At)>>,
    client: Arc<dyn Client>,
    node_name: String,
    /// Refusals that already have their Event.
    reported: BTreeSet<plan::Rejected>,
    waiting: Waiting,
}

impl Proxy {
    /// Applies a watch event to the cache; true when the dataplane may have to change.
    fn observe(&mut self, source: Source, event: &ListWatchEvent) -> bool {
        let state = &mut self.state;
        let timed: Vec<&Object> = match (source, event) {
            (Source::Slices, ListWatchEvent::Replace(objects)) => objects
                .iter()
                .filter(|object| self.waiting.is_timed(object) && state.is_new_slice(object))
                .collect(),
            (Source::Slices, ListWatchEvent::Apply(object)) => vec![object],
            _ => Vec::new(),
        };
        let changed = match (source, event) {
            (Source::Services, ListWatchEvent::Replace(objects)) => state.replace_services(objects),
            (Source::Services, ListWatchEvent::Apply(object)) => state.apply_service(object),
            (Source::Services, ListWatchEvent::Delete(object)) => state.delete_service(object),
            (Source::Slices, ListWatchEvent::Replace(objects)) => state.replace_slices(objects),
            (Source::Slices, ListWatchEvent::Apply(object)) => state.apply_slice(object),
            (Source::Slices, ListWatchEvent::Delete(object)) => state.delete_slice(object),
            (Source::Node, ListWatchEvent::Replace(objects)) => state.replace_nodes(objects),
            (Source::Node, ListWatchEvent::Apply(object)) => state.apply_node(object),
            (Source::Node, ListWatchEvent::Delete(object)) => state.delete_node(object),
            (Source::ServiceCidrs, ListWatchEvent::Replace(objects)) => {
                state.replace_service_cidrs(objects)
            }
            (Source::ServiceCidrs, ListWatchEvent::Apply(object)) => {
                state.apply_service_cidr(object)
            }
            (Source::ServiceCidrs, ListWatchEvent::Delete(object)) => {
                state.delete_service_cidr(object)
            }
        };
        if matches!(source, Source::Node) {
            self.status.set_node_eligible(self.state.node_eligible);
        }
        if changed {
            for slice in timed {
                self.waiting.changed(slice);
            }
            if let (Source::Slices, ListWatchEvent::Delete(slice)) = (source, event) {
                self.waiting.deleted(slice);
            }
            self.status.update(|metrics| match source {
                Source::Services => metrics.sync_proxy_rules_service_changes_total += 1,
                Source::Slices => metrics.sync_proxy_rules_endpoint_changes_total += 1,
                Source::Node | Source::ServiceCidrs => {}
            });
        }
        changed
    }

    async fn sync_family(
        nft: &mut dyn Nft,
        status: &Status,
        family: &mut FamilyState,
        plan: &Plan,
    ) -> Result<bool, NftError> {
        let start = Instant::now();
        let (family_id, mark) = (family.dataplane.family, family.dataplane.mark);

        let expired: Vec<Name> = family
            .stale_chains
            .iter()
            .filter(|(_, since)| start.duration_since(**since) >= STALE_CHAIN_GRACE)
            .map(|(name, _)| name.clone())
            .collect();
        if !expired.is_empty() {
            let ops: Vec<Op<'_>> = expired.iter().map(Op::DeleteChain).collect();
            if let Err(error) = nft.run(family_id, mark, &ops).await {
                // The table is not what the proxy thinks it is; start it over.
                tracing::warn!(%error, "cannot delete stale chains; rebuilding the table");
                status.update(|m| m.sync_proxy_rules_nftables_cleanup_failures_total += 1);
                family.applied = None;
            }
            family.stale_chains.clear();
        }

        let full = family.applied.is_some()
            && (family.force_full_sync
                || start.duration_since(family.last_full_sync) >= FULL_SYNC_PERIOD);
        // What an earlier proxy left is rewritten in place, so that clients stay with the
        // endpoints their affinity gave them; a table that cannot be is replaced.
        let found = match &family.applied {
            None if family.adopt => nft.existing(family_id).await,
            _ => None,
        };
        let rewritten = match (&family.applied, &found) {
            (Some(applied), _) if full => rewrite(&applied.into(), &plan.ruleset),
            (None, Some(found)) => rewrite(&found.into(), &plan.ruleset),
            _ => None,
        };
        let in_place = rewritten.is_some();
        let everything = in_place || family.applied.is_none();
        let tx = match (rewritten, &family.applied) {
            (Some(tx), _) => tx,
            (None, Some(applied)) => transaction(Some(applied), &plan.ruleset, false),
            (None, None) => replace(&plan.ruleset),
        };
        for piece in tx.pieces(family_id, mark) {
            if let Err(error) = nft.run(family_id, mark, piece).await {
                // A piece that failed changed nothing, but earlier ones did. Write
                // everything next; if that was already the attempt, replace the table.
                if everything {
                    family.applied = None;
                    if in_place {
                        family.adopt = false;
                    }
                } else {
                    family.force_full_sync = true;
                }
                return Err(error);
            }
        }
        family.adopt = true;
        if family.applied.is_none() {
            family.stale_chains.clear();
            family.written = nft.table(family_id);
        }
        for name in tx.stale_chains {
            family.stale_chains.insert(name, start);
        }
        family
            .stale_chains
            .retain(|name, _| !plan.ruleset.chains.contains_key(name));
        family.applied = Some(plan.ruleset.clone());
        if everything {
            family.last_full_sync = start;
            family.force_full_sync = false;
        }
        Ok(everything)
    }

    /// Looks for tables that something else took away; true when one is not back yet.
    fn note_losses(&mut self) -> bool {
        for family in &mut self.families {
            let table = self.nft.table(family.dataplane.family);
            if family.applied.is_some() && table.lost_since(family.written) {
                family.lost = true;
                family.applied = None;
                family.stale_chains.clear();
                // Flows that began without the table are translated to nowhere.
                family.frontends = None;
            }
        }
        self.families.iter().any(|family| family.lost)
    }

    /// Brings every family's table in line with the cache. False when any failed.
    async fn sync(&mut self) -> bool {
        let look = self.owner.look();
        if self.note_losses() && !self.owner.turn().await {
            tracing::error!("the node's other nftables tables are not back; services wait");
            self.status.queued();
            self.owner.postpone();
            return false;
        }
        let ok = self.write().await;
        if ok {
            self.owner.finish(look);
        } else if self.families.iter().any(|family| family.lost) {
            self.owner.postpone();
        }
        ok
    }

    /// After a sync that broke off anywhere: nobody knows what the tables hold, so they
    /// are read and rewritten in place next.
    fn start_over(&mut self) {
        for family in &mut self.families {
            family.applied = None;
            family.adopt = true;
            self.status.failed(family.dataplane.family);
        }
    }

    async fn write(&mut self) -> bool {
        let start = Instant::now();
        let mut ok = true;
        let mut any_full = false;
        let mut health_checks = BTreeMap::new();
        let (mut internal, mut external) = (0, 0);
        let mut rejected = BTreeSet::new();
        let runtime_port = self
            .runtime_streams
            .borrow_and_update()
            .map(|address| address.port());
        for family in &mut self.families {
            family.dataplane.runtime_port = runtime_port;
            let plan = plan::plan(&family.dataplane, &self.state);
            match Self::sync_family(&mut *self.nft, &self.status, family, &plan).await {
                Ok(full) => {
                    any_full |= full;
                    self.status.written(family.dataplane.family);
                    if std::mem::take(&mut family.lost) {
                        self.owner
                            .recovered(&ruleset::table(family.dataplane.family));
                    }
                }
                Err(error) => {
                    tracing::error!(family = ?family.dataplane.family, %error, "sync failed");
                    self.status.failed(family.dataplane.family);
                    self.status
                        .update(|m| m.sync_proxy_rules_nftables_sync_failures_total += 1);
                    ok = false;
                    continue;
                }
            }
            tracing::debug!(
                family = ?family.dataplane.family,
                service_ports = plan.service_ports,
                endpoints = plan.endpoints,
                "synced"
            );
            rejected.extend(plan.rejected.iter().cloned());
            internal += plan.no_local_endpoints_internal;
            external += plan.no_local_endpoints_external;
            for (service, check) in plan.health_checks {
                health_checks
                    .entry(service)
                    .and_modify(|known: &mut plan::HealthCheck| {
                        known.local_endpoints = known.local_endpoints.max(check.local_endpoints);
                    })
                    .or_insert(check);
            }
            if family.frontends.as_ref() != Some(&plan.frontends) {
                let previous = family.frontends.replace(plan.frontends.clone());
                Self::clean_conntrack(
                    &self.conntrack,
                    &self.status,
                    family.dataplane.family,
                    plan.frontends,
                    previous,
                )
                .await;
            }
        }
        let host_ports = self.host_ports.borrow_and_update().clone();
        for (service, check) in &health_checks {
            for (port, at) in host_ports.iter().filter(|(port, _)| *port == check.port) {
                rejected.insert(plan::Rejected {
                    service: service.clone(),
                    wanted: Wanted::HealthCheck(*port, *at),
                    reason: "is the host port of a pod there",
                });
            }
        }
        let elapsed = start.elapsed().as_secs_f64();
        let programmed = if ok {
            self.waiting.finish(unix_seconds())
        } else {
            Vec::new()
        };
        self.status.update(|m| {
            m.sync_proxy_rules_duration_seconds.observe(elapsed);
            if any_full {
                m.sync_full_proxy_rules_duration_seconds.observe(elapsed);
            } else {
                m.sync_partial_proxy_rules_duration_seconds.observe(elapsed);
            }
            for seconds in programmed {
                m.network_programming_duration_seconds.observe(seconds);
            }
            if ok {
                m.sync_proxy_rules_last_timestamp_seconds = unix_seconds();
                m.sync_proxy_rules_no_local_endpoints_internal = internal;
                m.sync_proxy_rules_no_local_endpoints_external = external;
            }
        });
        if ok {
            for (service, port, error) in self.health_checks.sync(&health_checks).await {
                let node = &self.node_name;
                let note =
                    format!("node {node} failed to start the health check on port {port}: {error}");
                let reason = "FailedToStartServiceHealthcheck";
                Self::report(&*self.client, node, &service, reason, "Listen", note).await;
            }
            for refusal in rejected.difference(&self.reported) {
                let node = &self.node_name;
                let why = refusal.reason;
                let (reason, note) = match refusal.wanted {
                    Wanted::Address(address) => (
                        "AddressRefused",
                        format!("address {address} is not served: it {why}"),
                    ),
                    Wanted::NodePort(port) => (
                        "NodePortRefused",
                        format!("node port {port} is not served on node {node}: it {why}"),
                    ),
                    Wanted::HealthCheck(port, at) => (
                        "HealthCheckPortTaken",
                        format!(
                            "health check node port {port} is not answered at {at} of node {node}: \
                             it {why}"
                        ),
                    ),
                };
                let service = &refusal.service;
                Self::report(&*self.client, node, service, reason, "Sync", note).await;
            }
            self.reported = rejected;
        }
        ok
    }

    /// Tells the service's owner what this node does not do for it.
    async fn report(
        client: &dyn Client,
        node: &str,
        service: &ServiceName,
        reason: &str,
        action: &str,
        note: String,
    ) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let time = MicroTime::from_unix(
            i64::try_from(now.as_secs()).unwrap_or(i64::MAX),
            now.subsec_nanos(),
        );
        let event = serde_json::json!({
            "apiVersion": "events.k8s.io/v1",
            "kind": "Event",
            "metadata": {
                "namespace": &*service.namespace,
                "name": format!("{}.{:x}", service.name, now.as_nanos()),
            },
            "regarding": {
                "apiVersion": "v1",
                "kind": "Service",
                "namespace": &*service.namespace,
                "name": &*service.name,
            },
            "type": "Warning",
            "reason": reason,
            "action": action,
            "note": note,
            "eventTime": time.to_string(),
            "reportingController": "vibernetes-proxy",
            "reportingInstance": node,
        });
        let scope = ResourceScope::namespaced(EVENTS, &*service.namespace);
        let body = Bytes::from(event.to_string());
        let created = client.create(&scope, body, &WriteOptions::default()).await;
        if let Err(status) = created {
            tracing::warn!(?status, reason, "cannot record the event");
        }
    }

    async fn clean_conntrack(
        conntrack: &Arc<dyn Conntrack>,
        status: &Status,
        family: Family,
        current: Frontends,
        previous: Option<Frontends>,
    ) {
        let start = Instant::now();
        let conntrack = Arc::clone(conntrack);
        // Netlink calls block; the table can be large.
        let result = tokio::task::spawn_blocking(move || {
            conntrack::clean(&*conntrack, family, &current, previous.as_ref())
        })
        .await;
        let deleted = match result {
            Ok(Ok(deleted)) => deleted,
            Ok(Err(error)) => {
                tracing::warn!(?family, %error, "conntrack cleanup failed");
                0
            }
            Err(_) => 0,
        };
        let elapsed = start.elapsed().as_secs_f64();
        status.update(|m| {
            m.conntrack_reconciler_sync_duration_seconds
                .observe(elapsed);
            m.conntrack_reconciler_deleted_entries_total += deleted as u64;
        });
    }
}

pub(crate) async fn run_with(
    client: Arc<dyn Client>,
    config: ProxyConfig,
    mut shutdown: Shutdown,
    mut nft: Box<dyn Nft>,
    conntrack: Arc<dyn Conntrack>,
) -> Result<(), ConfigError> {
    let dataplanes = dataplanes(&config)?;
    let families: Vec<Family> = dataplanes.iter().map(|d| d.family).collect();
    // An earlier proxy may have served an address family that this one does not.
    for family in [Family::V4, Family::V6] {
        if !families.contains(&family) && nft.table(family) != TableId::Absent {
            let gone = [Op::AddTable, Op::DeleteTable];
            if let Err(error) = nft.run(family, 1u32 << config.masquerade_bit, &gone).await {
                tracing::error!(?family, %error, "the table of an earlier proxy is still there");
            }
        }
    }
    let status = Arc::clone(&config.status);
    status.start(&families, config.sync_period * 2);
    let bind = if families.contains(&Family::V6) {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let now = Instant::now();
    let mut proxy = Proxy {
        state: State::new(&config.node_name, &families),
        families: dataplanes
            .into_iter()
            .map(|dataplane| FamilyState {
                dataplane,
                applied: None,
                written: TableId::Unknown,
                lost: false,
                stale_chains: BTreeMap::new(),
                last_full_sync: now,
                force_full_sync: false,
                adopt: true,
                frontends: None,
            })
            .collect(),
        nft,
        conntrack,
        health_checks: HealthChecks::new(bind, Arc::clone(&status)),
        status,
        owner: config.tables.owner(Stage::Services),
        runtime_streams: config.listeners.runtime_streams(),
        host_ports: config.listeners.host_ports(),
        client: Arc::clone(&client),
        node_name: config.node_name.clone(),
        reported: BTreeSet::new(),
        waiting: Waiting::new(unix_seconds()),
    };

    let (sender, mut events) = mpsc::channel(EVENT_BUFFER);
    let mut tasks = JoinSet::new();
    if let Some(address) = config.healthz_address {
        tasks.spawn(proxy_health::serve(address, Arc::clone(&proxy.status)));
    }
    let proxied = ListWatchOptions {
        label_selector: Some(PROXIED.to_owned()),
        ..ListWatchOptions::default()
    };
    let sources = [
        (SERVICES, proxied.clone(), Source::Services),
        (SLICES, proxied, Source::Slices),
        (NODES, ListWatchOptions::default(), Source::Node),
        (
            SERVICE_CIDRS,
            ListWatchOptions::default(),
            Source::ServiceCidrs,
        ),
    ];
    for (gvr, options, source) in sources {
        let watch = ListWatch::new(Arc::clone(&client), ResourceScope::all(gvr), options);
        tasks.spawn(follow(watch, source, sender.clone()));
    }
    drop(sender);

    // Nothing is written before services, slices and the node have been listed once: a
    // table computed from half the picture would cut connections that work.
    let (mut have_services, mut have_slices, mut have_node) = (false, false, false);
    let mut pending = false;
    let mut not_before = now;
    let mut periodic = now + FULL_SYNC_PERIOD;
    loop {
        let initialized = have_services && have_slices && have_node;
        let due = if pending && initialized {
            not_before
        } else {
            periodic
        };
        // The watch guard must not live across the sync below, so only its outcome leaves.
        let stopped = async { shutdown.wait_for(|stop| *stop).await.is_ok() };
        tokio::select! {
            _ = stopped => break,
            event = events.recv() => {
                let Some((source, event)) = event else { break };
                let first = matches!(event, ListWatchEvent::Replace(_));
                let changed = proxy.observe(source, &event);
                let was_initialized = initialized;
                match source {
                    Source::Services => have_services |= first,
                    Source::Slices => have_slices |= first,
                    Source::Node => have_node |= first,
                    Source::ServiceCidrs => {}
                }
                let initialized = have_services && have_slices && have_node;
                if initialized && (changed || !was_initialized) {
                    if !pending {
                        proxy.status.queued();
                    }
                    pending = true;
                }
            }
            Ok(()) = proxy.runtime_streams.changed(), if initialized && !pending => {
                proxy.status.queued();
                pending = true;
            }
            Ok(()) = proxy.host_ports.changed(), if initialized && !pending => {
                proxy.status.queued();
                pending = true;
            }
            () = proxy.owner.due(), if initialized && !pending => {
                let look = proxy.owner.look();
                if proxy.note_losses() {
                    proxy.status.queued();
                    pending = true;
                    not_before = Instant::now();
                } else {
                    proxy.owner.finish(look);
                }
            }
            () = tokio::time::sleep_until(due), if initialized => {
                pending = false;
                let ok = contained(proxy.sync()).await.unwrap_or_else(|error| {
                    tracing::error!(%error, "sync failed");
                    proxy.start_over();
                    false
                });
                let finished = Instant::now();
                not_before = finished + config.min_sync_period;
                if ok {
                    periodic = finished + FULL_SYNC_PERIOD;
                } else {
                    periodic = finished + config.sync_period;
                }
            }
        }
    }
    tasks.shutdown().await;
    Ok(())
}
