//! API aggregation: APIService objects, the availability of the extension API servers
//! behind them, proxying to those, and discovery and OpenAPI across both.
//!
//! [`Aggregator::run`] is the one controller: it follows the stored APIServices, keeps
//! the routing table of [`proxy::Proxy`] and the `Local` APIServices in line, and
//! checks remote ones.

pub mod apiservice;
pub mod authentication;
pub mod autoregister;
pub mod availability;
pub mod discovery;
pub mod openapi;
pub mod priority;
pub mod proxy;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http::header::ETAG;
use serde_json::Value;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep};
use v8s_api::ident::ResourceScope;
use v8s_api::status::Status;

use self::apiservice::{ApiService, Spec, set_available};
use self::autoregister::{API_SERVICES, Progress};
use self::availability::{Verdict, discovery_path};
use self::discovery::{AGGREGATED_ACCEPT, RemoteVersion};
use self::proxy::{Backend, MAX_API_SERVICES, Proxy};
use crate::egress::ServiceResolver;
use crate::health::StartHook;
use crate::pki::Identity;
use crate::registry::{ListOptions, Registry, WatchEvent, WriteOptions, system_user};
use crate::resource_metrics;
use crate::serve::read_body;

/// How often an available APIService is checked again, and an unavailable one.
pub const RECHECK_AVAILABLE: Duration = Duration::from_secs(30);
pub const RECHECK_UNAVAILABLE: Duration = Duration::from_secs(5);

/// APIServices checked at the same time.
pub const MAX_CONCURRENT_CHECKS: usize = 8;

/// The largest discovery or OpenAPI document taken from an extension API server.
pub const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;

/// How long a fetched OpenAPI document is served before its source is asked again.
pub const DOCUMENT_TTL: Duration = Duration::from_secs(60);

const TICK: Duration = Duration::from_secs(1);

const AGGREGATED_APIS: &str = "/apis";
const AGGREGATED_CORE: &str = "/api";
const OPENAPI_V2: &str = "/openapi/v2";
const OPENAPI_V3: &str = "/openapi/v3";

/// A document fetched from an extension API server.
#[derive(Debug)]
pub struct Document {
    pub etag: Option<String>,
    pub body: Bytes,
    serial: u64,
    fetched: Instant,
}

#[derive(Default)]
struct Remote {
    /// The `APIVersionDiscovery` of each remote APIService, and whether it is stale.
    /// One entry per remote APIService, so at most [`MAX_API_SERVICES`].
    discovery: HashMap<String, (Option<Value>, bool)>,
    /// At most four documents per remote APIService, each of at most
    /// [`MAX_DOCUMENT_BYTES`].
    documents: HashMap<(String, &'static str), Arc<Document>>,
    /// The last merged OpenAPI v2 document and the inputs it was merged from.
    openapi_v2: Option<(Vec<String>, Bytes)>,
}

enum Discovered {
    Unchanged,
    Fresh(Option<Arc<Document>>, Value),
    Failed(String),
}

struct Checked {
    name: String,
    verdict: Verdict,
    discovered: Discovered,
}

#[derive(Default)]
struct Schedule {
    /// When each remote APIService is due, with the spec that was scheduled.
    due: HashMap<String, (Spec, Instant)>,
    in_flight: HashSet<String>,
}

pub struct Aggregator {
    registry: Arc<Registry>,
    proxy: Proxy,
    served_changed: Notify,
    services: RwLock<Arc<Vec<ApiService>>>,
    remote: Mutex<Remote>,
    generation: AtomicU64,
    serial: AtomicU64,
    registered: StartHook,
}

impl Aggregator {
    /// `identity` is the front-proxy client certificate.
    pub fn new(
        registry: Arc<Registry>,
        resolver: Arc<dyn ServiceResolver>,
        identity: Identity,
    ) -> Self {
        Self {
            registry,
            proxy: Proxy::new(resolver, identity),
            served_changed: Notify::new(),
            services: RwLock::default(),
            remote: Mutex::default(),
            generation: AtomicU64::new(0),
            serial: AtomicU64::new(0),
            registered: StartHook::default(),
        }
    }

    /// Finished once every group-version this server serves has its APIService, and the
    /// stored ones are routed.
    #[must_use]
    pub fn registered(&self) -> StartHook {
        self.registered.clone()
    }

    #[must_use]
    pub fn proxy(&self) -> &Proxy {
        &self.proxy
    }

    /// Tells the controller that the set of group-versions this server serves changed.
    pub fn served_changed(&self) {
        self.served_changed.notify_one();
    }

    /// Replaces the front-proxy client certificate on every connection made from now on.
    pub fn rotate(&self, identity: Identity) {
        self.proxy.rotate(identity);
        self.served_changed.notify_one();
    }

    /// Changes whenever discovery across local and remote group-versions may have.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    fn services(&self) -> Arc<Vec<ApiService>> {
        self.services
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn remote(&self) -> std::sync::MutexGuard<'_, Remote> {
        self.remote.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a resource of a remote group-version is namespaced, as far as discovery
    /// told.
    #[must_use]
    pub fn namespaced(&self, group: &str, version: &str, resource: &str) -> Option<bool> {
        let services = self.services();
        let service = services
            .iter()
            .find(|s| s.spec.group == group && s.spec.version == version)?;
        let remote = self.remote();
        let (discovery, _) = remote.discovery.get(&service.metadata.name)?;
        let resources = discovery.as_ref()?["resources"].as_array()?;
        let known = resources.iter().find(|r| r["resource"] == resource)?;
        match known["scope"].as_str()? {
            "Namespaced" => Some(true),
            "Cluster" => Some(false),
            _ => None,
        }
    }

    /// The aggregated discovery document for `local`, this server's own `/apis` or
    /// `/api` document, with the remote group-versions merged in.
    #[must_use]
    pub fn discovery(&self, local: &Value) -> Value {
        let services = self.services();
        let remote = self.remote();
        let versions: Vec<RemoteVersion> = services
            .iter()
            .filter(|s| s.spec.service.is_some())
            .map(|s| {
                let known = remote.discovery.get(&s.metadata.name);
                RemoteVersion {
                    group: s.spec.group.clone(),
                    version: s.spec.version.clone(),
                    discovery: known.and_then(|(discovery, _)| discovery.clone()),
                    stale: known.is_none_or(|(_, stale)| *stale),
                }
            })
            .collect();
        discovery::merge_aggregated(local, &versions, &services)
    }

    /// What is known of every remote group-version: groups in the order of their
    /// priority, and within a group its preferred version first.
    #[must_use]
    pub fn remote_versions(&self) -> Vec<RemoteVersion> {
        let services = self.services();
        let remote = self.remote();
        let registered = services.iter().filter(|s| s.spec.service.is_some());
        priority::sorted_by_group_and_version(registered.collect())
            .into_iter()
            .flatten()
            .map(|s| {
                let known = remote.discovery.get(&s.metadata.name);
                RemoteVersion {
                    group: s.spec.group.clone(),
                    version: s.spec.version.clone(),
                    discovery: known.and_then(|(discovery, _)| discovery.clone()),
                    stale: known.is_none_or(|(_, stale)| *stale),
                }
            })
            .collect()
    }

    /// The unaggregated `/apis` document.
    #[must_use]
    pub fn api_group_list(&self) -> Value {
        discovery::api_group_list(&self.services())
    }

    fn available_backends(&self) -> Vec<Arc<Backend>> {
        self.services()
            .iter()
            .filter(|s| s.spec.service.is_some() && s.is_available())
            .filter_map(|s| self.proxy.backend(&s.metadata.name))
            .collect()
    }

    /// A document of `backend`, asked for again only once the cached one is older than
    /// [`DOCUMENT_TTL`], and then conditionally.
    async fn document(
        &self,
        backend: &Backend,
        path: &'static str,
        accept: &str,
    ) -> Result<Arc<Document>, String> {
        let key = (backend.api_service.clone(), path);
        let previous = self.remote().documents.get(&key).cloned();
        if let Some(previous) = &previous
            && previous.fetched.elapsed() < DOCUMENT_TTL
        {
            return Ok(previous.clone());
        }
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        let document = fetch(
            self.proxy.resolver(),
            backend,
            path,
            accept,
            previous,
            serial,
        )
        .await?;
        self.remote().documents.insert(key, document.clone());
        Ok(document)
    }

    /// Whether an extension API server is available, so that documents of this server
    /// alone do not describe everything served.
    #[must_use]
    pub fn serves_remote(&self) -> bool {
        self.services()
            .iter()
            .any(|s| s.spec.service.is_some() && s.is_available())
    }

    /// The OpenAPI v2 document of everything served: this server's own, which `local`
    /// reads and `local_etag` identifies, with what available extension API servers
    /// document for their groups. `None` when they document nothing. Merged when asked
    /// for, and again only when `local_etag` or a remote document changed.
    pub async fn openapi_v2(
        &self,
        local_etag: &str,
        local: impl FnOnce() -> Bytes,
    ) -> Result<Option<Bytes>, Status> {
        let mut inputs = vec![local_etag.to_owned()];
        let mut remote = Vec::new();
        for backend in self.available_backends() {
            match self
                .document(&backend, OPENAPI_V2, "application/json")
                .await
            {
                Ok(document) => {
                    inputs.push(format!("{}:{}", backend.api_service, document.serial));
                    remote.push((backend.group.clone(), document));
                }
                Err(error) => {
                    tracing::debug!(apiservice = backend.api_service, error, "no OpenAPI v2");
                }
            }
        }
        if remote.is_empty() {
            return Ok(None);
        }
        if let Some((cached, merged)) = &self.remote().openapi_v2
            && *cached == inputs
        {
            return Ok(Some(merged.clone()));
        }
        // Only what the extension API servers bring is built as values; the local
        // document, megabytes of JSON, is extended as text.
        let mut brought = Value::Object(serde_json::Map::new());
        for (group, document) in &remote {
            if let Ok(document) = serde_json::from_slice::<Value>(&document.body) {
                openapi::merge_v2(&mut brought, &document, group);
            }
        }
        let sections = ["paths", "definitions", "parameters"]
            .into_iter()
            .filter_map(|section| match brought.get_mut(section).map(Value::take) {
                Some(Value::Object(entries)) => Some((section, entries)),
                _ => None,
            })
            .collect();
        let local = local();
        let mut merged = Vec::with_capacity(local.len() + local.len() / 8);
        crate::openapi::with_members(&local, sections, &mut merged)
            .map_err(Status::internal_error)?;
        drop(local);
        let merged = Bytes::from(merged);
        self.remote().openapi_v2 = Some((inputs, merged.clone()));
        Ok(Some(merged))
    }

    /// Adds the group-versions of available extension API servers to `local`, this
    /// server's own OpenAPI v3 index. Their documents are served by proxying.
    pub async fn openapi_v3_index(&self, local: &mut Value) {
        let mut remote = Vec::new();
        for backend in self.available_backends() {
            let key = openapi::v3_key(&backend.group, &backend.version);
            let url = self
                .document(&backend, OPENAPI_V3, "application/json")
                .await
                .ok()
                .and_then(|document| serde_json::from_slice::<Value>(&document.body).ok())
                .and_then(|index| {
                    index["paths"][key.as_str()]["serverRelativeURL"]
                        .as_str()
                        .map(str::to_owned)
                });
            if let Some(url) = url {
                remote.push((key, url));
            }
        }
        openapi::merge_v3_index(local, &remote);
    }

    fn list(&self) -> Result<(BTreeMap<String, Bytes>, u64), Status> {
        let scope = ResourceScope::all(API_SERVICES.clone());
        let list = self.registry.list(&scope, &ListOptions::default())?;
        let stored = list
            .items
            .into_iter()
            .filter_map(|bytes| Some((name_of(&bytes)?, bytes)))
            .collect();
        Ok((stored, list.revision))
    }

    /// Brings routing, the `Local` APIServices and the check schedule in line with the
    /// stored APIServices.
    async fn apply(
        &self,
        stored: &BTreeMap<String, Bytes>,
        progress: &mut Progress,
        schedule: &mut Schedule,
    ) {
        let current: BTreeMap<String, Value> = stored
            .iter()
            .filter_map(|(name, bytes)| Some((name.clone(), serde_json::from_slice(bytes).ok()?)))
            .collect();
        let services: Vec<ApiService> = current
            .values()
            .filter_map(|object| serde_json::from_value(object.clone()).ok())
            .collect();
        if services.len() > MAX_API_SERVICES {
            tracing::warn!(
                count = services.len(),
                limit = MAX_API_SERVICES,
                "more APIServices than the routing table holds; the rest are not routed"
            );
        }
        self.proxy.refresh(services.iter());

        let remote: HashMap<&str, &Spec> = services
            .iter()
            .filter(|s| s.spec.service.is_some())
            .map(|s| (s.metadata.name.as_str(), &s.spec))
            .collect();
        schedule
            .due
            .retain(|name, _| remote.contains_key(name.as_str()));
        let at = Instant::now();
        for (name, spec) in &remote {
            let scheduled = schedule.due.get(*name);
            if scheduled.is_none_or(|(scheduled, _)| scheduled != *spec) {
                schedule
                    .due
                    .insert((*name).to_owned(), ((*spec).clone(), at));
            }
        }
        {
            let mut state = self.remote();
            state
                .discovery
                .retain(|name, _| remote.contains_key(name.as_str()));
            state
                .documents
                .retain(|(name, _), _| remote.contains_key(name.as_str()));
        }
        *self
            .services
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(services);
        self.generation.fetch_add(1, Ordering::Relaxed);

        let served: BTreeSet<(String, String)> = self
            .registry
            .catalog()
            .iter()
            .map(|info| (info.gvr.group.to_string(), info.gvr.version.to_string()))
            .chain([(
                resource_metrics::GROUP.to_owned(),
                resource_metrics::VERSION.to_owned(),
            )])
            .collect();
        let desired = autoregister::desired(served.iter().map(|(g, v)| (g.as_str(), v.as_str())));
        if let Err(status) = autoregister::sync(&self.registry, &desired, &current, progress).await
        {
            tracing::warn!(
                error = status.message,
                "registering local APIServices failed"
            );
        } else {
            self.registered.finish();
        }
    }

    /// Writes the outcome of a check into the APIService's status and keeps what was
    /// learned of its resources.
    async fn record(&self, checked: Checked, schedule: &mut Schedule) {
        let Checked {
            name,
            verdict,
            discovered,
        } = checked;
        schedule.in_flight.remove(&name);
        let mut delay = if verdict.is_available() {
            RECHECK_AVAILABLE
        } else {
            RECHECK_UNAVAILABLE
        };
        {
            let mut remote = self.remote();
            let changed = match discovered {
                Discovered::Unchanged => false,
                Discovered::Fresh(document, discovery) => {
                    if let Some(document) = document {
                        let path = if discovery_group_is_core(&name) {
                            AGGREGATED_CORE
                        } else {
                            AGGREGATED_APIS
                        };
                        remote.documents.insert((name.clone(), path), document);
                    }
                    remote
                        .discovery
                        .insert(name.clone(), (Some(discovery), false));
                    true
                }
                Discovered::Failed(error) => {
                    tracing::debug!(apiservice = name, error, "discovery failed");
                    let entry = remote.discovery.entry(name.clone()).or_default();
                    !std::mem::replace(&mut entry.1, true)
                }
            };
            if changed {
                self.generation.fetch_add(1, Ordering::Relaxed);
            }
        }
        let target = ResourceScope::all(API_SERVICES.clone()).object(name.as_str());
        let written = async {
            let stored = self.registry.get(&target)?;
            let mut object: Value =
                serde_json::from_slice(&stored).map_err(Status::internal_error)?;
            if !set_available(
                &mut object,
                verdict.status,
                verdict.reason,
                &verdict.message,
                &crate::registry::now().to_string(),
            ) {
                return Ok(());
            }
            tracing::info!(
                apiservice = name,
                status = verdict.status,
                reason = verdict.reason,
                message = verdict.message,
                "changing APIService availability"
            );
            self.registry
                .update(
                    &system_user(autoregister::USER),
                    &target.clone().subresource("status"),
                    object.to_string().as_bytes(),
                    &WriteOptions::default(),
                )
                .await
                .map(drop)
        };
        match written.await {
            Ok(()) => {}
            Err(status) if status.code == 404 => return,
            Err(status) => {
                tracing::debug!(
                    apiservice = name,
                    error = status.message,
                    "status not written"
                );
                delay = TICK;
            }
        }
        if let Some((_, due)) = schedule.due.get_mut(&name) {
            *due = Instant::now() + delay;
        }
    }

    fn start_due(&self, schedule: &mut Schedule, checks: &mut JoinSet<Checked>) {
        let at = Instant::now();
        let due: Vec<String> = schedule
            .due
            .iter()
            .filter(|(name, (_, due))| *due <= at && !schedule.in_flight.contains(*name))
            .map(|(name, _)| name.clone())
            .take(MAX_CONCURRENT_CHECKS.saturating_sub(schedule.in_flight.len()))
            .collect();
        for name in due {
            let Some(backend) = self.proxy.backend(&name) else {
                continue;
            };
            let path = if backend.group.is_empty() {
                AGGREGATED_CORE
            } else {
                AGGREGATED_APIS
            };
            let previous = self.remote().documents.get(&(name.clone(), path)).cloned();
            let resolver = self.proxy.resolver().clone();
            let serial = self.serial.fetch_add(1, Ordering::Relaxed);
            schedule.in_flight.insert(name.clone());
            checks.spawn(async move {
                let verdict = availability::check(&resolver, &backend).await;
                let discovered = if verdict.is_available() {
                    discover(&resolver, &backend, path, previous, serial).await
                } else {
                    Discovered::Failed(verdict.message.clone())
                };
                Checked {
                    name,
                    verdict,
                    discovered,
                }
            });
        }
    }

    /// Runs the controller. Never returns; drop the future to stop it.
    pub async fn run(&self) {
        let scope = ResourceScope::all(API_SERVICES.clone());
        let mut progress = Progress::default();
        let mut schedule = Schedule::default();
        let mut checks: JoinSet<Checked> = JoinSet::new();
        let mut tick = interval(TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let listed = async {
                let (stored, revision) = self.list()?;
                let options = ListOptions {
                    resource_version: Some(revision.to_string()),
                    ..ListOptions::default()
                };
                Ok::<_, Status>((stored, self.registry.watch(&scope, &options).await?))
            };
            let (mut stored, mut watch) = match listed.await {
                Ok(listed) => listed,
                Err(status) => {
                    tracing::warn!(error = status.message, "listing APIServices failed");
                    sleep(TICK).await;
                    continue;
                }
            };
            self.apply(&stored, &mut progress, &mut schedule).await;
            self.start_due(&mut schedule, &mut checks);
            loop {
                tokio::select! {
                    event = watch.next() => {
                        match event {
                            Some(WatchEvent::Added(bytes) | WatchEvent::Modified(bytes)) => {
                                if let Some(name) = name_of(&bytes) {
                                    stored.insert(name, bytes);
                                }
                            }
                            Some(WatchEvent::Deleted(bytes)) => {
                                if let Some(name) = name_of(&bytes) {
                                    stored.remove(&name);
                                }
                            }
                            Some(WatchEvent::Bookmark { .. }) => continue,
                            Some(WatchEvent::Error(_)) | None => break,
                        }
                        self.apply(&stored, &mut progress, &mut schedule).await;
                        self.start_due(&mut schedule, &mut checks);
                    }
                    () = self.served_changed.notified() => {
                        self.apply(&stored, &mut progress, &mut schedule).await;
                        self.start_due(&mut schedule, &mut checks);
                    }
                    _ = tick.tick() => {
                        // No event tells that what kept the first pass from registering
                        // is over, such as a control plane without a leader.
                        if self.registered.check().is_err() {
                            self.apply(&stored, &mut progress, &mut schedule).await;
                        }
                        self.start_due(&mut schedule, &mut checks);
                    }
                    Some(checked) = checks.join_next(), if !checks.is_empty() => {
                        match checked {
                            Ok(checked) => self.record(checked, &mut schedule).await,
                            // A check that panicked or was aborted frees its slot here.
                            Err(_) => schedule.in_flight.clear(),
                        }
                    }
                }
            }
        }
    }
}

fn discovery_group_is_core(api_service: &str) -> bool {
    api_service.ends_with('.')
}

fn name_of(bytes: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Named {
        metadata: Metadata,
    }
    #[derive(serde::Deserialize)]
    struct Metadata {
        name: String,
    }
    serde_json::from_slice::<Named>(bytes)
        .ok()
        .map(|named| named.metadata.name)
}

/// Fetches a document, conditionally on `previous`, which is returned for a `304`.
async fn fetch(
    resolver: &Arc<dyn ServiceResolver>,
    backend: &Backend,
    path: &str,
    accept: &str,
    previous: Option<Arc<Document>>,
    serial: u64,
) -> Result<Arc<Document>, String> {
    let etag = previous.as_ref().and_then(|p| p.etag.as_deref());
    let (url, response) = availability::get(&**resolver, backend, path, accept, etag)
        .await
        .map_err(|e| e.to_string())?;
    if !availability::modified(&url, &response)? {
        return previous.ok_or_else(|| format!("bad status from {url}: 304"));
    }
    let etag = response
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = tokio::time::timeout(
        availability::PROBE_TIMEOUT,
        read_body(response.into_body(), MAX_DOCUMENT_BYTES),
    )
    .await
    .map_err(|_| format!("timed out reading {url}"))?
    .map_err(|e| format!("reading {url}: {e}"))?;
    Ok(Arc::new(Document {
        etag,
        body,
        serial,
        fetched: Instant::now(),
    }))
}

/// Learns the resources of a remote group-version: from the aggregated discovery
/// document if the extension API server has one, else from the group-version's own.
async fn discover(
    resolver: &Arc<dyn ServiceResolver>,
    backend: &Backend,
    path: &'static str,
    previous: Option<Arc<Document>>,
    serial: u64,
) -> Discovered {
    let (group, version) = (&backend.group, &backend.version);
    let known = previous.clone();
    if let Ok(document) = fetch(resolver, backend, path, AGGREGATED_ACCEPT, previous, serial).await
    {
        if known.is_some_and(|known| Arc::ptr_eq(&known, &document)) {
            return Discovered::Unchanged;
        }
        let found = serde_json::from_slice::<Value>(&document.body)
            .ok()
            .filter(|parsed| parsed["kind"] == "APIGroupDiscoveryList")
            .and_then(|parsed| discovery::version_in_aggregated(&parsed, group, version));
        if let Some(found) = found {
            return Discovered::Fresh(Some(document), found);
        }
    }
    let path = discovery_path(group, version);
    match fetch(resolver, backend, &path, "application/json", None, serial).await {
        Ok(document) => match serde_json::from_slice::<Value>(&document.body) {
            Ok(list) => Discovered::Fresh(
                None,
                discovery::version_from_resource_list(&list, group, version),
            ),
            Err(error) => Discovered::Failed(error.to_string()),
        },
        Err(error) => Discovered::Failed(error),
    }
}
