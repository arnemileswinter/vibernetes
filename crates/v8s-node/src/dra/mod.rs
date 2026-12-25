//! Dynamic resource allocation on the node: the claims of a pod are prepared by their
//! DRA drivers before its sandbox exists and unprepared once its containers have
//! stopped, containers get the CDI devices the drivers prepared, and the health the
//! drivers report shows in the pod's status.
//!
//! Surface: [`Dra::prepare`] and [`Dra::unprepare`] around a pod's life,
//! [`Dra::container_devices`] for a container start, [`Dra::update_status`] for a pod
//! status, [`Dra::run`] for the upkeep, and [`PluginHandler`] for the registration of
//! drivers.

mod checkpoint;
mod claim;
mod claim_info;
mod health;
mod plugin;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Container, Pod, PodStatus, ResourceHealth, ResourceStatus};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tonic::Code;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, ListOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};

use self::checkpoint::Device;
pub(crate) use self::checkpoint::write_atomically;
use self::claim::{Claim, base_request, claim_of, claims_of, extended_resource_requests};
use self::claim_info::{ClaimInfo, ClaimInfoCache, SKIP_PREPARE, SKIP_UNPREPARE};
use self::health::{DeviceHealth, HealthCache};
use self::plugin::{Plugin, Plugins};
use crate::Clock;
use crate::api::PODS;
use crate::pod::runtime_pod::{namespace, uid};
use crate::supervision;
use crate::volume::csi::PluginHandler;

/// The generated bindings, nested as their packages are.
#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::restriction,
    clippy::nursery,
    dead_code,
    missing_docs,
    reason = "generated code"
)]
mod proto {
    pub(crate) mod v1 {
        tonic::include_proto!("k8s.io.kubelet.pkg.apis.dra.v1");
    }

    #[cfg(test)]
    pub(crate) mod v1beta1 {
        tonic::include_proto!("k8s.io.kubelet.pkg.apis.dra.v1beta1");
    }

    pub(crate) mod health {
        pub(crate) mod v1 {
            tonic::include_proto!("v1");
        }

        #[cfg(test)]
        pub(crate) mod v1alpha1 {
            tonic::include_proto!("v1alpha1");
        }
    }
}

const RESOURCE_CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaims");
const RESOURCE_SLICES: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceslices");

/// How often claims of pods that left the API are looked for.
const RECONCILE_PERIOD: Duration = Duration::from_secs(60);
/// How often the sockets of the registered plugins are tried.
const PROBE_PERIOD: Duration = Duration::from_secs(2);
/// A driver without an answering plugin for this long loses its ResourceSlices.
const WIPING_DELAY: Duration = Duration::from_secs(30);
const WIPE_RETRY_MIN: Duration = Duration::from_secs(1);
const WIPE_RETRY_MAX: Duration = Duration::from_secs(300);
const HEALTH_STREAM_TASK: &str = "DRA health stream";
/// A health stream that lasted this long ended for a new reason: the pauses start over.
const HEALTH_STREAM_STEADY: Duration = Duration::from_secs(60);
const DEFAULT_HEALTH_TIMEOUT_SECONDS: i64 = 30;
/// The pending wipe of every driver's slices, which a starting agent owes.
const ALL_DRIVERS: &str = "";

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct DraError(String);

struct Wipe {
    due: Instant,
    retry: Duration,
}

pub(crate) struct Dra {
    client: Arc<dyn Client>,
    node_name: String,
    plugins: Plugins,
    cache: Mutex<ClaimInfoCache>,
    health: HealthCache,
    wipes: Mutex<HashMap<String, Wipe>>,
    /// Whether the slices an earlier agent left were set to be deleted.
    wipe_at_start_set: AtomicBool,
    /// Takes the uids of pods whose status is to be generated anew.
    pokes: OnceLock<mpsc::Sender<String>>,
}

/// A claim the drivers are asked about, in the terms of their API.
fn plugin_claim(info: &ClaimInfo) -> proto::v1::Claim {
    proto::v1::Claim {
        namespace: info.state.namespace.clone(),
        uid: info.state.claim_uid.clone(),
        name: info.state.claim_name.clone(),
    }
}

fn batch<K: PartialEq>(
    batches: &mut Vec<(K, Vec<proto::v1::Claim>)>,
    key: K,
) -> &mut Vec<proto::v1::Claim> {
    let index = batches
        .iter()
        .position(|(existing, _)| *existing == key)
        .unwrap_or_else(|| {
            batches.push((key, Vec::new()));
            batches.len() - 1
        });
    &mut batches[index].1
}

/// Fails unless the driver answered for exactly the claims it was asked about, without
/// an error for any.
fn check_answers<'a>(
    call: &str,
    asked: &[proto::v1::Claim],
    answers: impl ExactSizeIterator<Item = (&'a String, &'a str)>,
) -> Result<(), DraError> {
    let answered = answers.len();
    for (claim_uid, error) in answers {
        let Some(claim) = asked.iter().find(|claim| claim.uid == *claim_uid) else {
            return Err(DraError(format!(
                "{call} returned result for unknown claim UID {claim_uid}"
            )));
        };
        if !error.is_empty() {
            return Err(DraError(format!(
                "{call} failed for ResourceClaim {}: {error}",
                claim.name
            )));
        }
    }
    if answered != asked.len() {
        return Err(DraError(format!(
            "{call} skipped {} ResourceClaims",
            asked.len().abs_diff(answered)
        )));
    }
    Ok(())
}

fn resource_health(driver: &str, device: &Device, health: DeviceHealth) -> ResourceHealth {
    ResourceHealth {
        health: Some(health.health),
        message: Some(health.message).filter(|message| !message.is_empty()),
        resource_id: device
            .cdi_device_ids
            .first()
            .cloned()
            .unwrap_or_else(|| format!("{driver}/{}/{}", device.pool_name, device.device_name)),
    }
}

impl Dra {
    /// The DRA side of a node whose kubelet directory is `root`. Claims an earlier agent
    /// prepared are known from the start.
    pub(crate) fn new(
        client: Arc<dyn Client>,
        clock: Clock,
        root: &Path,
        node_name: &str,
    ) -> Arc<Self> {
        let cache = ClaimInfoCache::load(root).unwrap_or_else(|error| {
            // Claims prepared before are not unprepared by this agent; the file is kept
            // for whoever has to clean up after them.
            tracing::error!(%error, "unusable DRA checkpoint set aside, starting without prepared claims");
            ClaimInfoCache::empty(root)
        });
        Arc::new(Self {
            client,
            node_name: node_name.to_owned(),
            plugins: Plugins::default(),
            cache: Mutex::new(cache),
            health: HealthCache::load(root.join(health::FILE), clock),
            wipes: Mutex::new(HashMap::new()),
            wipe_at_start_set: AtomicBool::new(false),
            pokes: OnceLock::new(),
        })
    }

    /// Names where to announce pods whose devices changed health.
    pub(crate) fn poke_pods_through(&self, pokes: mpsc::Sender<String>) {
        let _ = self.pokes.set(pokes);
    }

    fn cache(&self) -> MutexGuard<'_, ClaimInfoCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Has the drivers prepare every claim of the pod. Returns once all are prepared;
    /// fails while a claim is missing, not allocated or not reserved for the pod, or a
    /// driver is not there or refuses.
    pub(crate) async fn prepare(&self, pod: &Pod) -> Result<(), DraError> {
        self.prepare_claims(pod)
            .await
            .map_err(|error| DraError(format!("prepare dynamic resources: {error}")))
    }

    async fn prepare_claims(&self, pod: &Pod) -> Result<(), DraError> {
        let claims = claims_of(pod)?;
        if claims.is_empty() {
            return Ok(());
        }
        let (pod_uid, pod_namespace) = (uid(pod), namespace(pod));
        let all_prepared = {
            let cache = self.cache();
            claims.iter().all(|(_, claim)| {
                cache
                    .get(pod_namespace, &claim.claim_name)
                    .is_some_and(|info| info.prepared && !info.unpreparing && info.has_pod(pod_uid))
            })
        };
        if all_prepared {
            return Ok(());
        }

        let mut fetched: Vec<(ClaimInfo, HashMap<String, Plugin>)> = Vec::new();
        for (_, pod_claim) in &claims {
            let name = &pod_claim.claim_name;
            let target = ResourceRef::namespaced(RESOURCE_CLAIMS, pod_namespace, name.as_str());
            let object = self.client.get(&target).await.map_err(|status| {
                DraError(format!("fetch ResourceClaim {name}: {}", status.message))
            })?;
            let claim: Claim = object
                .decode()
                .map_err(|error| DraError(format!("ResourceClaim {name}: {error}")))?;
            if pod_claim.generated {
                claim.check_created_for(pod)?;
            }
            if !claim.is_reserved_for(pod) {
                return Err(DraError(format!(
                    "pod {} ({pod_uid}) is not allowed to use ResourceClaim {name} ({})",
                    crate::pod::runtime_pod::name(pod),
                    claim.uid()
                )));
            }
            let info = ClaimInfo::from_claim(&claim)
                .ok_or_else(|| DraError(format!("ResourceClaim {name}: not allocated")))?;
            if fetched
                .iter()
                .any(|(known, _)| known.state.claim_uid == info.state.claim_uid)
            {
                continue;
            }
            let mut plugins = HashMap::new();
            for (driver, state) in &info.state.driver_state {
                if !state.skips(SKIP_PREPARE) {
                    plugins.insert(driver.clone(), self.plugins.get(driver)?);
                }
            }
            fetched.push((info, plugins));
        }

        let mut batches: Vec<(String, Vec<proto::v1::Claim>)> = Vec::new();
        let mut plugins: HashMap<String, Plugin> = HashMap::new();
        let mut preparing: Vec<String> = Vec::new();
        {
            let mut cache = self.cache();
            for (fresh, claim_plugins) in fetched {
                let name = fresh.state.claim_name.clone();
                match cache.get(pod_namespace, &name) {
                    None => cache.add(fresh),
                    Some(known) if known.state.claim_uid != fresh.state.claim_uid => {
                        return Err(DraError(format!(
                            "old ResourceClaim with same name {name} and different UID {} still exists (previous pod force-deleted?!)",
                            known.state.claim_uid
                        )));
                    }
                    Some(known) if known.unpreparing => {
                        return Err(DraError(format!(
                            "ResourceClaim {name} is being unprepared"
                        )));
                    }
                    Some(_) => {}
                }
                let Some(info) = cache.get_mut(pod_namespace, &name) else {
                    continue;
                };
                info.add_pod(pod_uid);
                let prepared = info.prepared;
                let request = plugin_claim(info);
                let drivers: Vec<String> = info
                    .state
                    .driver_state
                    .iter()
                    .filter(|(_, state)| !state.skips(SKIP_PREPARE))
                    .map(|(driver, _)| driver.clone())
                    .collect();
                cache.sync_to_checkpoint().map_err(|error| {
                    DraError(format!("checkpoint ResourceClaim cache: {error}"))
                })?;
                if prepared {
                    continue;
                }
                preparing.push(name);
                for driver in drivers {
                    batch(&mut batches, driver).push(request.clone());
                }
                plugins.extend(claim_plugins);
            }
        }

        for (driver, asked) in batches {
            let plugin = match plugins.get(&driver) {
                Some(plugin) => plugin.clone(),
                None => self.plugins.get(&driver)?,
            };
            let response = plugin.prepare(asked.clone()).await?;
            let answers = response
                .claims
                .iter()
                .map(|(uid, r)| (uid, r.error.as_str()));
            check_answers("NodePrepareResources", &asked, answers)?;
            let mut cache = self.cache();
            for (claim_uid, result) in response.claims {
                let Some(claim) = asked.iter().find(|claim| claim.uid == claim_uid) else {
                    continue;
                };
                let info = cache.get_mut(&claim.namespace, &claim.name).ok_or_else(|| {
                    DraError(format!(
                        "internal error: unable to get claim info for ResourceClaim {} in namespace {}",
                        claim.name, claim.namespace
                    ))
                })?;
                info.reset_devices(&driver);
                for device in result.devices {
                    info.add_device(
                        &driver,
                        Device {
                            pool_name: device.pool_name,
                            device_name: device.device_name,
                            share_id: device.share_id,
                            request_names: device.request_names,
                            cdi_device_ids: device.cdi_device_ids,
                        },
                    );
                }
            }
        }

        let mut cache = self.cache();
        for name in preparing {
            if let Some(info) = cache.get_mut(pod_namespace, &name) {
                info.prepared = true;
            }
        }
        cache
            .sync_to_checkpoint()
            .map_err(|error| DraError(format!("checkpoint ResourceClaim state: {error}")))
    }

    /// Has the drivers let go of the pod's claims that no other pod uses. To be called
    /// when the pod's containers have stopped and before that is reported.
    pub(crate) async fn unprepare(&self, pod: &Pod) -> Result<(), DraError> {
        let claim_names = self.cache().claim_names_for_pod(uid(pod));
        if claim_names.is_empty() {
            return Ok(());
        }
        self.unprepare_claims(uid(pod), namespace(pod), &claim_names)
            .await
            .map_err(|error| DraError(format!("unprepare dynamic resources: {error}")))
    }

    async fn unprepare_claims(
        &self,
        pod_uid: &str,
        pod_namespace: &str,
        claim_names: &[String],
    ) -> Result<(), DraError> {
        let mut batches: Vec<(String, Vec<proto::v1::Claim>)> = Vec::new();
        let mut unpreparing: Vec<&String> = Vec::new();
        {
            let mut cache = self.cache();
            for name in claim_names {
                let Some(info) = cache.get_mut(pod_namespace, name) else {
                    continue;
                };
                if !info.has_pod(pod_uid) {
                    continue;
                }
                if info.state.pod_uids.len() > 1 {
                    info.remove_pod(pod_uid);
                    continue;
                }
                info.unpreparing = true;
                unpreparing.push(name);
                for (driver, state) in &info.state.driver_state {
                    if !state.skips(SKIP_UNPREPARE) {
                        batch(&mut batches, driver.clone()).push(plugin_claim(info));
                    }
                }
            }
        }

        for (driver, asked) in batches {
            let plugin = self.plugins.get(&driver)?;
            let response = plugin.unprepare(asked.clone()).await?;
            let answers = response
                .claims
                .iter()
                .map(|(uid, r)| (uid, r.error.as_str()));
            check_answers("NodeUnprepareResources", &asked, answers)?;
        }

        let mut cache = self.cache();
        for name in unpreparing {
            cache.delete(pod_namespace, name);
        }
        cache
            .sync_to_checkpoint()
            .map_err(|error| DraError(format!("checkpoint ResourceClaim state: {error}")))
    }

    /// The CDI devices a container gets: those of the requests it names of the pod's
    /// prepared claims.
    pub(crate) fn container_devices(
        &self,
        pod: &Pod,
        container: &Container,
    ) -> Result<Vec<String>, DraError> {
        let cache = self.cache();
        let mut devices = Vec::new();
        for (claim_name, requests) in wanted_claims(pod, container)? {
            let info = cache.get(namespace(pod), &claim_name).ok_or_else(|| {
                DraError(format!(
                    "internal error: unable to get claim info for ResourceClaim {claim_name} in namespace {}",
                    namespace(pod)
                ))
            })?;
            for request in requests {
                devices.extend(info.cdi_devices(request).cloned());
            }
        }
        Ok(devices)
    }

    /// The devices of the prepared claims a container uses, claim by claim, for the pod
    /// resources API.
    pub(crate) fn container_claims(&self, pod: &Pod, container: &Container) -> Vec<ClaimDevices> {
        let Ok(wanted) = wanted_claims(pod, container) else {
            return Vec::new();
        };
        let cache = self.cache();
        let mut claims = Vec::new();
        for (claim_name, requests) in wanted {
            let Some(info) = cache.get(namespace(pod), &claim_name) else {
                continue;
            };
            let mut devices = Vec::new();
            for (driver, state) in &info.state.driver_state {
                for device in &state.devices {
                    let used = device.request_names.is_empty()
                        || requests.iter().any(|request| {
                            request.is_empty() || device.request_names.iter().any(|n| n == request)
                        });
                    if used {
                        devices.push(ClaimDevice {
                            driver: driver.clone(),
                            pool: device.pool_name.clone(),
                            device: device.device_name.clone(),
                            share_id: device.share_id.clone(),
                            cdi_devices: device.cdi_device_ids.clone(),
                        });
                    }
                }
            }
            claims.push(ClaimDevices {
                claim_name,
                namespace: namespace(pod).to_owned(),
                devices,
            });
        }
        claims
    }

    /// Fills in, per container, the devices of its claims with their health.
    pub(crate) fn update_status(&self, pod: &Pod, status: &mut PodStatus) {
        let Some(spec) = pod.spec.as_ref() else {
            return;
        };
        let cache = self.cache();
        for container_status in status.container_statuses.iter_mut().flatten() {
            let claims = spec
                .containers
                .iter()
                .find(|container| container.name == container_status.name)
                .and_then(|container| container.resources.as_ref())
                .and_then(|resources| resources.claims.as_ref())
                .filter(|claims| !claims.is_empty());
            let Some(claims) = claims else {
                continue;
            };
            let mut by_name: BTreeMap<String, Vec<ResourceHealth>> = container_status
                .allocated_resources_status
                .take()
                .into_iter()
                .flatten()
                .map(|status| (status.name, status.resources.unwrap_or_default()))
                .collect();
            for claim in claims {
                let entry = spec
                    .resource_claims
                    .iter()
                    .flatten()
                    .find(|entry| entry.name == claim.name);
                let Some(Ok(Some(pod_claim))) = entry.map(|entry| claim_of(pod, entry)) else {
                    continue;
                };
                let Some(info) = cache.get(namespace(pod), &pod_claim.claim_name) else {
                    continue;
                };
                let request = claim.request.as_deref().unwrap_or_default();
                let resource_name = if request.is_empty() {
                    format!("claim:{}", claim.name)
                } else {
                    format!("claim:{}/{request}", claim.name)
                };
                let mut resources: Vec<ResourceHealth> = Vec::new();
                for (driver, state) in &info.state.driver_state {
                    for device in &state.devices {
                        let other_request = !request.is_empty()
                            && !device.request_names.is_empty()
                            && !device
                                .request_names
                                .iter()
                                .any(|name| name == base_request(request));
                        if other_request {
                            continue;
                        }
                        let health =
                            self.health
                                .get(driver, &device.pool_name, &device.device_name);
                        let resource = resource_health(driver, device, health);
                        if !resources
                            .iter()
                            .any(|r| r.resource_id == resource.resource_id)
                        {
                            resources.push(resource);
                        }
                    }
                }
                resources.sort_by(|a, b| a.resource_id.cmp(&b.resource_id));
                by_name.insert(resource_name, resources);
            }
            let statuses: Vec<ResourceStatus> = by_name
                .into_iter()
                .filter(|(_, resources)| !resources.is_empty())
                .map(|(name, resources)| ResourceStatus {
                    name,
                    resources: Some(resources),
                })
                .collect();
            container_status.allocated_resources_status = Some(statuses).filter(|s| !s.is_empty());
        }
    }

    /// Looks after the registered drivers and the claims of pods that are gone, until
    /// dropped.
    pub(crate) async fn run(&self) {
        tokio::join!(self.reconcile(), self.watch_plugins());
    }

    /// Unprepares the claims of pods that left the API without a worker to do it, as
    /// after a restart of the agent.
    async fn reconcile(&self) {
        loop {
            tokio::time::sleep(RECONCILE_PERIOD).await;
            self.unprepare_gone_pods().await;
        }
    }

    async fn unprepare_gone_pods(&self) {
        let mut users: HashMap<String, (String, Vec<String>)> = HashMap::new();
        for info in self.cache().iter() {
            for pod_uid in info.state.pod_uids.keys() {
                let (_, names) = users
                    .entry(pod_uid.clone())
                    .or_insert_with(|| (info.state.namespace.clone(), Vec::new()));
                names.push(info.state.claim_name.clone());
            }
        }
        if users.is_empty() {
            return;
        }
        let options = ListOptions {
            field_selector: Some(format!("spec.nodeName={}", self.node_name)),
            ..ListOptions::default()
        };
        let Ok(pods) = self.client.list(&ResourceScope::all(PODS), &options).await else {
            return;
        };
        let present: HashSet<&str> = pods.items.iter().map(|pod| &*pod.meta.uid).collect();
        for (pod_uid, (pod_namespace, claim_names)) in &users {
            if present.contains(pod_uid.as_str()) {
                continue;
            }
            let unprepared = self
                .unprepare_claims(pod_uid, pod_namespace, claim_names)
                .await;
            if let Err(error) = unprepared {
                tracing::info!(pod = %pod_uid, %error, "unpreparing the claims of a gone pod failed, will retry");
            }
        }
    }

    fn wipes(&self) -> MutexGuard<'_, HashMap<String, Wipe>> {
        self.wipes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Schedules the removal of a driver's ResourceSlices when none of its plugins
    /// answers, and calls it off when one does.
    fn sync_wipe(&self, driver: &str) {
        let mut wipes = self.wipes();
        if self.plugins.usable(driver) {
            wipes.remove(driver);
        } else {
            wipes.entry(driver.to_owned()).or_insert_with(|| Wipe {
                due: Instant::now() + WIPING_DELAY,
                retry: WIPE_RETRY_MIN,
            });
        }
    }

    async fn watch_plugins(&self) {
        // Once per agent: a watch that is started anew must not delete the slices of
        // drivers that are running.
        if !self.wipe_at_start_set.swap(true, Ordering::Relaxed) {
            self.wipes().insert(
                ALL_DRIVERS.to_owned(),
                Wipe {
                    due: Instant::now(),
                    retry: WIPE_RETRY_MIN,
                },
            );
        }
        loop {
            self.look_after_plugins().await;
            tokio::time::sleep(PROBE_PERIOD).await;
        }
    }

    /// Notes which plugins answer and deletes the slices that are due for it.
    async fn look_after_plugins(&self) {
        for driver in self.plugins.probe().await {
            self.sync_wipe(&driver);
        }
        let now = Instant::now();
        let due: Vec<String> = {
            let wipes = self.wipes();
            let due = wipes.iter().filter(|(_, wipe)| wipe.due <= now);
            due.map(|(driver, _)| driver.clone()).collect()
        };
        for driver in due {
            let wiped = self.wipe_slices(&driver).await;
            let mut wipes = self.wipes();
            match wiped {
                Ok(()) => {
                    wipes.remove(&driver);
                }
                Err(error) => {
                    tracing::debug!(%driver, %error, "deleting ResourceSlices failed, retrying");
                    if let Some(wipe) = wipes.get_mut(&driver) {
                        wipe.due = Instant::now() + wipe.retry;
                        wipe.retry = (wipe.retry * 2).min(WIPE_RETRY_MAX);
                    }
                }
            }
        }
    }

    /// Deletes the ResourceSlices of this node: a driver's, or everyone's.
    async fn wipe_slices(&self, driver: &str) -> Result<(), DraError> {
        let mut selector = String::new();
        if driver != ALL_DRIVERS {
            selector = format!("spec.driver={driver},");
        }
        selector.push_str("spec.nodeName=");
        selector.push_str(&self.node_name);
        let selection = ListOptions {
            field_selector: Some(selector),
            ..ListOptions::default()
        };
        let scope = ResourceScope::all(RESOURCE_SLICES);
        match self
            .client
            .delete_collection(&scope, &selection, &DeleteOptions::default())
            .await
        {
            Err(status) if !status.is_not_found() => Err(DraError(status.message)),
            _ => {
                tracing::debug!(driver, "deleted ResourceSlices");
                Ok(())
            }
        }
    }

    /// Owns a plugin's health stream for as long as the plugin is registered: the
    /// stream's end, however it ends, is counted and leaves the driver's devices
    /// without a known health; while the plugin's socket is there the stream is opened
    /// again, after a pause that grows while it keeps ending early.
    async fn watch_health(dra: Weak<Self>, plugin: Plugin) {
        let mut times = 0;
        loop {
            let began = Instant::now();
            let stream = Self::read_health(dra.clone(), plugin.clone());
            let ended = supervision::isolated(stream).await;
            let Some(owner) = dra.upgrade() else {
                return;
            };
            owner.health.clear_driver(&plugin.driver);
            drop(owner);
            match ended {
                Ok(Some(status)) if status.code() == Code::Unimplemented => {
                    tracing::debug!(driver = %plugin.driver, "driver does not report device health");
                    return;
                }
                Ok(_) => supervision::ended(HEALTH_STREAM_TASK, &plugin.driver),
                Err(error) => supervision::crashed(HEALTH_STREAM_TASK, &plugin.driver, &error),
            }
            if !plugin.endpoint.exists() {
                return;
            }
            times = if began.elapsed() >= HEALTH_STREAM_STEADY {
                1
            } else {
                times + 1
            };
            tokio::time::sleep(supervision::restart_delay(times)).await;
        }
    }

    // Takes in the plugin's reports until the stream ends; the status it ended with, if
    // any.
    async fn read_health(dra: Weak<Self>, plugin: Plugin) -> Option<tonic::Status> {
        match plugin.watch_resources().await {
            Ok(mut stream) => loop {
                match stream.message().await {
                    Ok(Some(report)) => {
                        dra.upgrade()?.take_health_report(&plugin.driver, report);
                    }
                    Ok(None) => break None,
                    Err(status) => break Some(status),
                }
            },
            Err(status) => Some(status),
        }
    }

    fn take_health_report(
        &self,
        driver: &str,
        report: proto::health::v1::NodeWatchResourcesResponse,
    ) {
        let reported = report
            .devices
            .into_iter()
            .map(|device| {
                let id = device.device.unwrap_or_default();
                let health = match proto::health::v1::HealthStatus::try_from(device.health) {
                    Ok(proto::health::v1::HealthStatus::Healthy) => health::HEALTHY,
                    Ok(proto::health::v1::HealthStatus::Unhealthy) => health::UNHEALTHY,
                    _ => health::UNKNOWN,
                };
                DeviceHealth {
                    pool: id.pool_name,
                    device: id.device_name,
                    health: health.to_owned(),
                    last_updated_nanos: 0,
                    timeout_seconds: if device.health_check_timeout_seconds > 0 {
                        device.health_check_timeout_seconds
                    } else {
                        DEFAULT_HEALTH_TIMEOUT_SECONDS
                    },
                    message: health::truncate_message(&device.message),
                }
            })
            .collect();
        let changed = self.health.update(driver, reported);
        if changed.is_empty() {
            return;
        }
        let mut pods: HashSet<String> = HashSet::new();
        for info in self.cache().iter() {
            let uses_changed = info.state.driver_state.get(driver).is_some_and(|state| {
                state.devices.iter().any(|device| {
                    changed
                        .iter()
                        .any(|c| c.pool == device.pool_name && c.device == device.device_name)
                })
            });
            if uses_changed {
                pods.extend(info.state.pod_uids.keys().cloned());
            }
        }
        if let Some(pokes) = self.pokes.get() {
            for pod_uid in pods {
                // A full queue only delays the status until the pod's next sync.
                let _ = pokes.try_send(pod_uid);
            }
        }
    }
}

/// One device of a claim as a container uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaimDevice {
    pub driver: String,
    pub pool: String,
    pub device: String,
    pub share_id: Option<String>,
    pub cdi_devices: Vec<String>,
}

/// The devices a container uses of one claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClaimDevices {
    pub claim_name: String,
    pub namespace: String,
    pub devices: Vec<ClaimDevice>,
}

// Claim object name to the requests the container wants of it; an empty request wants
// all.
fn wanted_claims<'a>(
    pod: &'a Pod,
    container: &'a Container,
) -> Result<BTreeMap<String, Vec<&'a str>>, DraError> {
    let container_claims = container
        .resources
        .as_ref()
        .and_then(|resources| resources.claims.as_ref());
    let mut wanted: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    if let Some(container_claims) = container_claims {
        let entries = pod
            .spec
            .as_ref()
            .and_then(|spec| spec.resource_claims.as_ref());
        for entry in entries.into_iter().flatten() {
            let mut requests = container_claims
                .iter()
                .filter(|claim| claim.name == entry.name)
                .map(|claim| claim.request.as_deref().unwrap_or_default())
                .peekable();
            if requests.peek().is_none() {
                continue;
            }
            if let Some(claim) = claim_of(pod, entry)? {
                wanted.entry(claim.claim_name).or_default().extend(requests);
            }
        }
    }
    if let Some(claim_name) = claim::extended_resource_claim(pod) {
        let requests: Vec<&str> = extended_resource_requests(pod, container).collect();
        if !requests.is_empty() {
            wanted
                .entry(claim_name.to_owned())
                .or_default()
                .extend(requests);
        }
    }

    Ok(wanted)
}

impl PluginHandler for Arc<Dra> {
    fn plugin_type(&self) -> &'static str {
        plugin::PLUGIN_TYPE
    }

    fn register<'a>(
        &'a self,
        name: &'a str,
        endpoint: &'a Path,
        versions: &'a [String],
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let plugin = self.plugins.add(name, endpoint, versions)?;
            if plugin.reports_health() {
                let stream = tokio::spawn(Dra::watch_health(Arc::downgrade(self), plugin.clone()));
                self.plugins
                    .set_health_stream(&plugin, stream.abort_handle());
            }
            for driver in self.plugins.probe().await {
                self.sync_wipe(&driver);
            }
            self.sync_wipe(name);
            tracing::info!(driver = name, endpoint = %endpoint.display(), "registered DRA plugin");
            Ok(())
        })
    }

    fn deregister(&self, name: &str, endpoint: &Path) {
        self.plugins.remove(name, endpoint);
        self.sync_wipe(name);
        tracing::info!(driver = name, endpoint = %endpoint.display(), "deregistered DRA plugin");
    }
}
