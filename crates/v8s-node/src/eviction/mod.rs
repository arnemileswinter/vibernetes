//! Keeps the node alive when memory, disk space, inodes or process ids run short: first by
//! clearing away what nothing uses, then by evicting pods one at a time.

mod flags;
mod threshold;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use tokio::time::Instant;
use v8s_api::quantity::{Format, Quantity};

pub(crate) use self::flags::EvictionFlags;
pub use self::threshold::{Amount, EvictionConfig, Signal, Threshold};
use self::threshold::{
    Observations, PressuresSeen, Ranking, Resource, by_eviction_priority, first_observed_at,
    is_first_certain, memory_usage, merge_thresholds, met_grace_period, observe,
    pressures_last_observed, pressures_since, rank, thresholds_met,
};
pub(crate) use self::threshold::{Pressure, is_critical};
use crate::container_gc::ContainerGc;
use crate::cri::Runtime;
use crate::events::{EventRecorder, WARNING, node_reference, pod_reference};
use crate::image_gc::ImageGc;
use crate::node::Alerts;
use crate::pod::admission::{Obstacle, Rejection};
use crate::pod::directory::{PodDirectory, Termination, time_to_kill};
use crate::pod::runtime_pod::{describe, uid};
use crate::stats::{Moment, PodStats, StatsProvider, Summary};
use crate::supervision;

const MONITORING_INTERVAL: Duration = Duration::from_secs(10);
/// How long the next eviction waits for what the last evicted pod leaves behind to go, once
/// its containers should have stopped.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);
const CLEANUP_POLL: Duration = Duration::from_secs(1);
/// How long one look waits for what the pods hold on disk; the next goes on from there.
/// The runtime measures the writable layers every ten seconds.
const MEASURING_TIMEOUT: Duration = Duration::from_secs(10);
/// After how long with an answering runtime a pod is evicted by the last known figures
/// although others may hold more.
const DECIDE_AFTER: Duration = Duration::from_secs(120);
/// What a pod evicted for a hard threshold gets to stop.
const IMMEDIATE_GRACE_SECONDS: i64 = 1;
/// What the API gives a pod that names no grace period.
const DEFAULT_GRACE_SECONDS: i64 = 30;
pub(crate) const REASON: &str = "Evicted";

/// The rejection of a pod that may not start under the node's current pressures.
pub(crate) fn admit(pod: &Pod, alerts: &Alerts) -> Option<Rejection> {
    let pressures = alerts.pressures();
    if threshold::admits(pod, &pressures) {
        return None;
    }
    let names: Vec<&str> = pressures.iter().map(|p| p.as_str()).collect();
    Some(Rejection {
        reason: REASON.to_owned(),
        message: format!("The node had condition: [{}]. ", names.join(" ")),
        obstacle: Obstacle::Blocked,
    })
}

fn limit(
    list: Option<&BTreeMap<String, k8s_openapi::apimachinery::pkg::api::resource::Quantity>>,
) -> Option<Quantity> {
    list?.get("ephemeral-storage")?.0.parse().ok()
}

fn bytes(value: u64) -> Quantity {
    Quantity::new(i64::try_from(value).unwrap_or(i64::MAX), Format::BinarySI)
}

fn unmeasurable(volume: &str) -> String {
    format!("EmptyDir volume {volume:?} cannot be measured: too many or too deep directories. ")
}

/// Which limit of local storage the pod exceeds, as metrics name it, and the message
/// that says so. A volume that cannot be measured is over every limit there is for it.
fn storage_violation(
    pod: &Pod,
    stats: &PodStats,
    dedicated_image_fs: bool,
) -> Option<(&'static str, String)> {
    let spec = pod.spec.as_ref()?;
    for volume in spec.volumes.iter().flatten() {
        let Some(empty_dir) = &volume.empty_dir else {
            continue;
        };
        // The kernel holds a volume in memory to its size.
        if empty_dir.medium.as_deref() == Some("Memory") {
            continue;
        }
        let size: Option<Quantity> = empty_dir.size_limit.as_ref().and_then(|q| q.0.parse().ok());
        let size = size.filter(|size| size.sign() > 0);
        let stats = stats.volumes.iter().find(|v| v.name == volume.name);
        if stats.is_some_and(|v| v.unmeasurable) && size.is_some() {
            return Some(("emptydirfs.limit", unmeasurable(&volume.name)));
        }
        let used = stats.and_then(|v| v.fs.used_bytes);
        if let (Some(size), Some(used)) = (size, used)
            && bytes(used) > size
        {
            let message = format!(
                "Usage of EmptyDir volume {:?} exceeds the limit {:?}. ",
                volume.name,
                size.to_string()
            );
            return Some(("emptydirfs.limit", message));
        }
    }

    let limited = |c: &&k8s_openapi::api::core::v1::Container| {
        limit(c.resources.as_ref().and_then(|r| r.limits.as_ref())).filter(|l| !l.is_zero())
    };
    let sidecars = spec
        .init_containers
        .iter()
        .flatten()
        .filter(|c| c.restart_policy.as_deref() == Some("Always"));
    let containers: Vec<_> = spec.containers.iter().chain(sidecars).collect();
    let pod_level = limit(spec.resources.as_ref().and_then(|r| r.limits.as_ref()));
    let pod_limit = pod_level.or_else(|| {
        let mut total: Option<Quantity> = None;
        for container_limit in containers.iter().filter_map(limited) {
            total.get_or_insert_with(|| bytes(0)).add(&container_limit);
        }
        let extra =
            crate::pod::extra_resources::of_pod(pod).and_then(|extra| limit(Some(&extra.limits)));
        if let (Some(total), Some(extra)) = (total.as_mut(), extra) {
            total.add(&extra);
        }
        total
    });
    if let (Some(_), Some(volume)) = (&pod_limit, stats.unmeasurable()) {
        return Some(("ephemeralpodfs.limit", unmeasurable(&volume.name)));
    }
    let total_used = stats.ephemeral_storage.as_ref().and_then(|e| e.used_bytes);
    if let (Some(pod_limit), Some(used)) = (pod_limit, total_used)
        && bytes(used) > pod_limit
    {
        let message = format!(
            "Pod ephemeral local storage usage exceeds the total limit of containers {pod_limit}. "
        );
        return Some(("ephemeralpodfs.limit", message));
    }

    for container in &stats.containers {
        let Some(container_limit) = containers
            .iter()
            .find(|c| c.name == container.name)
            .and_then(limited)
        else {
            continue;
        };
        let used_of =
            |fs: Option<&crate::stats::FsStats>| fs.and_then(|f| f.used_bytes).unwrap_or(0);
        let mut used = used_of(container.logs.as_ref());
        if !dedicated_image_fs {
            used += used_of(container.rootfs.as_ref());
        }
        let mut container_limit = container_limit;
        let extra = crate::pod::extra_resources::of_container(pod, &container.name)
            .and_then(|extra| limit(Some(&extra.limits)));
        if let Some(extra) = extra {
            container_limit.add(&extra);
        }
        if bytes(used) > container_limit {
            let message = format!(
                "Container {} exceeded its local ephemeral storage limit {:?}. ",
                container.name,
                container_limit.to_string()
            );
            return Some(("ephemeralcontainerfs.limit", message));
        }
    }
    None
}

/// The status message of a pod evicted to reclaim `resource`, and the annotations of the
/// event about it.
fn eviction_message(
    resource: Resource,
    pod: &Pod,
    stats: Option<&PodStats>,
    thresholds: &[Threshold],
    observations: &Observations,
) -> (String, BTreeMap<String, String>) {
    let mut annotations = BTreeMap::new();
    let mut message = format!("The node was low on resource: {}. ", resource.as_str());
    let met = thresholds
        .iter()
        .filter(|t| t.signal.resource() == resource)
        .find_map(|t| Some((t, observations.get(&t.signal)?)));
    if let Some((threshold, observed)) = met {
        let quantity = match threshold.value {
            Amount::Absolute(_) => resource.quantity(threshold.value.of(observed.capacity)),
            Amount::BasisPoints(_) => {
                Quantity::new(threshold.value.of(observed.capacity), Format::BinarySI)
            }
        };
        message.push_str(&format!(
            "Threshold quantity: {quantity}, available: {}. ",
            resource.quantity(observed.available)
        ));
    }
    let Some(stats) = stats else {
        return (message, annotations);
    };
    if let (Resource::EphemeralStorage | Resource::Inodes, Some(volume)) =
        (resource, stats.unmeasurable())
    {
        message.push_str(&unmeasurable(&volume.name));
    }
    let name = resource.as_str();
    let spec = pod.spec.as_ref();
    let pod_request = spec
        .and_then(|s| s.resources.as_ref())
        .and_then(|r| r.requests.as_ref())
        .and_then(|r| r.get(name));
    if let (Resource::Memory, Some(request), Some(_)) = (resource, pod_request, &stats.memory) {
        let usage = resource.quantity(memory_usage(stats)).to_string();
        let pod_name = pod.metadata.name.as_deref().unwrap_or_default();
        message.push_str(&format!(
            "Pod {pod_name} was using {usage}, request is {}, has larger consumption of {name}. ",
            request.0
        ));
        annotations.insert("offending_pod".to_owned(), pod_name.to_owned());
        annotations.insert("offending_pod_usage".to_owned(), usage);
    }
    let mut offenders = Vec::new();
    let mut usages = Vec::new();
    let specs = spec
        .iter()
        .flat_map(|s| s.init_containers.iter().flatten().chain(&s.containers));
    for container in specs {
        let Some(container_stats) = stats.containers.iter().find(|c| c.name == container.name)
        else {
            continue;
        };
        let mut request: Quantity = container
            .resources
            .as_ref()
            .and_then(|r| r.requests.as_ref())
            .and_then(|r| r.get(name))
            .and_then(|q| q.0.parse().ok())
            .unwrap_or_else(|| resource.quantity(0));
        // What a device adds to the container is held against it up to its limit there,
        // as its cgroup is sized.
        let extra = crate::pod::extra_resources::of_container(pod, &container.name)
            .and_then(|extra| extra.limits.get(name)?.0.parse::<Quantity>().ok());
        if let Some(extra) = extra {
            request.add(&extra);
        }
        let used = match resource {
            Resource::EphemeralStorage => {
                let rootfs = container_stats.rootfs.as_ref().and_then(|f| f.used_bytes);
                let logs = container_stats.logs.as_ref().and_then(|f| f.used_bytes);
                rootfs.zip(logs).map(|(rootfs, logs)| rootfs + logs)
            }
            Resource::Memory => container_stats
                .memory
                .as_ref()
                .and_then(|m| m.working_set_bytes),
            Resource::Inodes | Resource::Pids => None,
        };
        if let Some(used) = used.map(bytes).filter(|used| *used > request) {
            message.push_str(&format!(
                "Container {} was using {used}, request is {request}, has larger consumption of {name}. ",
                container.name
            ));
            offenders.push(container.name.clone());
            usages.push(used.to_string());
        }
    }
    annotations.insert("offending_containers".to_owned(), offenders.join(","));
    annotations.insert("offending_containers_usage".to_owned(), usages.join(","));
    annotations.insert("starved_resource".to_owned(), name.to_owned());
    (message, annotations)
}

/// It is unclear which pod to evict for disk space or inodes.
#[derive(Debug, Clone, Copy)]
struct Undecided {
    since: Moment,
    /// Since when the runtime has answered every time.
    answering_since: Instant,
}

pub(crate) struct EvictionManager<R> {
    config: EvictionConfig,
    thresholds: Vec<Threshold>,
    stats: Arc<StatsProvider<R>>,
    pods: Arc<PodDirectory>,
    alerts: Arc<Alerts>,
    events: EventRecorder,
    node_name: String,
    image_gc: Arc<ImageGc<R>>,
    container_gc: Arc<ContainerGc<R>>,
    /// Whether images live on a filesystem of their own, once known.
    dedicated_image_fs: Option<bool>,
    first_observed: HashMap<Threshold, Instant>,
    pressures_seen: PressuresSeen,
    /// The thresholds met at the last look whose minimum reclaim is still owed.
    unresolved: Vec<Threshold>,
    undecided: Option<Undecided>,
    /// The last eviction was to free disk space or inodes.
    freeing_disk: bool,
}

impl<R: Runtime> EvictionManager<R> {
    #[expect(
        clippy::too_many_arguments,
        reason = "the agent's shared parts, wired once"
    )]
    pub(crate) fn new(
        config: EvictionConfig,
        node_name: &str,
        stats: Arc<StatsProvider<R>>,
        pods: Arc<PodDirectory>,
        alerts: Arc<Alerts>,
        events: EventRecorder,
        image_gc: Arc<ImageGc<R>>,
        container_gc: Arc<ContainerGc<R>>,
    ) -> Self {
        if config.thresholds.iter().any(|t| t.signal.is_container_fs()) {
            tracing::warn!(
                "thresholds on containerfs are ignored: those of the filesystem containers \
                 are on hold, nodefs or imagefs"
            );
        }
        Self {
            thresholds: config.effective_thresholds(false),
            config,
            stats,
            pods,
            alerts,
            events,
            node_name: node_name.to_owned(),
            image_gc,
            container_gc,
            dedicated_image_fs: None,
            first_observed: HashMap::new(),
            pressures_seen: PressuresSeen::new(),
            unresolved: Vec::new(),
            undecided: None,
            freeing_disk: false,
        }
    }

    fn evict(&self, pod: &Pod, order: Termination, annotations: BTreeMap<String, String>) -> bool {
        if is_critical(pod) {
            tracing::warn!(pod = %describe(pod), "cannot evict a critical pod");
            return false;
        }
        self.events.record_annotated(
            &pod_reference(pod, None),
            WARNING,
            REASON,
            &*order.message,
            annotations,
        );
        tracing::info!(pod = %describe(pod), message = %order.message, "evicting pod");
        self.pods.terminate(uid(pod), order)
    }

    /// Removes dead containers and unused images where that can relieve `signal`. Returns
    /// whether no threshold is met afterwards.
    async fn reclaim_node_level(&self, signal: Signal, dedicated_image_fs: bool) -> bool {
        let reclaimable = match signal {
            Signal::ImageFsAvailable
            | Signal::ImageFsInodesFree
            | Signal::ContainerFsAvailable
            | Signal::ContainerFsInodesFree => true,
            Signal::NodeFsAvailable | Signal::NodeFsInodesFree => !dedicated_image_fs,
            _ => false,
        };
        if !reclaimable {
            return false;
        }
        if let Err(error) = self.container_gc.collect(true).await {
            tracing::warn!(%error, "removing finished containers failed");
        }
        if let Err(error) = self.image_gc.delete_unused().await {
            tracing::warn!(%error, "removing unused images failed");
        }
        let summary = self.stats.summary(&self.pods.active()).await;
        self.is_relieved(&summary)
    }

    fn is_relieved(&self, summary: &Summary) -> bool {
        thresholds_met(&self.thresholds, &observe(summary), true).is_empty()
    }

    /// The pods in the order in which they are evicted for disk space or inodes, and the
    /// figures behind it, all measured since the shortage was seen at `seen`. `None` when
    /// nobody is to be evicted now: there is room again, or it is not certain yet who
    /// comes first. That it is not is held against nobody for [`DECIDE_AFTER`]; then the
    /// last known figures decide.
    async fn ranked_by_disk(
        &mut self,
        ranking: Ranking,
        seen: Moment,
    ) -> Option<(Vec<Arc<Pod>>, Summary)> {
        let before = self.undecided;
        let since = before.map_or(seen, |undecided| undecided.since);
        let mut pods = self.pods.active();
        let layers = matches!(ranking, Ranking::Disk(parts, _) if parts.rootfs);
        let summary = self
            .stats
            .measured(&pods, since, layers, MEASURING_TIMEOUT)
            .await;
        if self.is_relieved(&summary) {
            tracing::info!("pressure relieved without evicting pods");
            self.undecided = None;
            return None;
        }
        rank(&mut pods, &summary, ranking);
        if !summary.incomplete && is_first_certain(&pods, &summary, ranking) {
            self.undecided = None;
            return Some((pods, summary));
        }
        let answering_since = before
            .filter(|_| !summary.incomplete)
            .map_or_else(Instant::now, |undecided| undecided.answering_since);
        if answering_since.elapsed() >= DECIDE_AFTER {
            let summary = self.stats.summary(&pods).await;
            if !summary.incomplete {
                tracing::warn!(
                    "what some pods hold is still not known: the pod to evict is chosen by \
                     the last known figures"
                );
                rank(&mut pods, &summary, ranking);
                self.undecided = None;
                return Some((pods, summary));
            }
        }
        self.undecided = Some(Undecided {
            since,
            answering_since,
        });
        if before.is_none() {
            tracing::warn!(
                runtime_answers = !summary.incomplete,
                "the node is short of disk space or inodes, and what its pods hold is not \
                 known yet: no pod is evicted for now"
            );
        }
        None
    }

    /// One look at the node. Returns the uids of the pods it evicted: every pod over its
    /// own storage limits, or else at most one to relieve the node.
    async fn synchronize(&mut self) -> Vec<String> {
        let began = Moment::now();
        if self.dedicated_image_fs.is_none() {
            self.dedicated_image_fs = self.stats.has_dedicated_image_fs().await;
            self.thresholds = self
                .config
                .effective_thresholds(self.dedicated_image_fs.unwrap_or(false));
        }
        let dedicated_image_fs = self.dedicated_image_fs.unwrap_or(false);
        let mut active = self.pods.active();
        let mut summary = self.stats.summary(&active).await;
        let mut observations = observe(&summary);
        let now = Instant::now();

        let mut met = thresholds_met(&self.thresholds, &observations, false);
        if !self.unresolved.is_empty() {
            let unresolved = thresholds_met(&self.unresolved, &observations, true);
            met = merge_thresholds(met, unresolved);
        }
        self.first_observed = first_observed_at(&met, &self.first_observed, now);
        self.pressures_seen =
            pressures_last_observed(&met, std::mem::take(&mut self.pressures_seen), now);
        let period = self.config.pressure_transition_period;
        self.pressures_seen
            .retain(|_, at| now.saturating_duration_since(*at) < period);
        self.alerts
            .set_pressures(&pressures_since(&self.pressures_seen, period, now));
        let mut met = met_grace_period(&self.first_observed, now);
        self.unresolved.clone_from(&met);

        let mut over_limit = Vec::new();
        for pod in &active {
            let judging = async {
                let stats = summary.pod(uid(pod))?;
                storage_violation(pod, stats, dedicated_image_fs)
            };
            let violation = supervision::contained("eviction manager", uid(pod), judging).await;
            if let Some((limit, message)) = violation.flatten() {
                let order = Termination {
                    reason: REASON.to_owned(),
                    message,
                    grace_seconds: IMMEDIATE_GRACE_SECONDS,
                    disruption: None,
                };
                if self.evict(pod, order, BTreeMap::new()) {
                    crate::metrics::evicted(limit, None);
                    over_limit.push(uid(pod).to_owned());
                }
            }
        }
        if !over_limit.is_empty() {
            self.freeing_disk = true;
            return over_limit;
        }

        by_eviction_priority(&mut met);
        let Some(to_reclaim) = met.first().copied() else {
            self.undecided = None;
            return Vec::new();
        };
        let resource = to_reclaim.signal.resource();
        tracing::info!(resource = resource.as_str(), "attempting to reclaim");
        self.events.record(
            &node_reference(&self.node_name),
            WARNING,
            "EvictionThresholdMet",
            format!("Attempting to reclaim {}", resource.as_str()),
        );
        if self
            .reclaim_node_level(to_reclaim.signal, dedicated_image_fs)
            .await
        {
            tracing::info!("pressure relieved without evicting pods");
            self.undecided = None;
            return Vec::new();
        }
        if active.is_empty() {
            tracing::warn!("eviction thresholds are met, but no pods are active to evict");
            return Vec::new();
        }
        let ranking = Ranking::of(to_reclaim.signal, dedicated_image_fs);
        self.freeing_disk = matches!(ranking, Ranking::Disk(..));
        if self.freeing_disk {
            let Some(ranked) = self.ranked_by_disk(ranking, began).await else {
                return Vec::new();
            };
            (active, summary) = ranked;
            observations = observe(&summary);
        } else {
            self.undecided = None;
            rank(&mut active, &summary, ranking);
        }
        for pod in &active {
            let grace_seconds = if to_reclaim.is_hard() {
                IMMEDIATE_GRACE_SECONDS
            } else {
                let max = self.config.max_pod_grace_period_seconds;
                let own = pod
                    .spec
                    .as_ref()
                    .and_then(|s| s.termination_grace_period_seconds);
                if max < 0 {
                    own.unwrap_or(DEFAULT_GRACE_SECONDS)
                } else {
                    own.map_or(max, |own| own.min(max))
                }
            };
            let (message, annotations) =
                eviction_message(resource, pod, summary.pod(uid(pod)), &met, &observations);
            let order = Termination {
                reason: REASON.to_owned(),
                disruption: Some(message.clone()),
                message,
                grace_seconds,
            };
            if self.evict(pod, order, annotations) {
                crate::metrics::evicted(to_reclaim.signal.as_str(), Some(now.elapsed()));
                return vec![uid(pod).to_owned()];
            }
            if self.freeing_disk && !is_critical(pod) {
                // It has gone meanwhile. Only the first was certain.
                return Vec::new();
            }
        }
        tracing::warn!("unable to evict any pods from the node");
        Vec::new()
    }

    /// Waits until the evicted pods use nothing of the node any more, so that the next
    /// look sees what evicting them brought.
    async fn wait_for_cleanup(&self, evicted: &[String]) {
        let pending = || {
            evicted
                .iter()
                .filter_map(|uid| self.pods.stopping(uid))
                .max()
        };
        let patience = time_to_kill(pending().unwrap_or(0)).saturating_add(CLEANUP_TIMEOUT);
        let deadline = Instant::now().checked_add(patience);
        while pending().is_some() {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                tracing::warn!(pods = ?evicted, "evicted pods have not stopped in time");
                return;
            }
            tokio::time::sleep(CLEANUP_POLL).await;
        }
        let clearing = async {
            if let Err(error) = self.container_gc.clear(evicted).await {
                tracing::warn!(%error, "removing the containers of evicted pods failed");
            }
            if self.freeing_disk {
                self.stats.settle_deletions().await;
            }
        };
        if tokio::time::timeout(CLEANUP_TIMEOUT, clearing)
            .await
            .is_err()
        {
            tracing::warn!(pods = ?evicted, "what evicted pods leave behind is not gone in time");
        }
    }

    /// As [`Self::synchronize`]; a look that ends in a panic evicted nobody.
    async fn look(&mut self) -> Vec<String> {
        supervision::contained("eviction manager", "", self.synchronize())
            .await
            .unwrap_or_default()
    }

    pub(crate) async fn run(mut self) {
        loop {
            let evicted = self.look().await;
            if evicted.is_empty() {
                tokio::time::sleep(MONITORING_INTERVAL).await;
            } else {
                self.wait_for_cleanup(&evicted).await;
            }
        }
    }
}

#[cfg(test)]
mod tests;
