//! Eviction signals and thresholds, and the pure rules that decide which thresholds are
//! met, what they say about the node, and which pod goes first.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Container, Pod, PodSpec};
use tokio::time::Instant;
use v8s_api::quantity::{Format, Quantity};

use crate::pod::resources::{QosClass, qos_class};
use crate::stats::disk::DirectoryUsage;
use crate::stats::{FsStats, PODS_CONTAINER, PodStats, Summary, VolumeStats};

/// What the node can run short of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Signal {
    /// Memory of the machine not in use.
    MemoryAvailable,
    /// Memory of what pods may use together not in use by them.
    AllocatableMemoryAvailable,
    NodeFsAvailable,
    NodeFsInodesFree,
    ImageFsAvailable,
    ImageFsInodesFree,
    /// Space where containers write. Its threshold is that of the filesystem it is on.
    ContainerFsAvailable,
    ContainerFsInodesFree,
    PidAvailable,
}

impl Signal {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MemoryAvailable => "memory.available",
            Self::AllocatableMemoryAvailable => "allocatableMemory.available",
            Self::NodeFsAvailable => "nodefs.available",
            Self::NodeFsInodesFree => "nodefs.inodesFree",
            Self::ImageFsAvailable => "imagefs.available",
            Self::ImageFsInodesFree => "imagefs.inodesFree",
            Self::ContainerFsAvailable => "containerfs.available",
            Self::ContainerFsInodesFree => "containerfs.inodesFree",
            Self::PidAvailable => "pid.available",
        }
    }

    /// Every signal, by its name.
    pub(crate) fn named(name: &str) -> Option<Self> {
        [
            Self::MemoryAvailable,
            Self::AllocatableMemoryAvailable,
            Self::NodeFsAvailable,
            Self::NodeFsInodesFree,
            Self::ImageFsAvailable,
            Self::ImageFsInodesFree,
            Self::ContainerFsAvailable,
            Self::ContainerFsInodesFree,
            Self::PidAvailable,
        ]
        .into_iter()
        .find(|signal| signal.as_str() == name)
    }

    pub(crate) fn resource(self) -> Resource {
        match self {
            Self::MemoryAvailable | Self::AllocatableMemoryAvailable => Resource::Memory,
            Self::NodeFsAvailable | Self::ImageFsAvailable | Self::ContainerFsAvailable => {
                Resource::EphemeralStorage
            }
            Self::NodeFsInodesFree | Self::ImageFsInodesFree | Self::ContainerFsInodesFree => {
                Resource::Inodes
            }
            Self::PidAvailable => Resource::Pids,
        }
    }

    pub(crate) fn condition(self) -> Pressure {
        match self.resource() {
            Resource::Memory => Pressure::Memory,
            Resource::EphemeralStorage | Resource::Inodes => Pressure::Disk,
            Resource::Pids => Pressure::Pid,
        }
    }

    /// Whether the signal is one of the filesystem containers write to.
    pub(crate) fn is_container_fs(self) -> bool {
        matches!(
            self,
            Self::ContainerFsAvailable | Self::ContainerFsInodesFree
        )
    }
}

/// What eviction wins back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resource {
    Memory,
    EphemeralStorage,
    Inodes,
    Pids,
}

impl Resource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::EphemeralStorage => "ephemeral-storage",
            Self::Inodes => "inodes",
            Self::Pids => "pids",
        }
    }

    fn format(self) -> Format {
        match self {
            Self::Memory | Self::EphemeralStorage => Format::BinarySI,
            Self::Inodes | Self::Pids => Format::DecimalSI,
        }
    }

    pub(crate) fn quantity(self, value: i64) -> Quantity {
        Quantity::new(value, self.format())
    }
}

/// The node conditions eviction signals raise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Pressure {
    Memory,
    Disk,
    Pid,
}

impl Pressure {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "MemoryPressure",
            Self::Disk => "DiskPressure",
            Self::Pid => "PIDPressure",
        }
    }
}

/// An amount of a signal: absolute, or a share of the signal's capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Amount {
    /// Bytes, inodes or process ids.
    Absolute(u64),
    /// Hundredths of a percent of the capacity.
    BasisPoints(u32),
}

impl Amount {
    #[must_use]
    pub const fn percent(percent: u32) -> Self {
        Self::BasisPoints(percent * 100)
    }

    pub(crate) fn of(self, capacity: i64) -> i64 {
        match self {
            Self::Absolute(value) => i64::try_from(value).unwrap_or(i64::MAX),
            Self::BasisPoints(points) => {
                let share = i128::from(capacity) * i128::from(points) / 10_000;
                i64::try_from(share).unwrap_or(i64::MAX)
            }
        }
    }
}

/// Eviction starts when less than `value` of `signal` is available for longer than the
/// grace period, and goes on until `min_reclaim` more than that is available again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Threshold {
    pub signal: Signal,
    pub value: Amount,
    /// Zero makes the threshold a hard one.
    pub grace_period: Duration,
    pub min_reclaim: Option<Amount>,
}

impl Threshold {
    #[must_use]
    pub const fn hard(signal: Signal, value: Amount) -> Self {
        Self {
            signal,
            value,
            grace_period: Duration::ZERO,
            min_reclaim: None,
        }
    }

    pub(crate) fn is_hard(&self) -> bool {
        self.grace_period.is_zero()
    }
}

/// When pods are evicted to keep the node alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictionConfig {
    pub thresholds: Vec<Threshold>,
    /// A pressure condition stays for this long after its threshold was last met.
    pub pressure_transition_period: Duration,
    /// The longest a pod evicted for a soft threshold gets to stop; as long as the pod
    /// asks for when negative.
    pub max_pod_grace_period_seconds: i64,
}

impl Default for EvictionConfig {
    fn default() -> Self {
        Self {
            thresholds: vec![
                Threshold::hard(Signal::MemoryAvailable, Amount::Absolute(100 * 1024 * 1024)),
                // Small disks: little is held back, and once evicting, enough is freed
                // not to be back at once.
                Threshold {
                    min_reclaim: Some(Amount::percent(10)),
                    ..Threshold::hard(Signal::NodeFsAvailable, Amount::percent(5))
                },
                Threshold::hard(Signal::NodeFsInodesFree, Amount::percent(5)),
                Threshold {
                    min_reclaim: Some(Amount::percent(10)),
                    ..Threshold::hard(Signal::ImageFsAvailable, Amount::percent(5))
                },
                Threshold::hard(Signal::ImageFsInodesFree, Amount::percent(5)),
            ],
            pressure_transition_period: Duration::from_secs(300),
            max_pod_grace_period_seconds: 0,
        }
    }
}

impl EvictionConfig {
    /// What the hard threshold on `signal` keeps free of `capacity`.
    pub(crate) fn hard_reservation(&self, signal: Signal, capacity: u64) -> u64 {
        let capacity = i64::try_from(capacity).unwrap_or(i64::MAX);
        self.thresholds
            .iter()
            .filter(|t| t.signal == signal && t.is_hard())
            .map(|t| t.value.of(capacity).unsigned_abs())
            .max()
            .unwrap_or(0)
    }

    /// The thresholds in force: the configured ones, for each hard threshold on the
    /// machine's memory the same on the memory of all pods together, and on the
    /// filesystem containers write to those of the images' filesystem, which the runtime
    /// keeps both on, or of the node's when images have none of their own.
    pub(crate) fn effective_thresholds(&self, dedicated_image_fs: bool) -> Vec<Threshold> {
        let mut thresholds = self.thresholds.clone();
        thresholds.retain(|t| !t.signal.is_container_fs());
        let allocatable = self
            .thresholds
            .iter()
            .filter(|t| t.signal == Signal::MemoryAvailable && t.is_hard())
            .map(|t| Threshold {
                signal: Signal::AllocatableMemoryAvailable,
                ..*t
            });
        let container_fs = self.thresholds.iter().filter_map(|t| {
            let signal = match (t.signal, dedicated_image_fs) {
                (Signal::NodeFsAvailable, false) | (Signal::ImageFsAvailable, true) => {
                    Signal::ContainerFsAvailable
                }
                (Signal::NodeFsInodesFree, false) | (Signal::ImageFsInodesFree, true) => {
                    Signal::ContainerFsInodesFree
                }
                _ => return None,
            };
            Some(Threshold { signal, ..*t })
        });
        thresholds.extend(allocatable);
        thresholds.extend(container_fs);
        thresholds
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Observation {
    pub available: i64,
    pub capacity: i64,
}

pub(crate) type Observations = BTreeMap<Signal, Observation>;

fn observation(available: Option<u64>, capacity: Option<u64>) -> Option<Observation> {
    Some(Observation {
        available: i64::try_from(available?).unwrap_or(i64::MAX),
        capacity: i64::try_from(capacity?).unwrap_or(i64::MAX),
    })
}

pub(crate) fn observe(summary: &Summary) -> Observations {
    let mut observations = Observations::new();
    let mut put = |signal, observed: Option<Observation>| {
        if let Some(observed) = observed {
            observations.insert(signal, observed);
        }
    };
    let node = &summary.node;
    put(
        Signal::MemoryAvailable,
        node.memory.as_ref().and_then(|m| {
            observation(
                m.available_bytes,
                Some(m.available_bytes?.saturating_add(m.working_set_bytes?)),
            )
        }),
    );
    put(
        Signal::AllocatableMemoryAvailable,
        node.system_container(PODS_CONTAINER)
            .and_then(|c| c.memory.as_ref())
            .and_then(|m| {
                observation(
                    m.available_bytes,
                    Some(m.available_bytes?.saturating_add(m.working_set_bytes?)),
                )
            }),
    );
    let space = |fs: &FsStats| observation(fs.available_bytes, fs.capacity_bytes);
    let inodes = |fs: &FsStats| observation(fs.inodes_free, fs.inodes);
    put(Signal::NodeFsAvailable, node.fs.as_ref().and_then(space));
    put(Signal::NodeFsInodesFree, node.fs.as_ref().and_then(inodes));
    let image_fs = node.runtime.as_ref().and_then(|r| r.image_fs.as_ref());
    put(Signal::ImageFsAvailable, image_fs.and_then(space));
    put(Signal::ImageFsInodesFree, image_fs.and_then(inodes));
    let container_fs = node.runtime.as_ref().and_then(|r| r.container_fs.as_ref());
    put(Signal::ContainerFsAvailable, container_fs.and_then(space));
    put(Signal::ContainerFsInodesFree, container_fs.and_then(inodes));
    put(
        Signal::PidAvailable,
        node.rlimit.as_ref().and_then(|r| {
            let max = r.max_pid?;
            Some(Observation {
                available: max.saturating_sub(r.running_processes?),
                capacity: max,
            })
        }),
    );
    observations
}

/// The thresholds whose signal is below their value, or with `enforce_min_reclaim` below
/// value plus minimum reclaim. Thresholds without an observation are not met.
pub(crate) fn thresholds_met(
    thresholds: &[Threshold],
    observations: &Observations,
    enforce_min_reclaim: bool,
) -> Vec<Threshold> {
    thresholds
        .iter()
        .filter(|threshold| {
            let Some(observed) = observations.get(&threshold.signal) else {
                return false;
            };
            let mut quantity = threshold.value.of(observed.capacity);
            if enforce_min_reclaim && let Some(reclaim) = threshold.min_reclaim {
                quantity = quantity.saturating_add(reclaim.of(observed.capacity));
            }
            quantity > observed.available
        })
        .copied()
        .collect()
}

pub(crate) fn merge_thresholds(
    mut met: Vec<Threshold>,
    unresolved: Vec<Threshold>,
) -> Vec<Threshold> {
    for threshold in unresolved {
        if !met.contains(&threshold) {
            met.push(threshold);
        }
    }
    met
}

/// When each of `thresholds` was first met without interruption.
pub(crate) fn first_observed_at(
    thresholds: &[Threshold],
    previous: &HashMap<Threshold, Instant>,
    now: Instant,
) -> HashMap<Threshold, Instant> {
    thresholds
        .iter()
        .map(|t| (*t, previous.get(t).copied().unwrap_or(now)))
        .collect()
}

/// The thresholds that have been met for their whole grace period.
pub(crate) fn met_grace_period(
    observed_at: &HashMap<Threshold, Instant>,
    now: Instant,
) -> Vec<Threshold> {
    let mut met: Vec<Threshold> = observed_at
        .iter()
        .filter(|(threshold, at)| now.saturating_duration_since(**at) >= threshold.grace_period)
        .map(|(threshold, _)| *threshold)
        .collect();
    met.sort_by_key(|t| (t.signal, t.grace_period));
    met
}

/// Memory is reclaimed before anything else.
pub(crate) fn by_eviction_priority(thresholds: &mut [Threshold]) {
    thresholds.sort_by_key(|t| t.signal.resource() != Resource::Memory);
}

pub(crate) type PressuresSeen = BTreeMap<Pressure, Instant>;

/// Notes `now` for every pressure `thresholds` raise.
pub(crate) fn pressures_last_observed(
    thresholds: &[Threshold],
    mut previous: PressuresSeen,
    now: Instant,
) -> PressuresSeen {
    for threshold in thresholds {
        previous.insert(threshold.signal.condition(), now);
    }
    previous
}

/// The pressures seen within `period`.
pub(crate) fn pressures_since(
    seen: &PressuresSeen,
    period: Duration,
    now: Instant,
) -> Vec<Pressure> {
    seen.iter()
        .filter(|(_, at)| now.saturating_duration_since(**at) < period)
        .map(|(pressure, _)| *pressure)
        .collect()
}

fn parse(text: &k8s_openapi::apimachinery::pkg::api::resource::Quantity) -> Option<Quantity> {
    text.0.parse().ok()
}

fn is_sidecar(container: &Container) -> bool {
    container.restart_policy.as_deref() == Some("Always")
}

/// What the pod requests of `resource`: the pod-level request when there is one, else
/// the sum over its containers or the largest need while it initialises, plus its overhead
/// when it requests any.
pub(crate) fn pod_request(pod: &Pod, resource: Resource) -> Quantity {
    let name = resource.as_str();
    let mut total = Quantity::new(0, resource.format());
    let default_spec = PodSpec::default();
    let spec = pod.spec.as_ref().unwrap_or(&default_spec);
    let request = |container: &Container| {
        container
            .resources
            .as_ref()
            .and_then(|r| r.requests.as_ref())
            .and_then(|r| r.get(name))
            .and_then(parse)
    };
    let pod_level = spec
        .resources
        .as_ref()
        .and_then(|r| r.requests.as_ref())
        .and_then(|r| r.get(name))
        .and_then(parse);
    if let Some(pod_level) = pod_level {
        total.add(&pod_level);
    } else {
        for container in &spec.containers {
            if let Some(request) = request(container) {
                total.add(&request);
            }
        }
        // Sidecars keep running: each adds to what follows it and to the containers.
        let mut sidecars = Quantity::new(0, resource.format());
        let mut init_peak = Quantity::new(0, resource.format());
        for container in spec.init_containers.iter().flatten() {
            let mut needed = sidecars.clone();
            if let Some(request) = request(container) {
                needed.add(&request);
                if is_sidecar(container) {
                    sidecars.add(&request);
                }
            }
            if needed.cmp(&init_peak) == Ordering::Greater {
                init_peak = needed;
            }
        }
        total.add(&sidecars);
        if init_peak.cmp(&total) == Ordering::Greater {
            total = init_peak;
        }
        let extra = crate::pod::extra_resources::of_pod(pod)
            .and_then(|extra| extra.requests.get(name).and_then(parse));
        if let Some(extra) = extra {
            total.add(&extra);
        }
    }
    let overhead = spec
        .overhead
        .as_ref()
        .and_then(|o| o.get(name))
        .and_then(parse);
    if let Some(overhead) = overhead
        && !total.is_zero()
    {
        total.add(&overhead);
    }
    total
}

const SYSTEM_CRITICAL_PRIORITY: i32 = 2_000_000_000;
const CONFIG_SOURCE_ANNOTATION: &str = "kubernetes.io/config.source";
const CONFIG_MIRROR_ANNOTATION: &str = "kubernetes.io/config.mirror";

/// Pods the node needs itself; they are neither evicted nor turned away under pressure.
pub(crate) fn is_critical(pod: &Pod) -> bool {
    let annotations = pod.metadata.annotations.as_ref();
    let is_static = annotations
        .and_then(|a| a.get(CONFIG_SOURCE_ANNOTATION))
        .is_some_and(|source| source != "api");
    let is_mirror = annotations.is_some_and(|a| a.contains_key(CONFIG_MIRROR_ANNOTATION));
    let priority = pod.spec.as_ref().and_then(|s| s.priority);
    is_static || is_mirror || priority.is_some_and(|p| p >= SYSTEM_CRITICAL_PRIORITY)
}

fn priority(pod: &Pod) -> i32 {
    pod.spec.as_ref().and_then(|s| s.priority).unwrap_or(0)
}

/// Which directories count towards a pod's use of a filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiskParts {
    pub rootfs: bool,
    pub logs: bool,
    pub volumes: bool,
}

fn fs_amount(fs: Option<&FsStats>, resource: Resource) -> i64 {
    let amount = fs.and_then(|fs| match resource {
        Resource::Inodes => fs.inodes_used,
        _ => fs.used_bytes,
    });
    i64::try_from(amount.unwrap_or(0)).unwrap_or(i64::MAX)
}

fn directory_amount(usage: DirectoryUsage, resource: Resource) -> i64 {
    let amount = match resource {
        Resource::Inodes => usage.inodes,
        _ => usage.bytes,
    };
    i64::try_from(amount).unwrap_or(i64::MAX)
}

/// What evicting the pod frees on the filesystem; what it keeps in volumes from elsewhere,
/// such as those of claims, is not part of it.
fn pod_disk_usage(pod: &Pod, stats: &PodStats, parts: DiskParts, resource: Resource) -> i64 {
    let mut used: i64 = 0;
    if parts.rootfs {
        used = used.saturating_add(directory_amount(stats.idle.layers, resource));
    }
    if parts.logs {
        used = used.saturating_add(directory_amount(stats.idle.logs, resource));
    }
    for container in &stats.containers {
        if parts.rootfs {
            used = used.saturating_add(fs_amount(container.rootfs.as_ref(), resource));
        }
        if parts.logs {
            used = used.saturating_add(fs_amount(container.logs.as_ref(), resource));
        }
    }
    if parts.volumes {
        let empty_dirs: Vec<&str> = pod
            .spec
            .iter()
            .flat_map(|spec| spec.volumes.iter().flatten())
            .filter(|volume| volume.empty_dir.is_some())
            .map(|volume| volume.name.as_str())
            .collect();
        let is_local = |volume: &&VolumeStats| empty_dirs.contains(&volume.name.as_str());
        for volume in stats.volumes.iter().filter(is_local) {
            used = used.saturating_add(fs_amount(Some(&volume.fs), resource));
        }
    }
    used
}

pub(crate) fn memory_usage(stats: &PodStats) -> i64 {
    let used = stats.memory.as_ref().and_then(|m| m.working_set_bytes);
    i64::try_from(used.unwrap_or(0)).unwrap_or(i64::MAX)
}

fn process_usage(stats: &PodStats) -> i64 {
    let count = stats.process.as_ref().and_then(|p| p.process_count);
    i64::try_from(count.unwrap_or(0)).unwrap_or(i64::MAX)
}

/// How pods are ordered for eviction under one signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ranking {
    Memory,
    Pids,
    Disk(DiskParts, Resource),
}

impl Ranking {
    /// The ranking for `signal` on a node whose images do or do not live on a filesystem
    /// of their own.
    pub(crate) fn of(signal: Signal, dedicated_image_fs: bool) -> Self {
        let all = DiskParts {
            rootfs: true,
            logs: true,
            volumes: true,
        };
        let node_only = DiskParts {
            rootfs: false,
            ..all
        };
        let image_only = DiskParts {
            rootfs: true,
            logs: false,
            volumes: false,
        };
        match signal {
            Signal::MemoryAvailable | Signal::AllocatableMemoryAvailable => Self::Memory,
            Signal::PidAvailable => Self::Pids,
            Signal::NodeFsAvailable | Signal::NodeFsInodesFree => Self::Disk(
                if dedicated_image_fs { node_only } else { all },
                signal.resource(),
            ),
            Signal::ImageFsAvailable
            | Signal::ImageFsInodesFree
            | Signal::ContainerFsAvailable
            | Signal::ContainerFsInodesFree => Self::Disk(
                if dedicated_image_fs { image_only } else { all },
                signal.resource(),
            ),
        }
    }
}

/// What decides which of two pods goes first.
struct Standing {
    /// It uses more than it requests.
    exceeds: bool,
    priority: i32,
    /// By how much its usage is above the request.
    above: Quantity,
}

impl Standing {
    /// That of a pod which uses `used` of what `ranking` is about.
    fn new(pod: &Pod, used: i64, ranking: Ranking) -> Self {
        // The request the pod is held against, and the one its usage is measured from;
        // inodes are not requested, yet storage requests rank them.
        let nothing = Quantity::new(0, Format::DecimalSI);
        let (held, request) = match ranking {
            Ranking::Memory => {
                let request = pod_request(pod, Resource::Memory);
                (Some(request.clone()), request)
            }
            Ranking::Disk(_, resource) => {
                let request = pod_request(pod, Resource::EphemeralStorage);
                let held = match resource {
                    Resource::EphemeralStorage => request.clone(),
                    _ => nothing,
                };
                (Some(held), request)
            }
            Ranking::Pids => (None, nothing),
        };
        let mut above = Quantity::new(used, Format::BinarySI);
        above.sub(&request);
        Self {
            exceeds: held.is_some_and(|held| held.cmp_i64(used) == Ordering::Less),
            priority: priority(pod),
            above,
        }
    }

    fn order(&self, other: &Self) -> Ordering {
        other
            .exceeds
            .cmp(&self.exceeds)
            .then_with(|| self.priority.cmp(&other.priority))
            .then_with(|| other.above.cmp(&self.above))
    }
}

fn used(pod: &Pod, stats: &PodStats, ranking: Ranking) -> i64 {
    match ranking {
        Ranking::Memory => memory_usage(stats),
        Ranking::Pids => process_usage(stats),
        // It hides what it holds, whatever is known of it.
        Ranking::Disk(parts, _) if parts.volumes && stats.unmeasurable().is_some() => i64::MAX,
        Ranking::Disk(parts, resource) => pod_disk_usage(pod, stats, parts, resource),
    }
}

fn stats_of<'a>(pod: &Pod, summary: &'a Summary) -> Option<&'a PodStats> {
    summary.pod(pod.metadata.uid.as_deref().unwrap_or_default())
}

/// Orders `pods` so that the first is evicted first: pods without stats, then pods using
/// more than they request, then by priority, then by how far usage exceeds the request.
/// Under pressure on process ids only priority and the number of processes count.
pub(crate) fn rank(pods: &mut [Arc<Pod>], summary: &Summary, ranking: Ranking) {
    let standing = |pod: &Pod| {
        let stats = stats_of(pod, summary)?;
        Some(Standing::new(pod, used(pod, stats, ranking), ranking))
    };
    pods.sort_by(|a, b| match (standing(a), standing(b)) {
        (Some(a), Some(b)) => a.order(&b),
        (a, b) => a.is_some().cmp(&b.is_some()),
    });
}

/// Whether it is certain that of the `ranked` pods the first evictable one goes first,
/// although some may hold more on disk than was measured of them. More than the filesystem
/// holds besides what is known of the pods it cannot be.
pub(crate) fn is_first_certain(ranked: &[Arc<Pod>], summary: &Summary, ranking: Ranking) -> bool {
    let Ranking::Disk(parts, resource) = ranking else {
        return true;
    };
    let node = &summary.node;
    let fs = if parts.logs || parts.volumes {
        node.fs.as_ref()
    } else {
        node.runtime.as_ref().and_then(|r| r.image_fs.as_ref())
    };
    let held = fs.and_then(|fs| match resource {
        Resource::Inodes => fs.inodes?.checked_sub(fs.inodes_free?),
        _ => fs.capacity_bytes?.checked_sub(fs.available_bytes?),
    });
    let known = |pod: &Pod| {
        let stats = stats_of(pod, summary)?;
        Some(pod_disk_usage(pod, stats, parts, resource))
    };
    let unknown = held.map_or(i64::MAX, |held| {
        ranked
            .iter()
            .filter_map(|pod| known(pod))
            .fold(i64::try_from(held).unwrap_or(i64::MAX), i64::saturating_sub)
            .max(0)
    });

    let mut evictable = ranked.iter().filter(|pod| !is_critical(pod));
    let Some(first) = evictable.next() else {
        return true;
    };
    let first_used = stats_of(first, summary).map_or(0, |stats| used(first, stats, ranking));
    let first = Standing::new(first, first_used, ranking);
    evictable.all(|pod| {
        let unsure = stats_of(pod, summary).is_none_or(|stats| {
            (parts.rootfs && stats.unsure.layers)
                || ((parts.logs || parts.volumes) && stats.unsure.directories)
        });
        let most = known(pod).unwrap_or(0).saturating_add(unknown);
        !unsure || Standing::new(pod, most, ranking).order(&first) != Ordering::Less
    })
}

/// Whether a pod may start while the node is under `pressures`: always when it is
/// critical; under memory pressure alone also when it requests resources or tolerates the
/// memory pressure taint.
pub(crate) fn admits(pod: &Pod, pressures: &[Pressure]) -> bool {
    if pressures.is_empty() || is_critical(pod) {
        return true;
    }
    if pressures != [Pressure::Memory] {
        return false;
    }
    if qos_class(pod) != QosClass::BestEffort {
        return true;
    }
    let tolerations = pod.spec.as_ref().and_then(|s| s.tolerations.as_ref());
    tolerations.into_iter().flatten().any(|toleration| {
        let effect = toleration.effect.as_deref().unwrap_or_default();
        let key = toleration.key.as_deref().unwrap_or_default();
        let exists = toleration.operator.as_deref() == Some("Exists");
        (effect.is_empty() || effect == "NoSchedule")
            && ((key.is_empty() && exists)
                || (key == "node.kubernetes.io/memory-pressure"
                    && (exists || toleration.value.as_deref().unwrap_or_default().is_empty())))
    })
}

#[cfg(test)]
mod tests;
