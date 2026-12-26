//! Resource usage of the node, its pods and their containers, in the shape of the
//! kubelet's stats summary.
//!
//! The cgroups the agent owns (the node's root, `kubepods`, one per pod) are read
//! directly; what only the runtime knows (containers, their writable layers, the image
//! filesystem) comes from CRI; directories are measured on disk. Swap and pressure stalls
//! of a container are read from its cgroup, and its CPU and memory too where the runtime
//! does not tell them. The network of a pod is that of its sandbox's process.

pub(crate) mod cgroup;
mod containers;
pub(crate) mod disk;
pub(crate) mod host;
mod load;
mod pod_disk;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use serde::Serialize;
use tokio::time::Instant;

use self::cgroup::Memory;
use self::containers::{OfPod, Told, Used};
use self::disk::{DirectoryUsage, Extent};
use self::load::{IoStats, PsiStats, SwapStats};
use self::pod_disk::{Directories, PodDisk, PodDisks, Sizes};
use crate::cri::{Runtime, v1};
use crate::node::Machine;
use crate::pod::generate::{pod_dir, pod_log_dir};
use crate::pod::resources::pod_cgroup_path;
use crate::pod::runtime_pod::{name, namespace, uid};
use crate::volume::VolumeUsage;
use crate::{Clock, Config, api, sys};

/// The cgroup that holds every pod.
pub(crate) const PODS_CGROUP: &str = "kubepods.slice";
/// What containerd calls the cgroup of a container or sandbox, before its id.
pub(crate) const CONTAINER_SCOPE: &str = "cri-containerd-";
/// The unit of the container runtime, which the agent's own unit requires.
pub(crate) const RUNTIME_CGROUP: &str = "system.slice/containerd.service";
/// Name of the system container that reports the cgroup of all pods.
pub(crate) const PODS_CONTAINER: &str = "pods";
const AGENT_CONTAINER: &str = "kubelet";
const RUNTIME_CONTAINER: &str = "runtime";
/// The interface the kubelet takes for the default one of a machine.
const DEFAULT_INTERFACE: &str = "eth0";
/// How long a summary waits for the sizes of directories.
const DISK_USAGE_PATIENCE: Duration = Duration::from_secs(5);
/// The runtime measures writable layers in the background; how often it is asked whether
/// it has.
const LAYERS_POLL: Duration = Duration::from_secs(1);
/// That the runtime tells too little is said in the journal once in this time.
const COMPLAIN_EVERY: Duration = Duration::from_secs(60);
const EMPTY_DIR_PLUGIN: &str = "kubernetes.io~empty-dir";

#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Summary {
    pub node: NodeStats,
    pub pods: Vec<PodStats>,
    /// The runtime failed to tell a part of it.
    #[serde(skip)]
    pub incomplete: bool,
}

impl Summary {
    pub(crate) fn pod(&self, uid: &str) -> Option<&PodStats> {
        self.pods.iter().find(|p| p.pod_ref.uid == uid)
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NodeStats {
    pub node_name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub system_containers: Vec<ContainerStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<Time>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io: Option<IoStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap: Option<SwapStats>,
    /// The filesystem that holds the agent's state: volumes and logs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs: Option<FsStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rlimit: Option<RlimitStats>,
}

impl PodStats {
    /// A volume that cannot be measured.
    pub(crate) fn unmeasurable(&self) -> Option<&VolumeStats> {
        self.volumes.iter().find(|volume| volume.unmeasurable)
    }
}

impl NodeStats {
    pub(crate) fn system_container(&self, name: &str) -> Option<&ContainerStats> {
        self.system_containers.iter().find(|c| c.name == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RuntimeStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_fs: Option<FsStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_fs: Option<FsStats>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RlimitStats {
    pub time: Time,
    #[serde(rename = "maxpid", skip_serializing_if = "Option::is_none")]
    pub max_pid: Option<i64>,
    #[serde(rename = "curproc", skip_serializing_if = "Option::is_none")]
    pub running_processes: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub(crate) struct PodReference {
    pub name: String,
    pub namespace: String,
    pub uid: String,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub(crate) struct PodStats {
    #[serde(rename = "podRef")]
    pub pod_ref: PodReference,
    #[serde(rename = "startTime", skip_serializing_if = "Option::is_none")]
    pub start_time: Option<Time>,
    pub containers: Vec<ContainerStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io: Option<IoStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap: Option<SwapStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkStats>,
    #[serde(rename = "volume", skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeStats>,
    #[serde(rename = "ephemeral-storage", skip_serializing_if = "Option::is_none")]
    pub ephemeral_storage: Option<FsStats>,
    #[serde(rename = "process_stats", skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessStats>,
    #[serde(skip)]
    pub idle: IdleContainers,
    #[serde(skip)]
    pub unsure: Unsure,
}

/// What the containers of a pod that do not run hold on disk. As upstream the summary does
/// not show it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct IdleContainers {
    pub layers: DirectoryUsage,
    pub logs: DirectoryUsage,
}

/// Which figures of [`StatsProvider::measured`] were not measured in time: the pod holds at
/// least that much.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Unsure {
    /// The writable layers of its containers.
    pub layers: bool,
    /// Its logs and volumes.
    pub directories: bool,
}

/// A moment on both clocks: that of the machine, which the runtime goes by, and one that
/// nobody sets.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Moment {
    pub at: Instant,
    unix_nanos: i64,
}

impl Moment {
    pub(crate) fn now() -> Self {
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO);
        Self {
            at: Instant::now(),
            unix_nanos: i64::try_from(since_epoch.as_nanos()).unwrap_or(i64::MAX),
        }
    }
}

/// How new the figures of a summary have to be, and until when it waits for them.
#[derive(Clone, Copy)]
struct Wanted {
    /// `None` takes those that are there.
    since: Option<Moment>,
    deadline: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub(crate) struct ProcessStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_count: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContainerStats {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<Time>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io: Option<IoStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap: Option<SwapStats>,
    /// The container's writable layer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<FsStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logs: Option<FsStats>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CpuStats {
    pub time: Time,
    /// Average use since the sample before this one; absent on the first sample.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_nano_cores: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_core_nano_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psi: Option<PsiStats>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MemoryStats {
    pub time: Time,
    /// The cgroup's limit, or the machine's memory without one, less the working set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_bytes: Option<u64>,
    /// Usage without the file pages the kernel reclaims first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_set_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rss_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_faults: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub major_page_faults: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psi: Option<PsiStats>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FsStats {
    pub time: Time,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inodes_free: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inodes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inodes_used: Option<u64>,
}

impl FsStats {
    /// A whole filesystem as the kernel reports it.
    fn of_filesystem(fs: &sys::Filesystem, time: Time) -> Self {
        Self {
            time,
            available_bytes: Some(fs.available_bytes),
            capacity_bytes: Some(fs.capacity_bytes),
            used_bytes: Some(fs.capacity_bytes.saturating_sub(fs.free_bytes)),
            inodes_free: Some(fs.inodes_free),
            inodes: Some(fs.inodes),
            inodes_used: Some(fs.inodes.saturating_sub(fs.inodes_free)),
        }
    }

    /// What one user holds of a filesystem.
    fn of_usage(usage: DirectoryUsage, fs: Option<&sys::Filesystem>, time: Time) -> Self {
        Self {
            time,
            available_bytes: fs.map(|f| f.available_bytes),
            capacity_bytes: fs.map(|f| f.capacity_bytes),
            used_bytes: Some(usage.bytes),
            inodes_free: fs.map(|f| f.inodes_free),
            inodes: fs.map(|f| f.inodes),
            inodes_used: Some(usage.inodes),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InterfaceStats {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_errors: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_errors: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct NetworkStats {
    pub time: Time,
    /// The pod's default interface, or the machine's `eth0`.
    #[serde(flatten)]
    pub default: InterfaceStats,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<InterfaceStats>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VolumeStats {
    pub name: String,
    #[serde(rename = "pvcRef", skip_serializing_if = "Option::is_none")]
    pub claim: Option<ClaimReference>,
    #[serde(flatten)]
    pub fs: FsStats,
    /// It has too many or too deep directories to tell what it holds, which no ordinary
    /// use comes near: `fs` is only a part of it.
    #[serde(skip)]
    pub unmeasurable: bool,
}

/// The persistent volume claim behind a volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ClaimReference {
    pub name: String,
    pub namespace: String,
}

/// The smaller of the kernel's limits on process ids and on threads, and the number of
/// tasks that exist, from the files of `/proc`.
fn rlimit(proc: &Path, time: Time) -> RlimitStats {
    let max_pid = ["sys/kernel/pid_max", "sys/kernel/threads-max"]
        .iter()
        .filter_map(|file| cgroup::number(&proc.join(file)))
        .min()
        .and_then(|max| i64::try_from(max).ok());
    let running_processes =
        std::fs::read_to_string(proc.join("loadavg"))
            .ok()
            .and_then(|loadavg| {
                let tasks = loadavg.split(' ').nth(3)?;
                tasks.split_once('/')?.1.trim().parse().ok()
            });
    RlimitStats {
        time,
        max_pid,
        running_processes,
    }
}

fn psi(dir: &Path, resource: &str) -> Option<PsiStats> {
    cgroup::pressure(dir, resource).map(PsiStats::from)
}

fn value(wrapped: Option<&v1::UInt64Value>) -> Option<u64> {
    wrapped.map(|w| w.value)
}

/// The interfaces a process sees: those of its pod, or the machine's own.
fn network(proc: &Path, pid: u32, time: Time) -> Option<NetworkStats> {
    let interfaces: Vec<InterfaceStats> = host::interfaces(proc, pid)
        .into_iter()
        .map(|interface| InterfaceStats {
            rx_bytes: Some(interface.received[0]),
            rx_errors: Some(interface.received[2]),
            tx_bytes: Some(interface.transmitted[0]),
            tx_errors: Some(interface.transmitted[2]),
            name: interface.name,
        })
        .collect();
    (!interfaces.is_empty()).then(|| NetworkStats {
        time,
        default: interfaces
            .iter()
            .find(|interface| interface.name == DEFAULT_INTERFACE)
            .cloned()
            .unwrap_or_default(),
        interfaces,
    })
}

/// The filesystems behind the node's storage signals.
#[derive(Debug, Clone, Default)]
struct Filesystems {
    node: Option<sys::Filesystem>,
    image: Option<sys::Filesystem>,
}

pub(crate) struct StatsProvider<R> {
    runtime: Arc<R>,
    clock: Clock,
    node_name: String,
    memory_capacity: u64,
    huge_page_bytes: u64,
    swap_capacity: u64,
    /// When this agent started.
    started: Time,
    cgroup_root: PathBuf,
    root_dir: PathBuf,
    pod_logs_dir: PathBuf,
    proc: PathBuf,
    /// The last CPU reading per cgroup, to turn the counters into rates. Holds the node,
    /// its system containers, the pods of the last summary and those of their containers
    /// whose use the runtime did not tell.
    cpu_samples: Mutex<HashMap<String, (u64, i64)>>,
    /// Of the pods of the last summary.
    disk: PodDisks,
    /// The volumes that do not count towards what a pod holds on the node's filesystem.
    volume_usage: Option<Arc<VolumeUsage>>,
    /// When the journal was last told that the runtime tells too little.
    complained: Mutex<Option<Instant>>,
}

fn layer(used: &Used) -> Option<&v1::FilesystemUsage> {
    used.usage.as_ref()?.writable_layer.as_ref()
}

fn layer_usage(layer: &v1::FilesystemUsage) -> DirectoryUsage {
    DirectoryUsage {
        bytes: value(layer.used_bytes.as_ref()).unwrap_or(0),
        inodes: value(layer.inodes_used.as_ref()).unwrap_or(0),
    }
}

/// Whether what the container holds in its writable layer is known as of `since`. One
/// made after that holds at most what came since.
fn is_layer_known(used: &Used, since: Moment) -> bool {
    used.container.created_at >= since.unix_nanos
        || layer(used).is_some_and(|layer| layer.timestamp >= since.unix_nanos)
}

impl<R: Runtime> StatsProvider<R> {
    pub(crate) fn new(runtime: Arc<R>, clock: Clock, config: &Config, machine: &Machine) -> Self {
        Self {
            runtime,
            clock,
            node_name: config.node_name.clone(),
            memory_capacity: machine.memory_bytes,
            huge_page_bytes: machine.huge_page_bytes(),
            swap_capacity: machine.swap_bytes,
            started: api::time_from_nanos(clock.unix_nanos()),
            cgroup_root: config.cgroup_root.clone(),
            root_dir: config.root_dir.clone(),
            pod_logs_dir: config.pod_logs_dir.clone(),
            proc: PathBuf::from("/proc"),
            cpu_samples: Mutex::new(HashMap::new()),
            disk: PodDisks::default(),
            volume_usage: None,
            complained: Mutex::new(None),
        }
    }

    /// Adds the volumes that are measured in the background to the pods' stats.
    pub(crate) fn with_volume_usage(mut self, usage: Arc<VolumeUsage>) -> Self {
        self.volume_usage = Some(usage);
        self
    }

    fn mounted_volumes(&self, pod: &Pod) -> Vec<VolumeStats> {
        let Some(usage) = &self.volume_usage else {
            return Vec::new();
        };
        usage
            .of_pod(uid(pod))
            .into_iter()
            .map(|(name, measured)| VolumeStats {
                name,
                claim: measured.claim.map(|claim| ClaimReference {
                    name: claim,
                    namespace: namespace(pod).to_owned(),
                }),
                fs: FsStats {
                    time: api::time_from_nanos(measured.unix_nanos),
                    available_bytes: Some(measured.figures.available_bytes),
                    capacity_bytes: Some(measured.figures.capacity_bytes),
                    used_bytes: Some(measured.figures.used_bytes),
                    inodes_free: Some(measured.figures.inodes_free),
                    inodes: Some(measured.figures.inodes),
                    inodes_used: Some(measured.figures.inodes_used),
                },
                unmeasurable: false,
            })
            .collect()
    }

    fn now(&self) -> Time {
        api::time_from_nanos(self.clock.unix_nanos())
    }

    fn complain(&self, failures: &[String]) {
        let mut last = self
            .complained
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !failures.is_empty() && last.is_none_or(|at| at.elapsed() >= COMPLAIN_EVERY) {
            *last = Some(Instant::now());
            let failures = failures.join("; ");
            tracing::warn!(%failures, "the runtime does not tell all figures of the pods");
        }
    }

    fn cpu(&self, key: &str, dir: &Path, keep: &mut Vec<String>) -> Option<CpuStats> {
        let usage = cgroup::cpu(dir)?.usage_nanos;
        let now = self.clock.unix_nanos();
        keep.push(key.to_owned());
        let previous = self
            .cpu_samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), (usage, now));
        let rate = previous.and_then(|(before, at)| {
            let elapsed = u64::try_from(now - at).ok().filter(|e| *e > 0)?;
            let used = u128::from(usage.checked_sub(before)?);
            u64::try_from(used * 1_000_000_000 / u128::from(elapsed)).ok()
        });
        Some(CpuStats {
            time: self.now(),
            usage_nano_cores: rate,
            usage_core_nano_seconds: Some(usage),
            psi: psi(dir, "cpu"),
        })
    }

    fn memory(&self, dir: &Path, memory: &Memory) -> MemoryStats {
        let limit = memory.limit.unwrap_or(self.memory_capacity);
        MemoryStats {
            time: self.now(),
            available_bytes: Some(limit.saturating_sub(memory.working_set)),
            usage_bytes: Some(memory.usage),
            working_set_bytes: Some(memory.working_set),
            rss_bytes: Some(memory.anon),
            page_faults: Some(memory.page_faults),
            major_page_faults: Some(memory.major_page_faults),
            psi: psi(dir, "memory"),
        }
    }

    /// The memory of the node. Huge pages are not part of what a cgroup uses, yet the
    /// memory set aside for them is not available for anything else.
    fn node_memory(&self, memory: &Memory) -> MemoryStats {
        let mut stats = self.memory(&self.cgroup_root, memory);
        stats.available_bytes = stats
            .available_bytes
            .map(|available| available.saturating_sub(self.huge_page_bytes));
        stats
    }

    fn io(&self, dir: &Path) -> Option<IoStats> {
        let psi = psi(dir, "io")?;
        Some(IoStats {
            time: self.now(),
            psi: Some(psi),
        })
    }

    /// One of the summary's system containers; `None` when its cgroup does not exist.
    fn system_container(
        &self,
        name: &str,
        cgroup: &str,
        start_time: Option<Time>,
        keep: &mut Vec<String>,
    ) -> Option<ContainerStats> {
        let dir = self.cgroup_root.join(cgroup);
        if !dir.is_dir() {
            return None;
        }
        let memory = cgroup::memory(&dir);
        Some(ContainerStats {
            name: name.to_owned(),
            start_time: start_time.or_else(|| Some(api::time(cgroup::made(&dir)))),
            cpu: self.cpu(cgroup, &dir, keep),
            memory: memory.as_ref().map(|memory| self.memory(&dir, memory)),
            io: self.io(&dir),
            swap: memory.and_then(|memory| SwapStats::of(&memory, self.now())),
            ..ContainerStats::default()
        })
    }

    /// The filesystem of the agent's state and the one the runtime keeps images on.
    async fn filesystems(&self) -> (Filesystems, Option<v1::FilesystemUsage>) {
        let node = sys::filesystem(&self.root_dir).ok();
        let image_usage = match self.runtime.image_fs_info().await {
            Ok(info) => info.image_filesystems.into_iter().next(),
            Err(error) => {
                tracing::debug!(%error, "image filesystem unknown");
                None
            }
        };
        let image = image_usage
            .as_ref()
            .and_then(|usage| usage.fs_id.as_ref())
            .and_then(|id| sys::filesystem(Path::new(&id.mountpoint)).ok());
        (Filesystems { node, image }, image_usage)
    }

    /// The filesystem images live on: its size and free space, and what the runtime's
    /// images use of it.
    pub(crate) async fn image_fs(&self) -> Option<FsStats> {
        let (filesystems, usage) = self.filesystems().await;
        self.image_fs_stats(&filesystems, usage.as_ref())
    }

    fn image_fs_stats(
        &self,
        filesystems: &Filesystems,
        usage: Option<&v1::FilesystemUsage>,
    ) -> Option<FsStats> {
        let fs = filesystems.image.as_ref()?;
        let usage = usage?;
        Some(FsStats {
            used_bytes: value(usage.used_bytes.as_ref()),
            inodes_used: value(usage.inodes_used.as_ref()),
            ..FsStats::of_filesystem(fs, self.now())
        })
    }

    /// Has the filesystems count what was deleted as free: some do only once the deletion
    /// is on disk.
    pub(crate) async fn settle_deletions(&self) {
        let images = self.runtime.image_fs_info().await.unwrap_or_default();
        let images = images.image_filesystems.into_iter();
        let mut places = vec![self.root_dir.clone()];
        places.extend(images.filter_map(|fs| Some(fs.fs_id?.mountpoint.into())));
        let synced = tokio::task::spawn_blocking(move || {
            places.iter().try_for_each(|place| sys::sync(place))
        });
        if let Ok(Err(error)) = synced.await {
            tracing::debug!(%error, "syncing the filesystems of the pods failed");
        }
    }

    /// Whether images live on another filesystem than the agent's state.
    pub(crate) async fn has_dedicated_image_fs(&self) -> Option<bool> {
        let (filesystems, _) = self.filesystems().await;
        Some(filesystems.node?.device != filesystems.image?.device)
    }

    async fn pod_disk(&self, pod: &Pod, wanted: Wanted) -> Sizes {
        let Ok(dir) = pod_dir(&self.root_dir, uid(pod)) else {
            return Sizes {
                disk: Arc::default(),
                whole: true,
            };
        };
        let on_disk = pod
            .spec
            .iter()
            .flat_map(|s| s.volumes.iter().flatten())
            .filter(|v| {
                v.empty_dir
                    .as_ref()
                    .is_some_and(|e| e.medium.as_deref().unwrap_or_default().is_empty())
            });
        let directories = Directories {
            logs: pod_log_dir(&self.pod_logs_dir, pod),
            volumes: dir.join("volumes").join(EMPTY_DIR_PLUGIN),
            names: on_disk.map(|v| v.name.clone()).collect(),
        };
        let deadline = wanted.deadline;
        match wanted.since {
            Some(since) => {
                let disk = &self.disk;
                disk.since(uid(pod), &directories, since.at, deadline).await
            }
            None => self.disk.recent(uid(pod), &directories, deadline).await,
        }
    }

    fn container(
        &self,
        running: &Used,
        filesystems: &Filesystems,
        disk: &PodDisk,
        pod_cgroup: &Path,
        keep: &mut Vec<String>,
    ) -> Option<ContainerStats> {
        let Used { container, usage } = running;
        let name = container.metadata.as_ref()?.name.clone();
        let time = self.now();
        let cgroup = pod_cgroup.join(format!("{CONTAINER_SCOPE}{}.scope", container.id));
        let of_cgroup = cgroup::memory(&cgroup);
        let cpu = usage
            .as_ref()
            .and_then(|usage| usage.cpu.as_ref())
            .filter(|cpu| cpu.usage_core_nano_seconds.is_some())
            .map(|cpu| CpuStats {
                time: api::time_from_nanos(cpu.timestamp),
                usage_nano_cores: value(cpu.usage_nano_cores.as_ref()),
                usage_core_nano_seconds: value(cpu.usage_core_nano_seconds.as_ref()),
                psi: psi(&cgroup, "cpu"),
            })
            .or_else(|| self.cpu(&container.id, &cgroup, keep));
        let memory = usage
            .as_ref()
            .and_then(|usage| usage.memory.as_ref())
            .filter(|memory| memory.working_set_bytes.is_some())
            .map(|memory| MemoryStats {
                time: api::time_from_nanos(memory.timestamp),
                available_bytes: value(memory.available_bytes.as_ref()),
                usage_bytes: value(memory.usage_bytes.as_ref()),
                working_set_bytes: value(memory.working_set_bytes.as_ref()),
                rss_bytes: value(memory.rss_bytes.as_ref()),
                page_faults: value(memory.page_faults.as_ref()),
                major_page_faults: value(memory.major_page_faults.as_ref()),
                psi: psi(&cgroup, "memory"),
            })
            .or_else(|| Some(self.memory(&cgroup, of_cgroup.as_ref()?)));
        let rootfs = layer(running).map(|layer| {
            let usage = layer_usage(layer);
            FsStats::of_usage(usage, filesystems.image.as_ref(), time.clone())
        });
        let logs = disk
            .logs
            .iter()
            .find(|part| part.name == name)
            .map(|part| FsStats::of_usage(part.usage, filesystems.node.as_ref(), time.clone()));
        Some(ContainerStats {
            name,
            start_time: Some(api::time_from_nanos(container.created_at)),
            cpu,
            memory,
            io: self.io(&cgroup),
            swap: of_cgroup.and_then(|memory| SwapStats::of(&memory, time)),
            rootfs,
            logs,
        })
    }

    /// The network of the pod whose sandbox this is, as its process sees it.
    fn pod_network(&self, sandbox: &str, pod_cgroup: &Path) -> Option<NetworkStats> {
        let scope = pod_cgroup.join(format!("{CONTAINER_SCOPE}{sandbox}.scope"));
        let process = cgroup::processes_of_container(&scope).first?;
        network(&self.proc, process, self.now())
    }

    async fn pod(
        &self,
        pod: &Arc<Pod>,
        runs: &OfPod,
        filesystems: &Filesystems,
        wanted: Wanted,
        keep: &mut Vec<String>,
    ) -> PodStats {
        let pod_uid = uid(pod);
        let time = self.now();
        let cgroup = self.cgroup_root.join(pod_cgroup_path(pod));
        let Sizes { disk, whole } = self.pod_disk(pod, wanted).await;
        let containers: Vec<ContainerStats> = runs
            .containers
            .iter()
            .filter_map(|running| self.container(running, filesystems, &disk, &cgroup, keep))
            .collect();
        let mut volumes: Vec<VolumeStats> = disk
            .volumes
            .iter()
            .map(|part| VolumeStats {
                name: part.name.clone(),
                claim: None,
                fs: FsStats::of_usage(part.usage, filesystems.node.as_ref(), time.clone()),
                unmeasurable: part.extent == Extent::Unmeasurable,
            })
            .collect();
        let mut ephemeral = DirectoryUsage::default();
        for container in &containers {
            for fs in [&container.rootfs, &container.logs].into_iter().flatten() {
                ephemeral.bytes += fs.used_bytes.unwrap_or(0);
                ephemeral.inodes += fs.inodes_used.unwrap_or(0);
            }
        }
        for volume in &volumes {
            ephemeral.bytes += volume.fs.used_bytes.unwrap_or(0);
            ephemeral.inodes += volume.fs.inodes_used.unwrap_or(0);
        }
        volumes.extend(self.mounted_volumes(pod));
        let of_idle = disk
            .logs
            .iter()
            .filter(|part| containers.iter().all(|c| c.name != part.name));
        let idle = IdleContainers {
            layers: disk::sum(runs.idle.iter().filter_map(layer).map(layer_usage)),
            logs: disk::sum(of_idle.map(|part| part.usage)),
        };
        let unsure = Unsure {
            layers: wanted.since.is_some_and(|since| {
                let mut all = runs.containers.iter().chain(&runs.idle);
                all.any(|container| !is_layer_known(container, since))
            }),
            directories: !whole,
        };
        let network = runs
            .sandbox
            .as_ref()
            .and_then(|sandbox| self.pod_network(sandbox, &cgroup));
        let process_count = cgroup::number(&cgroup.join("pids.current"));
        let memory = cgroup::memory(&cgroup);
        PodStats {
            pod_ref: PodReference {
                name: name(pod).to_owned(),
                namespace: namespace(pod).to_owned(),
                uid: pod_uid.to_owned(),
            },
            start_time: pod.status.as_ref().and_then(|s| s.start_time.clone()),
            containers,
            cpu: self.cpu(pod_uid, &cgroup, keep),
            memory: memory.as_ref().map(|memory| self.memory(&cgroup, memory)),
            io: self.io(&cgroup),
            swap: memory.and_then(|memory| SwapStats::of(&memory, time.clone())),
            network,
            volumes,
            ephemeral_storage: Some(FsStats::of_usage(
                ephemeral,
                filesystems.node.as_ref(),
                time,
            )),
            process: Some(ProcessStats { process_count }),
            idle,
            unsure,
        }
    }

    /// The usage of the node and of each of `pods` as of now. What they hold on disk was
    /// measured within the last minute, or longer ago where that takes its time.
    pub(crate) async fn summary(&self, pods: &[Arc<Pod>]) -> Summary {
        let wanted = Wanted {
            since: None,
            deadline: Instant::now() + DISK_USAGE_PATIENCE,
        };
        self.summarize(pods, wanted).await
    }

    /// As [`Self::summary`], with nothing among the disk usage of the pods that was measured
    /// before `since`. Waits up to `patience` for it, for the writable layers only where
    /// they matter; [`PodStats::unsure`] says what is not known by then.
    pub(crate) async fn measured(
        &self,
        pods: &[Arc<Pod>],
        since: Moment,
        layers_matter: bool,
        patience: Duration,
    ) -> Summary {
        let deadline = Instant::now() + patience;
        let wanted = Wanted {
            since: Some(since),
            deadline,
        };
        loop {
            let summary = self.summarize(pods, wanted).await;
            let old = layers_matter && summary.pods.iter().any(|pod| pod.unsure.layers);
            if !old || summary.incomplete || Instant::now() >= deadline {
                return summary;
            }
            tokio::time::sleep_until(deadline.min(Instant::now() + LAYERS_POLL)).await;
        }
    }

    async fn summarize(&self, pods: &[Arc<Pod>], wanted: Wanted) -> Summary {
        let time = self.now();
        let mut keep = Vec::with_capacity(pods.len() + 4);
        let (filesystems, image_usage) = self.filesystems().await;
        let told = Told::by(&*self.runtime).await;
        self.complain(&told.failures);
        let mut root_memory = cgroup::memory(&self.cgroup_root);
        if let Some(memory) = &mut root_memory {
            memory.swap = host::swap_used(&self.proc);
            memory.swap_limit = Some(self.swap_capacity);
        }
        let own = host::own_cgroup(&self.proc);
        let system_containers = [
            (AGENT_CONTAINER, own.as_deref(), Some(self.started.clone())),
            (RUNTIME_CONTAINER, Some(RUNTIME_CGROUP), None),
            (PODS_CONTAINER, Some(PODS_CGROUP), None),
        ]
        .into_iter()
        .filter_map(|(name, cgroup, started)| {
            self.system_container(name, cgroup?, started, &mut keep)
        })
        .collect();
        let image_fs = self.image_fs_stats(&filesystems, image_usage.as_ref());
        let node = NodeStats {
            node_name: self.node_name.clone(),
            system_containers,
            start_time: host::booted(&self.proc).map(api::time),
            cpu: self.cpu("", &self.cgroup_root, &mut keep),
            memory: root_memory.as_ref().map(|memory| self.node_memory(memory)),
            io: self.io(&self.cgroup_root),
            network: network(&self.proc, 1, time.clone()),
            swap: root_memory.and_then(|memory| SwapStats::of(&memory, time.clone())),
            fs: filesystems
                .node
                .as_ref()
                .map(|fs| FsStats::of_filesystem(fs, time.clone())),
            runtime: Some(RuntimeStats {
                container_fs: image_fs.clone(),
                image_fs,
            }),
            rlimit: Some(rlimit(&self.proc, time)),
        };

        let mut stats = Vec::with_capacity(pods.len());
        let nothing = OfPod::default();
        // All are begun before one is waited for.
        let at_once = Wanted {
            deadline: Instant::now(),
            ..wanted
        };
        for pod in pods {
            self.pod_disk(pod, at_once).await;
        }
        for pod in pods {
            let runs = told.pods.get(uid(pod)).unwrap_or(&nothing);
            stats.push(self.pod(pod, runs, &filesystems, wanted, &mut keep).await);
        }
        self.cpu_samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| keep.contains(key));
        self.disk
            .retain(|pod_uid| pods.iter().any(|p| uid(p) == pod_uid));
        Summary {
            node,
            pods: stats,
            incomplete: !told.failures.is_empty(),
        }
    }
}

#[cfg(test)]
mod tests;
