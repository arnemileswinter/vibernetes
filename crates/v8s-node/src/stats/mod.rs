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

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use serde::Serialize;
use tokio::time::Instant;

use self::cgroup::Memory;
use self::containers::{OfPod, Running, Told};
use self::disk::DirectoryUsage;
use self::load::{IoStats, PsiStats, SwapStats};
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
/// Directory sizes are measured again once they are this old.
const DISK_USAGE_MAX_AGE: Duration = Duration::from_secs(60);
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
    /// Measured directory sizes per pod, of the pods of the last summary.
    disk: Mutex<HashMap<String, (Instant, Arc<PodDisk>)>>,
    /// The volumes that do not count towards what a pod holds on the node's filesystem.
    volume_usage: Option<Arc<VolumeUsage>>,
    /// When the journal was last told that the runtime tells too little.
    complained: Mutex<Option<Instant>>,
}

/// What one pod holds on the node's filesystem.
#[derive(Debug, Default)]
struct PodDisk {
    /// By container name.
    logs: HashMap<String, DirectoryUsage>,
    /// By volume name.
    volumes: Vec<(String, DirectoryUsage)>,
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
            disk: Mutex::new(HashMap::new()),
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

    /// Whether images live on another filesystem than the agent's state.
    pub(crate) async fn has_dedicated_image_fs(&self) -> Option<bool> {
        let (filesystems, _) = self.filesystems().await;
        Some(filesystems.node?.device != filesystems.image?.device)
    }

    /// Sizes of the pod's log and volume directories, measured at most once per
    /// [`DISK_USAGE_MAX_AGE`].
    async fn pod_disk(&self, pod: &Arc<Pod>) -> Arc<PodDisk> {
        let pod_uid = uid(pod).to_owned();
        let cached = self
            .disk
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&pod_uid)
            .filter(|(at, _)| at.elapsed() < DISK_USAGE_MAX_AGE)
            .map(|(_, disk)| disk.clone());
        if let Some(disk) = cached {
            return disk;
        }
        let logs = pod_log_dir(&self.pod_logs_dir, pod);
        let Ok(dir) = pod_dir(&self.root_dir, &pod_uid) else {
            return Arc::default();
        };
        let volumes = dir.join("volumes").join(EMPTY_DIR_PLUGIN);
        let on_disk: Vec<String> = pod
            .spec
            .iter()
            .flat_map(|s| s.volumes.iter().flatten())
            .filter(|v| {
                v.empty_dir
                    .as_ref()
                    .is_some_and(|e| e.medium.as_deref().unwrap_or_default().is_empty())
            })
            .map(|v| v.name.clone())
            .collect();
        let measured = tokio::task::spawn_blocking(move || PodDisk {
            logs: std::fs::read_dir(&logs)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().into_string().ok()?;
                    Some((name, disk::usage(&entry.path())))
                })
                .collect(),
            volumes: on_disk
                .into_iter()
                .map(|name| {
                    let usage = disk::usage(&volumes.join(&name));
                    (name, usage)
                })
                .collect(),
        })
        .await
        .unwrap_or_default();
        let measured = Arc::new(measured);
        self.disk
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(pod_uid, (Instant::now(), measured.clone()));
        measured
    }

    fn container(
        &self,
        running: &Running,
        filesystems: &Filesystems,
        disk: &PodDisk,
        pod_cgroup: &Path,
        keep: &mut Vec<String>,
    ) -> Option<ContainerStats> {
        let Running { container, usage } = running;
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
        let layer = usage
            .as_ref()
            .and_then(|usage| usage.writable_layer.as_ref());
        let rootfs = layer.map(|layer| {
            let usage = DirectoryUsage {
                bytes: value(layer.used_bytes.as_ref()).unwrap_or(0),
                inodes: value(layer.inodes_used.as_ref()).unwrap_or(0),
            };
            FsStats::of_usage(usage, filesystems.image.as_ref(), time.clone())
        });
        let logs = disk
            .logs
            .get(&name)
            .map(|usage| FsStats::of_usage(*usage, filesystems.node.as_ref(), time.clone()));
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
        keep: &mut Vec<String>,
    ) -> PodStats {
        let pod_uid = uid(pod);
        let time = self.now();
        let cgroup = self.cgroup_root.join(pod_cgroup_path(pod));
        let disk = self.pod_disk(pod).await;
        let containers: Vec<ContainerStats> = runs
            .containers
            .iter()
            .filter_map(|running| self.container(running, filesystems, &disk, &cgroup, keep))
            .collect();
        let mut volumes: Vec<VolumeStats> = disk
            .volumes
            .iter()
            .map(|(name, usage)| VolumeStats {
                name: name.clone(),
                claim: None,
                fs: FsStats::of_usage(*usage, filesystems.node.as_ref(), time.clone()),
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
        }
    }

    /// The usage of the node and of each of `pods` as of now.
    pub(crate) async fn summary(&self, pods: &[Arc<Pod>]) -> Summary {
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
        for pod in pods {
            let runs = told.pods.get(uid(pod)).unwrap_or(&nothing);
            stats.push(self.pod(pod, runs, &filesystems, &mut keep).await);
        }
        self.cpu_samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| keep.contains(key));
        self.disk
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|pod_uid, _| pods.iter().any(|p| uid(p) == pod_uid));
        Summary {
            node,
            pods: stats,
            incomplete: !told.failures.is_empty(),
        }
    }
}

#[cfg(test)]
mod tests;
