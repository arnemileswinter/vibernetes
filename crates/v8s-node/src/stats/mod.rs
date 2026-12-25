//! Resource usage of the node, its pods and their containers, in the shape of the
//! kubelet's stats summary.
//!
//! The cgroups the agent owns (the node's root, `kubepods`, one per pod) are read
//! directly; what only the runtime knows (containers, their writable layers, pod network
//! interfaces, the image filesystem) comes from CRI; directories are measured on disk.

mod disk;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use serde::Serialize;
use tokio::time::Instant;

use self::disk::DirectoryUsage;
use crate::cri::{Runtime, v1};
use crate::node::Machine;
use crate::pod::generate::{pod_dir, pod_log_dir};
use crate::pod::resources::pod_cgroup_path;
use crate::pod::runtime_pod::{name, namespace, uid};
use crate::{Clock, Config, api, sys};

/// The cgroup that holds every pod.
pub(crate) const PODS_CGROUP: &str = "kubepods.slice";
/// Name of the system container that reports the cgroup of all pods.
pub(crate) const PODS_CONTAINER: &str = "pods";
/// Directory sizes are measured again once they are this old.
const DISK_USAGE_MAX_AGE: Duration = Duration::from_secs(60);
const EMPTY_DIR_PLUGIN: &str = "kubernetes.io~empty-dir";

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Summary {
    pub node: NodeStats,
    pub pods: Vec<PodStats>,
}

impl Summary {
    pub(crate) fn pod(&self, uid: &str) -> Option<&PodStats> {
        self.pods.iter().find(|p| p.pod_ref.uid == uid)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NodeStats {
    pub node_name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub system_containers: Vec<ContainerStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryStats>,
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

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContainerStats {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<Time>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<CpuStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryStats>,
    /// The container's writable layer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<FsStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logs: Option<FsStats>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CpuStats {
    pub time: Time,
    /// Average use since the sample before this one; absent on the first sample.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_nano_cores: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_core_nano_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
    /// The pod's default interface.
    #[serde(flatten)]
    pub default: InterfaceStats,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<InterfaceStats>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct VolumeStats {
    pub name: String,
    #[serde(flatten)]
    pub fs: FsStats,
}

/// The lines of a `key value` file such as `memory.stat`.
fn keyed(content: &str) -> HashMap<&str, u64> {
    content
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(' ')?;
            Some((key, value.trim().parse().ok()?))
        })
        .collect()
}

fn read_number(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// CPU and memory of one cgroup. The root cgroup has no `memory.current`; its usage is
/// what its `memory.stat` accounts as anonymous and file pages.
struct CgroupUsage {
    cpu_nanos: Option<u64>,
    memory: Option<CgroupMemory>,
    pids: Option<u64>,
}

struct CgroupMemory {
    usage: u64,
    working_set: u64,
    rss: u64,
    page_faults: u64,
    major_page_faults: u64,
    /// `None` when the cgroup is not limited.
    limit: Option<u64>,
}

fn read_cgroup(dir: &Path) -> CgroupUsage {
    let cpu_nanos = std::fs::read_to_string(dir.join("cpu.stat"))
        .ok()
        .and_then(|stat| keyed(&stat).get("usage_usec").map(|usec| usec * 1000));
    let memory = std::fs::read_to_string(dir.join("memory.stat"))
        .ok()
        .map(|stat| {
            let stat = keyed(&stat);
            let field = |name: &str| stat.get(name).copied().unwrap_or(0);
            let usage = read_number(&dir.join("memory.current"))
                .unwrap_or_else(|| field("anon") + field("file"));
            CgroupMemory {
                usage,
                working_set: usage.saturating_sub(field("inactive_file")),
                rss: field("anon"),
                page_faults: field("pgfault"),
                major_page_faults: field("pgmajfault"),
                limit: read_number(&dir.join("memory.max")),
            }
        });
    CgroupUsage {
        cpu_nanos,
        memory,
        pids: read_number(&dir.join("pids.current")),
    }
}

/// The smaller of the kernel's limits on process ids and on threads, and the number of
/// tasks that exist, from the files of `/proc`.
fn rlimit(proc: &Path, time: Time) -> RlimitStats {
    let max_pid = ["sys/kernel/pid_max", "sys/kernel/threads-max"]
        .iter()
        .filter_map(|file| read_number(&proc.join(file)))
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

fn value(wrapped: Option<&v1::UInt64Value>) -> Option<u64> {
    wrapped.map(|w| w.value)
}

fn interface(usage: &v1::NetworkInterfaceUsage) -> InterfaceStats {
    InterfaceStats {
        name: usage.name.clone(),
        rx_bytes: value(usage.rx_bytes.as_ref()),
        rx_errors: value(usage.rx_errors.as_ref()),
        tx_bytes: value(usage.tx_bytes.as_ref()),
        tx_errors: value(usage.tx_errors.as_ref()),
    }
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
    cgroup_root: PathBuf,
    root_dir: PathBuf,
    pod_logs_dir: PathBuf,
    proc: PathBuf,
    /// The last CPU reading per cgroup, to turn the counters into rates. Holds the node,
    /// `kubepods` and the pods of the last summary.
    cpu_samples: Mutex<HashMap<String, (u64, i64)>>,
    /// Measured directory sizes per pod, of the pods of the last summary.
    disk: Mutex<HashMap<String, (Instant, Arc<PodDisk>)>>,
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
            cgroup_root: config.cgroup_root.clone(),
            root_dir: config.root_dir.clone(),
            pod_logs_dir: config.pod_logs_dir.clone(),
            proc: PathBuf::from("/proc"),
            cpu_samples: Mutex::new(HashMap::new()),
            disk: Mutex::new(HashMap::new()),
        }
    }

    fn now(&self) -> Time {
        api::time_from_nanos(self.clock.unix_nanos())
    }

    fn cpu(&self, key: &str, usage_nanos: Option<u64>, keep: &mut Vec<String>) -> Option<CpuStats> {
        let usage = usage_nanos?;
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
        })
    }

    fn memory(&self, memory: Option<CgroupMemory>) -> Option<MemoryStats> {
        let memory = memory?;
        let limit = memory.limit.unwrap_or(self.memory_capacity);
        Some(MemoryStats {
            time: self.now(),
            available_bytes: Some(limit.saturating_sub(memory.working_set)),
            usage_bytes: Some(memory.usage),
            working_set_bytes: Some(memory.working_set),
            rss_bytes: Some(memory.rss),
            page_faults: Some(memory.page_faults),
            major_page_faults: Some(memory.major_page_faults),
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
        let volumes = pod_dir(&self.root_dir, &pod_uid)
            .join("volumes")
            .join(EMPTY_DIR_PLUGIN);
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
        stats: &v1::ContainerStats,
        filesystems: &Filesystems,
        disk: &PodDisk,
        created: &HashMap<String, i64>,
    ) -> Option<ContainerStats> {
        let attributes = stats.attributes.as_ref()?;
        let name = attributes.metadata.as_ref()?.name.clone();
        let time = self.now();
        let cpu = stats.cpu.as_ref().map(|cpu| CpuStats {
            time: api::time_from_nanos(cpu.timestamp),
            usage_nano_cores: value(cpu.usage_nano_cores.as_ref()),
            usage_core_nano_seconds: value(cpu.usage_core_nano_seconds.as_ref()),
        });
        let memory = stats.memory.as_ref().map(|memory| MemoryStats {
            time: api::time_from_nanos(memory.timestamp),
            available_bytes: value(memory.available_bytes.as_ref()),
            usage_bytes: value(memory.usage_bytes.as_ref()),
            working_set_bytes: value(memory.working_set_bytes.as_ref()),
            rss_bytes: value(memory.rss_bytes.as_ref()),
            page_faults: value(memory.page_faults.as_ref()),
            major_page_faults: value(memory.major_page_faults.as_ref()),
        });
        let rootfs = stats.writable_layer.as_ref().map(|layer| {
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
            start_time: created
                .get(&attributes.id)
                .map(|nanos| api::time_from_nanos(*nanos)),
            cpu,
            memory,
            rootfs,
            logs,
        })
    }

    async fn pod(
        &self,
        pod: &Arc<Pod>,
        sandbox: Option<&v1::LinuxPodSandboxStats>,
        filesystems: &Filesystems,
        created: &HashMap<String, i64>,
        keep: &mut Vec<String>,
    ) -> PodStats {
        let pod_uid = uid(pod);
        let time = self.now();
        let cgroup = read_cgroup(&self.cgroup_root.join(pod_cgroup_path(pod)));
        let disk = self.pod_disk(pod).await;
        let containers: Vec<ContainerStats> = sandbox
            .iter()
            .flat_map(|s| &s.containers)
            .filter_map(|c| self.container(c, filesystems, &disk, created))
            .collect();
        let volumes: Vec<VolumeStats> = disk
            .volumes
            .iter()
            .map(|(name, usage)| VolumeStats {
                name: name.clone(),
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
        let network = sandbox
            .and_then(|s| s.network.as_ref())
            .map(|network| NetworkStats {
                time: api::time_from_nanos(network.timestamp),
                default: network
                    .default_interface
                    .as_ref()
                    .map(interface)
                    .unwrap_or_default(),
                interfaces: network.interfaces.iter().map(interface).collect(),
            });
        let process_count = cgroup
            .pids
            .or_else(|| value(sandbox?.process.as_ref()?.process_count.as_ref()));
        PodStats {
            pod_ref: PodReference {
                name: name(pod).to_owned(),
                namespace: namespace(pod).to_owned(),
                uid: pod_uid.to_owned(),
            },
            start_time: pod.status.as_ref().and_then(|s| s.start_time.clone()),
            containers,
            cpu: self.cpu(pod_uid, cgroup.cpu_nanos, keep),
            memory: self.memory(cgroup.memory),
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
        let mut keep = Vec::with_capacity(pods.len() + 2);
        let (filesystems, image_usage) = self.filesystems().await;
        let sandboxes = match self.runtime.list_pod_sandbox_stats().await {
            Ok(stats) => stats,
            Err(error) => {
                tracing::debug!(%error, "runtime reports no pod stats");
                Vec::new()
            }
        };
        // When each container was created, which the summary calls its start.
        let created: HashMap<String, i64> = match self.runtime.list_containers(None).await {
            Ok(containers) => containers
                .into_iter()
                .map(|container| (container.id, container.created_at))
                .collect(),
            Err(error) => {
                tracing::debug!(%error, "start times of containers unknown");
                HashMap::new()
            }
        };
        let sandbox_of = |pod_uid: &str| {
            sandboxes
                .iter()
                .find(|s| {
                    s.attributes
                        .as_ref()
                        .and_then(|a| a.metadata.as_ref())
                        .is_some_and(|m| m.uid == pod_uid)
                })
                .and_then(|s| s.linux.as_ref())
        };

        let root = read_cgroup(&self.cgroup_root);
        let all_pods = read_cgroup(&self.cgroup_root.join(PODS_CGROUP));
        let image_fs = self.image_fs_stats(&filesystems, image_usage.as_ref());
        let node = NodeStats {
            node_name: self.node_name.clone(),
            system_containers: vec![ContainerStats {
                name: PODS_CONTAINER.to_owned(),
                cpu: self.cpu(PODS_CGROUP, all_pods.cpu_nanos, &mut keep),
                memory: self.memory(all_pods.memory),
                ..ContainerStats::default()
            }],
            cpu: self.cpu("", root.cpu_nanos, &mut keep),
            memory: self.memory(root.memory),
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
        for pod in pods {
            stats.push(
                self.pod(pod, sandbox_of(uid(pod)), &filesystems, &created, &mut keep)
                    .await,
            );
        }
        self.cpu_samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| keep.contains(key));
        self.disk
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|pod_uid, _| pods.iter().any(|p| uid(p) == pod_uid));
        Summary { node, pods: stats }
    }
}

#[cfg(test)]
mod tests;
