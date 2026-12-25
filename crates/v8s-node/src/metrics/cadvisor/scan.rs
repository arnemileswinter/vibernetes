//! The cgroups `/metrics/cadvisor` reports: the machine, the agent, the container
//! runtime and everything below `kubepods`. They are read anew for every scrape.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use super::machine::{self, Disk, MachineFacts};
use crate::cri::{Runtime, v1};
use crate::node::Machine;
use crate::pod::runtime_pod::{CONTAINER_NAME_LABEL, POD_NAME_LABEL, POD_NAMESPACE_LABEL};
use crate::stats::cgroup::{self, CpuTime, DeviceIo, Memory, Pressure};
use crate::stats::{PODS_CGROUP, RUNTIME_CGROUP};
use crate::{Clock, Config, sys};

/// What containerd calls the cgroup of a container or sandbox, before its id.
const SCOPE_PREFIX: &str = "cri-containerd-";
/// Interfaces that are the host's end of a pod's, or carry nothing but the machine's
/// own traffic.
const IGNORED_INTERFACES: [&str; 4] = ["lo", "veth", "docker", "nerdctl"];
const RUNTIME_STATE: &str = "/run/containerd/";

/// Whose cgroup it is, as far as the runtime knows.
#[derive(Debug, Clone, Default)]
pub(super) struct Owner {
    pub namespace: String,
    pub pod: String,
    /// Empty for a sandbox.
    pub container: String,
    pub image: String,
    /// The runtime's id.
    pub id: String,
    pub created_nanos: i64,
    pub sandbox: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Interface {
    pub name: String,
    /// Bytes, packets, errors and dropped packets.
    pub received: [u64; 4],
    pub transmitted: [u64; 4],
}

/// A filesystem of the machine and the disk it is on.
#[derive(Debug, Clone)]
pub(super) struct Mounted {
    pub device: String,
    pub fs: sys::Filesystem,
    pub disk: Option<Disk>,
}

/// The limits of the cgroup's CPU time.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct CpuSpec {
    pub period: u64,
    pub quota: Option<u64>,
    pub shares: u64,
}

/// One cgroup.
#[derive(Debug, Default)]
pub(super) struct Row {
    /// Its path from the root of the hierarchy.
    pub id: String,
    pub owner: Owner,
    /// When it was read, in milliseconds since the Unix epoch.
    pub time_ms: i64,
    pub created: i64,
    pub started: i64,
    pub cpu: Option<CpuTime>,
    pub cpu_spec: CpuSpec,
    pub memory: Option<Memory>,
    pub io: Vec<DeviceIo>,
    pub cpu_pressure: Option<Pressure>,
    pub memory_pressure: Option<Pressure>,
    pub io_pressure: Option<Pressure>,
    pub oom_kills: u64,
    pub processes: u64,
    pub descriptors: u64,
    pub sockets: u64,
    pub threads: u64,
    /// 0 without a limit.
    pub threads_max: u64,
    /// Of its first process; -1 without a limit.
    pub open_files_limit: Option<i64>,
    pub interfaces: Vec<Interface>,
    pub filesystems: Vec<Mounted>,
}

/// What `/metrics/cadvisor` is written from.
#[derive(Debug, Default)]
pub struct Cgroups {
    pub(super) rows: Vec<Row>,
    /// Names of block devices by number.
    pub(super) devices: BTreeMap<(u32, u32), String>,
    pub(super) machine: Arc<MachineFacts>,
    /// The runtime did not say which containers there are, so theirs are left out.
    pub(super) incomplete: bool,
}

/// Where the figures come from.
#[derive(Debug)]
pub(super) struct Files {
    pub cgroup_root: PathBuf,
    pub proc: PathBuf,
    /// The agent's state, whose mounts belong to pods.
    pub root_dir: PathBuf,
    pub machine: Arc<MachineFacts>,
}

pub(crate) struct Scanner {
    files: Arc<Files>,
    clock: Clock,
    /// The image of sandboxes, once the runtime has named it.
    pause_image: OnceLock<String>,
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// The capacity weight of a cgroup on the scale of cgroup v1 shares.
fn shares(weight: u64) -> u64 {
    if weight == 0 {
        0
    } else {
        2 + ((weight - 1) * 262_142) / 9_999
    }
}

fn cpu_spec(dir: &Path) -> CpuSpec {
    let max = read(&dir.join("cpu.max"));
    let (quota, period) = max.trim().split_once(' ').unwrap_or_default();
    CpuSpec {
        period: period.parse().unwrap_or(0),
        quota: quota.parse().ok(),
        shares: shares(cgroup::number(&dir.join("cpu.weight")).unwrap_or(0)),
    }
}

/// The interfaces in the network namespace of a process.
fn interfaces(proc: &Path, pid: u32) -> Vec<Interface> {
    read(&proc.join(format!("{pid}/net/dev")))
        .lines()
        .skip(2)
        .filter_map(|line| {
            let (name, figures) = line.split_once(':')?;
            let name = name.trim();
            if IGNORED_INTERFACES
                .iter()
                .any(|prefix| name.starts_with(prefix))
            {
                return None;
            }
            let figures: Vec<u64> = figures
                .split_whitespace()
                .map_while(|figure| figure.parse().ok())
                .collect();
            Some(Interface {
                name: name.to_owned(),
                received: figures.get(0..4)?.try_into().ok()?,
                transmitted: figures.get(8..12)?.try_into().ok()?,
            })
        })
        .collect()
}

/// Open file descriptors of a process and how many of them are sockets.
fn descriptors(proc: &Path, pid: u32) -> (u64, u64) {
    let Ok(entries) = std::fs::read_dir(proc.join(format!("{pid}/fd"))) else {
        return (0, 0);
    };
    entries.flatten().fold((0, 0), |(all, sockets), entry| {
        let socket = std::fs::read_link(entry.path())
            .is_ok_and(|target| target.as_os_str().as_encoded_bytes().starts_with(b"socket"));
        (all + 1, sockets + u64::from(socket))
    })
}

fn open_files_limit(proc: &Path, pid: u32) -> Option<i64> {
    let limits = read(&proc.join(format!("{pid}/limits")));
    let line = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))?;
    match line.split_whitespace().next()? {
        "unlimited" => Some(-1),
        limit => limit.parse().ok(),
    }
}

/// When a cgroup was made. Its directory changes with every child, `cgroup.events` only
/// when it is made or empties.
fn made(dir: &Path) -> i64 {
    [dir.to_path_buf(), dir.join("cgroup.events")]
        .iter()
        .filter_map(|path| Some(std::fs::metadata(path).ok()?.mtime()))
        .min()
        .unwrap_or(0)
}

/// Undoes the octal escapes of `mountinfo`.
fn unescaped(text: &str) -> String {
    ["\\040", "\\011", "\\012", "\\134"]
        .iter()
        .zip([" ", "\t", "\n", "\\"])
        .fold(text.to_owned(), |text, (escape, plain)| {
            text.replace(escape, plain)
        })
}

impl Files {
    fn id(&self, dir: &Path) -> String {
        let below = dir.strip_prefix(&self.cgroup_root).unwrap_or(dir);
        format!("/{}", below.display())
    }

    /// The directories to report, each once.
    fn directories(&self) -> BTreeSet<PathBuf> {
        let own = read(&self.proc.join("self/cgroup"));
        let own = own
            .lines()
            .find_map(|line| line.strip_prefix("0::/"))
            .filter(|path| !path.is_empty());
        let roots = own.into_iter().chain([RUNTIME_CGROUP, PODS_CGROUP]);
        let mut found = BTreeSet::from([self.cgroup_root.clone()]);
        let mut left: Vec<PathBuf> = roots
            .map(|path| self.cgroup_root.join(path))
            .filter(|dir| dir.is_dir())
            .collect();
        while let Some(dir) = left.pop() {
            if found.contains(&dir) {
                continue;
            }
            let children = std::fs::read_dir(&dir).into_iter().flatten().flatten();
            left.extend(
                children
                    .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                    .map(|entry| entry.path()),
            );
            found.insert(dir);
        }
        found
    }

    /// The machine's own filesystems. Those of pods, network filesystems and overlays are
    /// left out: they come and go with pods, and a server that does not answer would
    /// block the scrape.
    fn filesystems(&self, disks: &BTreeMap<(u32, u32), Disk>) -> Vec<Mounted> {
        let mut seen = BTreeSet::new();
        let mut found = Vec::new();
        for line in read(&self.proc.join("self/mountinfo")).lines() {
            let Some((mount, source)) = line.split_once(" - ") else {
                continue;
            };
            let mount: Vec<&str> = mount.split(' ').collect();
            let source: Vec<&str> = source.split(' ').collect();
            let ([_, _, number, _, mountpoint, ..], [kind, device, ..]) = (&*mount, &*source)
            else {
                continue;
            };
            let mountpoint = PathBuf::from(unescaped(mountpoint));
            let device = match *kind {
                "tmpfs"
                    if !mountpoint.starts_with(&self.root_dir)
                        && !mountpoint.starts_with(RUNTIME_STATE) =>
                {
                    mountpoint.to_string_lossy().into_owned()
                }
                "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs" | "jfs" | "reiserfs"
                | "vfat" | "exfat" | "squashfs" | "iso9660" | "udf" => unescaped(device),
                _ => continue,
            };
            if !seen.insert(device.clone()) {
                continue;
            }
            let Ok(fs) = sys::filesystem(&mountpoint) else {
                continue;
            };
            let name = device.strip_prefix("/dev/").unwrap_or_default();
            let disk = disks
                .values()
                .find(|disk| disk.name == name)
                .or_else(|| disks.get(&cgroup::device_number(number)?))
                .cloned();
            found.push(Mounted { device, fs, disk });
        }
        found
    }

    fn row(&self, dir: &Path, owner: Owner, time_ms: i64) -> Row {
        let whole_machine = dir == self.cgroup_root;
        let processes: Vec<u32> = read(&dir.join("cgroup.procs"))
            .lines()
            .filter_map(|pid| pid.parse().ok())
            .collect();
        // The first process of a container is the one the runtime started.
        let first = if whole_machine {
            Some(1)
        } else {
            processes.first().copied().filter(|_| !owner.id.is_empty())
        };
        let (descriptors, sockets) = processes
            .iter()
            .map(|pid| descriptors(&self.proc, *pid))
            .fold((0, 0), |sum, one| (sum.0 + one.0, sum.1 + one.1));
        let started = made(dir).max(self.machine.booted);
        let mut memory = cgroup::memory(dir);
        if whole_machine && let Some(memory) = &mut memory {
            memory.limit = Some(self.machine.memory_bytes);
            memory.swap_limit = Some(self.machine.swap_bytes);
            memory.swap = machine::swap_used(&read(&self.proc.join("meminfo")));
        }
        Row {
            id: self.id(dir),
            time_ms,
            created: if owner.created_nanos > 0 {
                owner.created_nanos / 1_000_000_000
            } else {
                started
            },
            started,
            cpu: cgroup::cpu(dir),
            cpu_spec: cpu_spec(dir),
            memory,
            io: cgroup::io(dir),
            cpu_pressure: cgroup::pressure(dir, "cpu"),
            memory_pressure: cgroup::pressure(dir, "memory"),
            io_pressure: cgroup::pressure(dir, "io"),
            oom_kills: cgroup::oom_kills(dir),
            processes: processes.len() as u64,
            descriptors,
            sockets,
            threads: cgroup::number(&dir.join("pids.current")).unwrap_or(processes.len() as u64),
            threads_max: cgroup::number(&dir.join("pids.max")).unwrap_or(0),
            open_files_limit: first.and_then(|pid| open_files_limit(&self.proc, pid)),
            interfaces: first
                .filter(|_| whole_machine || owner.sandbox)
                .map(|pid| interfaces(&self.proc, pid))
                .unwrap_or_default(),
            filesystems: Vec::new(),
            owner,
        }
    }

    /// Reads every cgroup. `owners` are the containers and sandboxes by id, `None` when
    /// the runtime did not tell.
    pub(super) fn read(&self, owners: Option<&HashMap<String, Owner>>, time_ms: i64) -> Cgroups {
        let disks = machine::disks(&read(&self.proc.join("diskstats")));
        let mut rows = Vec::new();
        for dir in self.directories() {
            let scope = dir
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".scope"))
                .and_then(|name| name.strip_prefix(SCOPE_PREFIX));
            let owner = match (scope, owners) {
                (Some(_), None) => continue,
                (Some(id), Some(owners)) => owners.get(id).cloned().unwrap_or_default(),
                (None, _) => Owner::default(),
            };
            let mut row = self.row(&dir, owner, time_ms);
            if dir == self.cgroup_root {
                row.filesystems = self.filesystems(&disks);
            }
            rows.push(row);
        }
        Cgroups {
            rows,
            devices: disks
                .into_iter()
                .map(|(number, disk)| (number, disk.name))
                .collect(),
            machine: self.machine.clone(),
            incomplete: owners.is_none(),
        }
    }
}

impl Scanner {
    pub(crate) fn new(config: &Config, machine: &Machine, clock: Clock) -> Self {
        Self {
            files: Arc::new(Files {
                cgroup_root: config.cgroup_root.clone(),
                proc: PathBuf::from("/proc"),
                root_dir: config.root_dir.clone(),
                machine: Arc::new(MachineFacts::read(machine, Path::new("/"))),
            }),
            clock,
            pause_image: OnceLock::new(),
        }
    }

    /// The runtime tells the image of a container but not that of a sandbox, which it
    /// keeps from being collected.
    async fn pause_image<R: Runtime>(&self, runtime: &R) -> String {
        if let Some(image) = self.pause_image.get() {
            return image.clone();
        }
        let images = runtime.list_images().await.unwrap_or_default();
        let pinned = images
            .into_iter()
            .filter(|image| image.pinned)
            .find_map(|image| {
                image
                    .repo_tags
                    .into_iter()
                    .find(|tag| tag.contains("pause"))
            });
        match pinned {
            Some(image) => self.pause_image.get_or_init(|| image).clone(),
            None => String::new(),
        }
    }

    async fn owners<R: Runtime>(&self, runtime: &R) -> Option<HashMap<String, Owner>> {
        let sandboxes = runtime.list_pod_sandbox(None).await.ok()?;
        let containers = runtime.list_containers(None).await.ok()?;
        let pause_image = self.pause_image(runtime).await;
        let label = |labels: &HashMap<String, String>, name: &str| {
            labels.get(name).cloned().unwrap_or_default()
        };
        let sandboxes = sandboxes.into_iter().map(|sandbox: v1::PodSandbox| Owner {
            namespace: label(&sandbox.labels, POD_NAMESPACE_LABEL),
            pod: label(&sandbox.labels, POD_NAME_LABEL),
            container: String::new(),
            image: pause_image.clone(),
            id: sandbox.id,
            created_nanos: sandbox.created_at,
            sandbox: true,
        });
        let containers = containers.into_iter().map(|container| Owner {
            namespace: label(&container.labels, POD_NAMESPACE_LABEL),
            pod: label(&container.labels, POD_NAME_LABEL),
            container: label(&container.labels, CONTAINER_NAME_LABEL),
            image: container.image.map(|spec| spec.image).unwrap_or_default(),
            id: container.id,
            created_nanos: container.created_at,
            sandbox: false,
        });
        Some(
            sandboxes
                .chain(containers)
                .map(|owner| (owner.id.clone(), owner))
                .collect(),
        )
    }

    pub(crate) async fn scan<R: Runtime>(&self, runtime: &R) -> Cgroups {
        let owners = self.owners(runtime).await;
        let files = self.files.clone();
        let time_ms = self.clock.unix_nanos() / 1_000_000;
        tokio::task::spawn_blocking(move || files.read(owners.as_ref(), time_ms))
            .await
            .unwrap_or_else(|_| Cgroups {
                incomplete: true,
                ..Cgroups::default()
            })
    }
}
