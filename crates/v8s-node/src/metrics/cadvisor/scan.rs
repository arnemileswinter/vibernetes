//! The cgroups `/metrics/cadvisor` reports: the machine, the agent, the container
//! runtime and everything below `kubepods`. They are read anew for every scrape.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

use tokio::sync::watch;

use super::machine::{self, Disk, MachineFacts};
use crate::cri::{Runtime, v1};
use crate::node::Machine;
use crate::pod::runtime_pod::{CONTAINER_NAME_LABEL, POD_NAME_LABEL, POD_NAMESPACE_LABEL};
use crate::stats::cgroup::{self, CpuTime, DeviceIo, Memory, Pressure, Processes};
use crate::stats::host::{self, Interface};
use crate::stats::{CONTAINER_SCOPE, PODS_CGROUP, RUNTIME_CGROUP};
use crate::{Clock, Config, sys};

const RUNTIME_STATE: &str = "/run/containerd/";
/// Beyond so many processes of a cgroup their open files are not reported.
const MAX_PROCESSES: usize = 4096;
/// How many descriptors of a cgroup's processes are looked at one by one. Processes may
/// share a table, and each of them has all of it.
const MAX_DESCRIPTORS: u64 = 16_384;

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
#[derive(Debug, Clone, Default)]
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
    /// This and the next two are `None` when a process could not be looked at, or when
    /// there is too much to look at.
    pub processes: Option<u64>,
    pub descriptors: Option<u64>,
    pub sockets: Option<u64>,
    pub threads: Option<u64>,
    /// 0 without a limit.
    pub threads_max: u64,
    /// Of its first process; -1 without a limit.
    pub open_files_limit: Option<i64>,
    pub interfaces: Vec<Interface>,
    pub filesystems: Vec<Mounted>,
}

/// What `/metrics/cadvisor` is written from.
#[derive(Debug, Clone, Default)]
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
    /// The size of `/proc/<pid>/fd` is the number of descriptors, as since Linux 6.2.
    pub sized_tables: bool,
}

struct Sources {
    files: Files,
    clock: Clock,
    /// The image of sandboxes, once the runtime has named it.
    pause_image: OnceLock<String>,
}

/// Gets what one scan found to all who wait for it. The scan holds it to its end.
type Answer = watch::Sender<Option<Arc<Cgroups>>>;

/// Runs one scan at a time.
pub(crate) struct Scanner {
    sources: Arc<Sources>,
    running: Mutex<Weak<Answer>>,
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

/// The container or sandbox whose scope this is.
fn container_id(dir: &Path) -> Option<&str> {
    dir.file_name()?
        .to_str()?
        .strip_suffix(".scope")?
        .strip_prefix(CONTAINER_SCOPE)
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

/// As [`cpu_spec`], of the container with this scope. systemd rounds a quota up; crun
/// writes the exact one to the cgroup below the scope.
fn cpu_spec_of_container(scope: &Path) -> CpuSpec {
    let spec = cpu_spec(scope);
    let inner = cpu_spec(&scope.join(cgroup::CRUN_CGROUP));
    if inner.quota.is_none() {
        return spec;
    }
    CpuSpec {
        shares: spec.shares,
        ..inner
    }
}

/// `None` when the process or the descriptor has gone since it was listed: the kernel says
/// `ESRCH` of a process that ends while its files are read.
fn unless_gone<T>(read: io::Result<T>) -> io::Result<Option<T>> {
    match read {
        Ok(found) => Ok(Some(found)),
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(rustix::io::Errno::SRCH.raw_os_error()) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// What processes have open; `None` is what cannot be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct OpenFiles {
    pub descriptors: Option<u64>,
    pub sockets: Option<u64>,
}

/// The number of descriptors from the sizes of their directories.
fn descriptors_by_size(proc: &Path, processes: &[u32]) -> io::Result<u64> {
    let mut sum = 0;
    for pid in processes {
        let table = unless_gone(std::fs::metadata(proc.join(format!("{pid}/fd"))))?;
        sum += table.map_or(0, |table| table.len());
    }
    Ok(sum)
}

/// Looks at the descriptors one by one. Where one leads the kernel tells only who may
/// trace the process, which takes more than to list them; a sum of sockets without those
/// it hides would be too low, so there is none then.
fn look_at_descriptors(proc: &Path, processes: &[u32]) -> io::Result<OpenFiles> {
    let mut descriptors = 0;
    let mut sockets = Some(0);
    for pid in processes {
        let Some(entries) = unless_gone(std::fs::read_dir(proc.join(format!("{pid}/fd"))))? else {
            continue;
        };
        for entry in entries {
            let Some(entry) = unless_gone(entry)? else {
                break;
            };
            descriptors += 1;
            if descriptors > MAX_DESCRIPTORS {
                return Ok(OpenFiles::default());
            }
            if let Some(sum) = sockets {
                sockets = unless_gone(std::fs::read_link(entry.path()))
                    .ok()
                    .map(|target| {
                        let socket = target.is_some_and(|it| {
                            it.as_os_str().as_encoded_bytes().starts_with(b"socket")
                        });
                        sum + u64::from(socket)
                    });
            }
        }
    }
    Ok(OpenFiles {
        descriptors: Some(descriptors),
        sockets,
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
    pub(super) fn open_files(&self, processes: &[u32]) -> OpenFiles {
        if processes.len() > MAX_PROCESSES {
            return OpenFiles::default();
        }
        if !self.sized_tables {
            return look_at_descriptors(&self.proc, processes).unwrap_or_default();
        }
        let descriptors = descriptors_by_size(&self.proc, processes).ok();
        let few = descriptors.is_some_and(|number| number <= MAX_DESCRIPTORS);
        let sockets = few
            .then(|| look_at_descriptors(&self.proc, processes).ok()?.sockets)
            .flatten();
        OpenFiles {
            descriptors,
            sockets,
        }
    }

    fn id(&self, dir: &Path) -> String {
        let below = dir.strip_prefix(&self.cgroup_root).unwrap_or(dir);
        format!("/{}", below.display())
    }

    /// The directories to report, each once. What is below the scope of a container is
    /// part of the container, which may make as many cgroups there as it likes.
    fn directories(&self) -> BTreeSet<PathBuf> {
        let own = host::own_cgroup(&self.proc);
        let roots = own
            .as_deref()
            .into_iter()
            .chain([RUNTIME_CGROUP, PODS_CGROUP]);
        let mut found = BTreeSet::from([self.cgroup_root.clone()]);
        let mut left: Vec<PathBuf> = roots
            .map(|path| self.cgroup_root.join(path))
            .filter(|dir| dir.is_dir())
            .collect();
        while let Some(dir) = left.pop() {
            if found.contains(&dir) {
                continue;
            }
            if container_id(&dir).is_none() {
                let children = std::fs::read_dir(&dir).into_iter().flatten().flatten();
                left.extend(
                    children
                        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                        .map(|entry| entry.path()),
                );
            }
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
        let container = container_id(dir).is_some();
        let processes = if container {
            cgroup::processes_of_container(dir)
        } else {
            Processes {
                first: whole_machine.then_some(1),
                all: cgroup::processes(dir).ok(),
            }
        };
        let (cpu, cpu_spec, oom_kills) = if container {
            (
                cgroup::cpu_of_container(dir),
                cpu_spec_of_container(dir),
                cgroup::oom_kills_of_container(dir),
            )
        } else {
            (cgroup::cpu(dir), cpu_spec(dir), cgroup::oom_kills(dir))
        };
        let count = processes.all.as_ref().map(|pids| pids.len() as u64);
        let open = processes.all.map(|pids| self.open_files(&pids));
        let open = open.unwrap_or_default();
        let first = processes
            .first
            .filter(|_| whole_machine || !owner.id.is_empty());
        let started = cgroup::made(dir).max(self.machine.booted);
        let mut memory = cgroup::memory(dir);
        if whole_machine && let Some(memory) = &mut memory {
            memory.limit = Some(self.machine.memory_bytes);
            memory.swap_limit = Some(self.machine.swap_bytes);
            memory.swap = host::swap_used(&self.proc);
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
            cpu,
            cpu_spec,
            memory,
            io: cgroup::io(dir),
            cpu_pressure: cgroup::pressure(dir, "cpu"),
            memory_pressure: cgroup::pressure(dir, "memory"),
            io_pressure: cgroup::pressure(dir, "io"),
            oom_kills,
            processes: count,
            descriptors: open.descriptors,
            sockets: open.sockets,
            threads: cgroup::number(&dir.join("pids.current")).or(count),
            threads_max: cgroup::number(&dir.join("pids.max")).unwrap_or(0),
            open_files_limit: first.and_then(|pid| open_files_limit(&self.proc, pid)),
            interfaces: first
                .filter(|_| whole_machine || owner.sandbox)
                .map(|pid| host::interfaces(&self.proc, pid))
                .unwrap_or_default(),
            filesystems: Vec::new(),
            owner,
        }
    }

    /// Reads every cgroup while `wanted`. `owners` are the containers and sandboxes by
    /// id, `None` when the runtime did not tell.
    pub(super) fn read(
        &self,
        owners: Option<&HashMap<String, Owner>>,
        time_ms: i64,
        wanted: impl Fn() -> bool,
    ) -> Option<Cgroups> {
        let disks = machine::disks(&read(&self.proc.join("diskstats")));
        let mut rows = Vec::new();
        for dir in self.directories() {
            if !wanted() {
                return None;
            }
            let owner = match (container_id(&dir), owners) {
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
        Some(Cgroups {
            rows,
            devices: disks
                .into_iter()
                .map(|(number, disk)| (number, disk.name))
                .collect(),
            machine: self.machine.clone(),
            incomplete: owners.is_none(),
        })
    }
}

impl Sources {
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

    /// Reads everything for those who wait for `answer`; ends without one when none does.
    async fn scan<R: Runtime>(self: Arc<Self>, runtime: Arc<R>, answer: Arc<Answer>) {
        let owners = tokio::select! {
            owners = self.owners(&*runtime) => owners,
            () = answer.closed() => return,
        };
        let time_ms = self.clock.unix_nanos() / 1_000_000;
        let waited_for = answer.clone();
        let read = tokio::task::spawn_blocking(move || {
            self.files
                .read(owners.as_ref(), time_ms, || waited_for.receiver_count() > 0)
        });
        let found = read.await.unwrap_or_else(|_| Some(Cgroups::unknown()));
        if let Some(found) = found {
            answer.send_replace(Some(Arc::new(found)));
        }
    }
}

impl Cgroups {
    fn unknown() -> Self {
        Self {
            incomplete: true,
            ..Self::default()
        }
    }
}

impl Scanner {
    pub(crate) fn new(config: &Config, machine: &Machine, clock: Clock) -> Self {
        Self {
            sources: Arc::new(Sources {
                files: Files {
                    cgroup_root: config.cgroup_root.clone(),
                    proc: PathBuf::from("/proc"),
                    root_dir: config.root_dir.clone(),
                    machine: Arc::new(MachineFacts::read(machine, Path::new("/"))),
                    // The agent itself always has files open.
                    sized_tables: descriptors_by_size(Path::new("/proc"), &[std::process::id()])
                        .is_ok_and(|own| own > 0),
                },
                clock,
                pause_image: OnceLock::new(),
            }),
            running: Mutex::default(),
        }
    }

    /// What the cgroups hold, from the scan that runs or else from a new one.
    pub(crate) async fn scan<R: Runtime>(&self, runtime: &Arc<R>) -> Arc<Cgroups> {
        loop {
            let (mut answer, is_new) = {
                let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(sender) = running.upgrade() {
                    (sender.subscribe(), false)
                } else {
                    let (sender, receiver) = watch::channel(None);
                    let sender = Arc::new(sender);
                    *running = Arc::downgrade(&sender);
                    tokio::spawn(self.sources.clone().scan(runtime.clone(), sender));
                    (receiver, true)
                }
            };
            let answered = answer.wait_for(Option::is_some).await;
            if let Some(found) = answered.ok().and_then(|found| found.clone()) {
                return found;
            }
            // One that was given up may end after another has begun to wait for it.
            if is_new {
                return Arc::new(Cgroups::unknown());
            }
        }
    }
}
