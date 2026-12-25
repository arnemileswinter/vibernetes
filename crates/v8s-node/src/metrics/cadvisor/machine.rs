//! What the `machine_*` metrics say, and the disks of `/proc/diskstats`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::node::Machine;

/// A block device and its counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Disk {
    pub name: String,
    pub reads: u64,
    pub reads_merged: u64,
    pub sectors_read: u64,
    pub read_millis: u64,
    pub writes: u64,
    pub writes_merged: u64,
    pub sectors_written: u64,
    pub write_millis: u64,
    pub in_progress: u64,
    pub busy_millis: u64,
    pub weighted_millis: u64,
}

pub(super) fn disks(diskstats: &str) -> BTreeMap<(u32, u32), Disk> {
    diskstats
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let number = (words.next()?.parse().ok()?, words.next()?.parse().ok()?);
            let name = words.next()?.to_owned();
            let mut figure = || words.next()?.parse::<u64>().ok();
            let disk = Disk {
                name,
                reads: figure()?,
                reads_merged: figure()?,
                sectors_read: figure()?,
                read_millis: figure()?,
                writes: figure()?,
                writes_merged: figure()?,
                sectors_written: figure()?,
                write_millis: figure()?,
                in_progress: figure()?,
                busy_millis: figure()?,
                weighted_millis: figure()?,
            };
            Some((number, disk))
        })
        .collect()
}

fn kibibytes(meminfo: &str, name: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))?;
    line.split_whitespace().next()?.parse().ok()
}

/// Bytes of swap in use on the whole machine.
pub(super) fn swap_used(meminfo: &str) -> Option<u64> {
    let total = kibibytes(meminfo, "SwapTotal")?;
    let free = kibibytes(meminfo, "SwapFree")?;
    Some(total.saturating_sub(free) * 1024)
}

/// What does not change while the machine is up.
#[derive(Debug, Default)]
pub(super) struct MachineFacts {
    pub machine_id: String,
    pub system_uuid: String,
    pub boot_id: String,
    pub kernel: String,
    pub os: String,
    /// When the machine started, in seconds since the Unix epoch.
    pub booted: i64,
    pub cores: u32,
    pub physical_cores: usize,
    pub sockets: usize,
    pub memory_bytes: u64,
    pub swap_bytes: u64,
    /// Number and total bytes of the memory modules by type, where the kernel has a
    /// driver for the memory controller.
    pub modules: BTreeMap<String, (u64, u64)>,
}

fn children(dir: &Path, prefix: &str) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let number = name.to_str().and_then(|name| name.strip_prefix(prefix));
            number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(|entry| entry.path())
        .collect()
}

impl MachineFacts {
    /// `root` is the directory `/proc` and `/sys` are in.
    pub(super) fn read(machine: &Machine, root: &Path) -> Self {
        let text = |path: &Path| {
            let content = std::fs::read_to_string(path).ok()?;
            Some(content.trim().to_owned())
        };
        let mut cores = BTreeSet::new();
        for cpu in children(&root.join("sys/devices/system/cpu"), "cpu") {
            let topology = cpu.join("topology");
            if let (Some(package), Some(core)) = (
                text(&topology.join("physical_package_id")),
                text(&topology.join("core_id")),
            ) {
                cores.insert((package, core));
            }
        }
        let sockets: BTreeSet<&str> = cores.iter().map(|(package, _)| &**package).collect();
        let sockets = sockets.len();
        let mut modules: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for controller in children(&root.join("sys/devices/system/edac/mc"), "mc") {
            for module in children(&controller, "dimm") {
                let size = text(&module.join("size")).and_then(|size| size.parse::<u64>().ok());
                if let (Some(kind), Some(mebibytes)) = (text(&module.join("dimm_mem_type")), size) {
                    let (count, bytes) = modules.entry(kind).or_default();
                    *count += 1;
                    *bytes += mebibytes * 1024 * 1024;
                }
            }
        }
        let booted = text(&root.join("proc/stat"))
            .and_then(|stat| {
                stat.lines()
                    .find_map(|line| line.strip_prefix("btime "))
                    .and_then(|time| time.trim().parse().ok())
            })
            .unwrap_or(0);
        Self {
            machine_id: machine.machine_id.clone(),
            system_uuid: machine.system_uuid.clone(),
            boot_id: machine.boot_id.clone(),
            kernel: machine.kernel_version.clone(),
            os: machine.os_image.clone(),
            booted,
            cores: machine.cpus,
            physical_cores: cores.len(),
            sockets,
            memory_bytes: machine.memory_bytes,
            swap_bytes: machine.swap_bytes,
            modules,
        }
    }
}
