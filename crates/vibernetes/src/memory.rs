//! How much memory this process may use.

use std::fs;
use std::path::{Path, PathBuf};

const CGROUPS: &str = "/sys/fs/cgroup";
/// What may be reached before processes are slowed down, and before they are killed.
const LIMITS: [&str; 2] = ["memory.high", "memory.max"];

/// The bytes of the machine, or of the control group of the process if that has less.
/// `None` where neither can be read.
pub fn usable() -> Option<usize> {
    let machine = fs::read_to_string("/proc/meminfo").ok();
    let machine = machine.as_deref().and_then(total);
    let group = fs::read_to_string("/proc/self/cgroup").ok();
    let group = group
        .as_deref()
        .and_then(own_group)
        .and_then(|group| limit(Path::new(CGROUPS), &group));
    machine.into_iter().chain(group).min()
}

fn total(meminfo: &str) -> Option<usize> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kib: usize = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

/// The path of the control group below the root of all, from `/proc/self/cgroup`.
fn own_group(groups: &str) -> Option<PathBuf> {
    let path = groups.lines().find_map(|line| line.strip_prefix("0::/"))?;
    Some(PathBuf::from(path))
}

/// The least that the group or one above it is limited to.
fn limit(root: &Path, group: &Path) -> Option<usize> {
    group
        .ancestors()
        .flat_map(|group| LIMITS.map(|name| root.join(group).join(name)))
        .filter_map(|file| fs::read_to_string(file).ok()?.trim().parse().ok())
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_of_the_machine_is_read() {
        let meminfo = "MemTotal:       16384 kB\nMemFree:        1 kB\n";
        assert_eq!(total(meminfo), Some(16 << 20));
        assert_eq!(total("MemFree: 1 kB\n"), None);
    }

    #[test]
    fn the_smallest_limit_above_the_process_counts() {
        let root = std::env::temp_dir().join(format!("v8s-memory-{}", std::process::id()));
        let group = own_group("0::/system.slice/server.service\n").unwrap();
        let own = root.join(&group);
        fs::create_dir_all(&own).unwrap();
        assert_eq!(limit(&root, &group), None);

        let write = |path: PathBuf, text: &str| fs::write(path, text).unwrap();
        write(root.join("system.slice/memory.max"), "1000\n");
        write(own.join("memory.max"), "max\n");
        assert_eq!(limit(&root, &group), Some(1000));
        write(own.join("memory.high"), "500\n");
        assert_eq!(limit(&root, &group), Some(500));
        fs::remove_dir_all(&root).unwrap();
    }
}
