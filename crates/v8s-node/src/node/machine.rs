//! Facts about the machine the agent runs on, read once at start.

use std::io;
use std::path::Path;

use crate::sys;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub cpus: u32,
    pub memory_bytes: u64,
    /// Size of the filesystem holding the agent's state, which also holds emptyDir volumes.
    pub ephemeral_storage_bytes: u64,
    pub machine_id: String,
    pub system_uuid: String,
    pub boot_id: String,
    pub kernel_version: String,
    pub os_image: String,
    /// Each huge page size of the machine in bytes with the number of pages reserved.
    pub hugepages: Vec<(u64, u64)>,
    /// Size of the machine's swap, 0 without any.
    pub swap_bytes: u64,
}

/// The architecture name Kubernetes uses for the one this binary was built for.
#[must_use]
pub fn architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn read_trimmed(path: &Path) -> String {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

/// Counts the CPUs in a kernel list such as `0-3,8`.
fn count_cpu_list(list: &str) -> u32 {
    list.trim()
        .split(',')
        .filter_map(|range| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            let first: u32 = first.trim().parse().ok()?;
            let last: u32 = last.trim().parse().ok()?;
            last.checked_sub(first).map(|n| n + 1)
        })
        .sum()
}

fn mem_total_bytes(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

/// The huge page sizes below `dir` (`/sys/kernel/mm/hugepages`) with their page counts.
fn hugepages(dir: &Path) -> Vec<(u64, u64)> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut sizes: Vec<(u64, u64)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let kilobytes: u64 = name
                .to_str()?
                .strip_prefix("hugepages-")?
                .strip_suffix("kB")?
                .parse()
                .ok()?;
            let pages = read_trimmed(&entry.path().join("nr_hugepages"))
                .parse()
                .ok()?;
            Some((kilobytes.checked_mul(1024)?, pages))
        })
        .collect();
    sizes.sort_unstable();
    sizes
}

fn pretty_name(os_release: &str) -> Option<String> {
    let value = os_release
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))?;
    Some(value.trim().trim_matches('"').to_owned())
}

impl Machine {
    /// Memory set aside as huge pages of any size.
    pub(crate) fn huge_page_bytes(&self) -> u64 {
        self.hugepages
            .iter()
            .map(|(size, pages)| size.saturating_mul(*pages))
            .fold(0, u64::saturating_add)
    }

    /// Reads the machine facts below `host_root` (`/` outside tests).
    ///
    /// # Errors
    /// When the CPU count, the memory size or the size of the state filesystem cannot be
    /// determined: the node would register without the capacity the scheduler needs.
    pub fn read(host_root: &Path, state_dir: &Path) -> io::Result<Self> {
        let cpus = count_cpu_list(&std::fs::read_to_string(
            host_root.join("sys/devices/system/cpu/online"),
        )?);
        let meminfo = std::fs::read_to_string(host_root.join("proc/meminfo"))?;
        let memory_bytes = mem_total_bytes(&meminfo);
        let (Some(memory_bytes), true) = (memory_bytes, cpus > 0) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot determine the CPU count and memory size of the machine",
            ));
        };
        let machine_id = read_trimmed(&host_root.join("etc/machine-id"));
        let product_uuid = read_trimmed(&host_root.join("sys/class/dmi/id/product_uuid"));
        Ok(Self {
            cpus,
            memory_bytes,
            ephemeral_storage_bytes: sys::filesystem_capacity(state_dir)?,
            system_uuid: if product_uuid.is_empty() {
                machine_id.clone()
            } else {
                product_uuid
            },
            machine_id,
            boot_id: read_trimmed(&host_root.join("proc/sys/kernel/random/boot_id")),
            kernel_version: read_trimmed(&host_root.join("proc/sys/kernel/osrelease")),
            os_image: pretty_name(&read_trimmed(&host_root.join("etc/os-release")))
                .unwrap_or_default(),
            hugepages: hugepages(&host_root.join("sys/kernel/mm/hugepages")),
            swap_bytes: crate::swap::capacity_bytes(&meminfo),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_page_sizes_come_with_their_page_counts() {
        let dir = std::env::temp_dir().join(format!("v8s-hugepages-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (name, pages) in [("hugepages-1048576kB", "0\n"), ("hugepages-2048kB", "16\n")] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            std::fs::write(dir.join(name).join("nr_hugepages"), pages).unwrap();
        }
        std::fs::create_dir_all(dir.join("other")).unwrap();
        assert_eq!(hugepages(&dir), [(2048 * 1024, 16), (1_048_576 * 1024, 0)]);
        assert!(hugepages(&dir.join("absent")).is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cpu_lists() {
        assert_eq!(count_cpu_list("0-3\n"), 4);
        assert_eq!(count_cpu_list("0"), 1);
        assert_eq!(count_cpu_list("0-1,4-7,9"), 7);
        assert_eq!(count_cpu_list(""), 0);
    }

    #[test]
    fn meminfo_and_os_release() {
        let meminfo = "MemFree:  1 kB\nMemTotal:        1014532 kB\nMemAvailable: 5 kB\n";
        assert_eq!(mem_total_bytes(meminfo), Some(1_014_532 * 1024));
        assert_eq!(mem_total_bytes("nothing"), None);
        assert_eq!(
            pretty_name("NAME=NixOS\nPRETTY_NAME=\"NixOS 26.11 (Yarara)\"\n").as_deref(),
            Some("NixOS 26.11 (Yarara)")
        );
    }

    #[test]
    fn reads_this_machine() {
        let machine = Machine::read(Path::new("/"), Path::new("/")).unwrap();
        assert!(machine.cpus > 0);
        assert!(machine.memory_bytes > 0);
        assert!(machine.ephemeral_storage_bytes > 0);
        assert!(!machine.kernel_version.is_empty());
    }
}
