//! Facts about the running machine and the agent's place on it, from `/proc`.

use std::path::Path;

/// Interfaces that are the host's end of a pod's, or carry nothing but the machine's
/// own traffic.
const IGNORED_INTERFACES: [&str; 4] = ["lo", "veth", "docker", "nerdctl"];

/// Counters of a network interface.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Interface {
    pub name: String,
    /// Bytes, packets, errors and dropped packets.
    pub received: [u64; 4],
    pub transmitted: [u64; 4],
}

/// The interfaces in the network namespace of a process.
pub(crate) fn interfaces(proc: &Path, pid: u32) -> Vec<Interface> {
    let table = std::fs::read_to_string(proc.join(format!("{pid}/net/dev"))).unwrap_or_default();
    table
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

/// The agent's own cgroup, relative to the root of the hierarchy; `None` when it is the
/// root itself.
pub(crate) fn own_cgroup(proc: &Path) -> Option<String> {
    std::fs::read_to_string(proc.join("self/cgroup"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
}

/// When the machine started, in seconds since the Unix epoch.
pub(crate) fn booted(proc: &Path) -> Option<i64> {
    std::fs::read_to_string(proc.join("stat"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))
        .and_then(|time| time.trim().parse().ok())
}

fn kibibytes(meminfo: &str, name: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))?;
    line.split_whitespace().next()?.parse().ok()
}

/// Bytes of swap in use on the whole machine.
pub(crate) fn swap_used(proc: &Path) -> Option<u64> {
    let meminfo = std::fs::read_to_string(proc.join("meminfo")).ok()?;
    let total = kibibytes(&meminfo, "SwapTotal")?;
    let free = kibibytes(&meminfo, "SwapFree")?;
    Some(total.saturating_sub(free) * 1024)
}
