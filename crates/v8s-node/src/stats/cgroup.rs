//! The figures of one cgroup, from the files the kernel keeps in its directory.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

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

/// `None` also for a limit of `max`.
pub(crate) fn number(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct CpuTime {
    pub usage_nanos: u64,
    pub user_nanos: u64,
    pub system_nanos: u64,
    /// Enforcement periods of the quota.
    pub periods: u64,
    pub throttled_periods: u64,
    pub throttled_nanos: u64,
    pub burst_periods: u64,
    pub burst_nanos: u64,
}

pub(crate) fn cpu(dir: &Path) -> Option<CpuTime> {
    let stat = std::fs::read_to_string(dir.join("cpu.stat")).ok()?;
    let stat = keyed(&stat);
    let field = |name: &str| stat.get(name).copied().unwrap_or(0);
    let nanos = |name: &str| field(name).saturating_mul(1000);
    stat.contains_key("usage_usec").then(|| CpuTime {
        usage_nanos: nanos("usage_usec"),
        user_nanos: nanos("user_usec"),
        system_nanos: nanos("system_usec"),
        periods: field("nr_periods"),
        throttled_periods: field("nr_throttled"),
        throttled_nanos: nanos("throttled_usec"),
        burst_periods: field("nr_bursts"),
        burst_nanos: nanos("burst_usec"),
    })
}

/// Memory of a cgroup and everything below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Memory {
    pub usage: u64,
    pub peak: Option<u64>,
    /// Usage without the file pages the kernel reclaims first.
    pub working_set: u64,
    pub anon: u64,
    pub file: u64,
    pub mapped: u64,
    pub kernel: u64,
    pub active_file: u64,
    pub inactive_file: u64,
    pub dirty: u64,
    pub writeback: u64,
    pub page_faults: u64,
    pub major_page_faults: u64,
    pub pages_scanned: u64,
    pub pages_reclaimed: u64,
    pub refaulted_file: u64,
    pub refaulted_anon: u64,
    /// `None` without swap accounting.
    pub swap: Option<u64>,
    /// `None` when the cgroup is not limited.
    pub limit: Option<u64>,
    pub swap_limit: Option<u64>,
    pub guaranteed: u64,
    /// How often usage ran against `memory.high` and `memory.max`.
    pub high_events: u64,
    pub max_events: u64,
}

/// The root cgroup has no `memory.current`; its usage is what its `memory.stat` accounts
/// as anonymous and file pages.
pub(crate) fn memory(dir: &Path) -> Option<Memory> {
    let stat = std::fs::read_to_string(dir.join("memory.stat")).ok()?;
    let stat = keyed(&stat);
    let field = |name: &str| stat.get(name).copied().unwrap_or(0);
    let file = |name: &str| number(&dir.join(name));
    let events = std::fs::read_to_string(dir.join("memory.events")).unwrap_or_default();
    let events = keyed(&events);
    let event = |name: &str| events.get(name).copied().unwrap_or(0);
    let usage = file("memory.current").unwrap_or_else(|| field("anon") + field("file"));
    Some(Memory {
        usage,
        peak: file("memory.peak"),
        working_set: usage.saturating_sub(field("inactive_file")),
        anon: field("anon"),
        file: field("file"),
        mapped: field("file_mapped"),
        kernel: field("kernel"),
        active_file: field("active_file"),
        inactive_file: field("inactive_file"),
        dirty: field("file_dirty"),
        writeback: field("file_writeback"),
        page_faults: field("pgfault"),
        major_page_faults: field("pgmajfault"),
        pages_scanned: field("pgscan"),
        pages_reclaimed: field("pgsteal"),
        refaulted_file: field("workingset_refault_file"),
        refaulted_anon: field("workingset_refault_anon"),
        swap: file("memory.swap.current"),
        limit: file("memory.max"),
        swap_limit: file("memory.swap.max"),
        guaranteed: file("memory.min").unwrap_or(0),
        high_events: event("high"),
        max_events: event("max"),
    })
}

/// How long tasks could not run for want of a resource.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct Stall {
    pub total_micros: u64,
    /// Share of the time in percent, over the last 10, 60 and 300 seconds.
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub(crate) struct Pressure {
    /// At least one task waited.
    pub some: Stall,
    /// No task ran.
    pub full: Stall,
}

/// The pressure of `resource`: `cpu`, `memory` or `io`; `None` on a kernel without
/// pressure stall information.
pub(crate) fn pressure(dir: &Path, resource: &str) -> Option<Pressure> {
    let content = std::fs::read_to_string(dir.join(format!("{resource}.pressure"))).ok()?;
    let mut pressure = Pressure::default();
    for line in content.lines() {
        let mut words = line.split_whitespace();
        let stall = match words.next() {
            Some("some") => &mut pressure.some,
            Some("full") => &mut pressure.full,
            _ => continue,
        };
        for (key, value) in words.filter_map(|word| word.split_once('=')) {
            let average = || value.parse::<f64>().unwrap_or(0.0);
            match key {
                "avg10" => stall.avg10 = average(),
                "avg60" => stall.avg60 = average(),
                "avg300" => stall.avg300 = average(),
                "total" => stall.total_micros = value.parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    Some(pressure)
}

/// What a cgroup did on one block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DeviceIo {
    pub major: u32,
    pub minor: u32,
    pub read_bytes: u64,
    pub written_bytes: u64,
    pub reads: u64,
    pub writes: u64,
    /// Microseconds; only where the kernel's I/O cost controller is on.
    pub cost: Option<IoCost>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct IoCost {
    pub usage: u64,
    pub wait: u64,
    pub indebt: u64,
    pub indelay: u64,
}

/// `major:minor` as the kernel writes device numbers.
pub(crate) fn device_number(text: &str) -> Option<(u32, u32)> {
    let (major, minor) = text.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

pub(crate) fn io(dir: &Path) -> Vec<DeviceIo> {
    let content = std::fs::read_to_string(dir.join("io.stat")).unwrap_or_default();
    content
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (major, minor) = device_number(words.next()?)?;
            let values: HashMap<&str, u64> = words
                .filter_map(|word| {
                    let (key, value) = word.split_once('=')?;
                    Some((key, value.parse().ok()?))
                })
                .collect();
            let field = |name: &str| values.get(name).copied().unwrap_or(0);
            (!values.is_empty()).then(|| DeviceIo {
                major,
                minor,
                read_bytes: field("rbytes"),
                written_bytes: field("wbytes"),
                reads: field("rios"),
                writes: field("wios"),
                cost: values.contains_key("cost.usage").then(|| IoCost {
                    usage: field("cost.usage"),
                    wait: field("cost.wait"),
                    indebt: field("cost.indebt"),
                    indelay: field("cost.indelay"),
                }),
            })
        })
        .collect()
}

/// Processes of this cgroup, not of those below it, that an OOM kill ended.
pub(crate) fn oom_kills(dir: &Path) -> u64 {
    let events = std::fs::read_to_string(dir.join("memory.events.local")).unwrap_or_default();
    keyed(&events).get("oom_kill").copied().unwrap_or(0)
}

/// When a cgroup was made, in seconds since the Unix epoch; 0 when it does not exist. Its
/// directory changes with every child, `cgroup.events` only when it is made or empties.
pub(crate) fn made(dir: &Path) -> i64 {
    [dir.to_path_buf(), dir.join("cgroup.events")]
        .iter()
        .filter_map(|path| Some(std::fs::metadata(path).ok()?.mtime()))
        .min()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_read_as_the_kernel_writes_them() {
        let dir = std::env::temp_dir().join(format!("v8s-cgroup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(cpu(&dir), None);
        assert_eq!(memory(&dir), None);
        assert_eq!(pressure(&dir, "io"), None);
        assert!(io(&dir).is_empty());

        let write = |name: &str, content: &str| std::fs::write(dir.join(name), content).unwrap();
        write(
            "cpu.stat",
            "usage_usec 30\nuser_usec 20\nsystem_usec 10\nnr_periods 4\nnr_throttled 3\n\
             throttled_usec 2\nnr_bursts 1\nburst_usec 5\n",
        );
        write(
            "memory.stat",
            "anon 100\nfile 60\nkernel 7\nfile_mapped 5\ninactive_file 40\nactive_file 20\n\
             pgscan 9\npgsteal 8\n",
        );
        write("memory.current", "170\n");
        write("memory.max", "max\n");
        write("memory.swap.current", "11\n");
        write("memory.swap.max", "0\n");
        write("memory.events", "low 0\nhigh 1\nmax 2\noom 0\noom_kill 6\n");
        write(
            "memory.events.local",
            "low 0\nhigh 0\nmax 0\noom 0\noom_kill 5\n",
        );
        write(
            "io.pressure",
            "some avg10=1.50 avg60=0.25 avg300=0.00 total=2500\n\
             full avg10=0.00 avg60=0.00 avg300=0.00 total=40\n",
        );
        write(
            "io.stat",
            "8:0 rbytes=1 wbytes=2 rios=3 wios=4 dbytes=0 dios=0\n7:1 \n\
             259:0 rbytes=5 wbytes=6 rios=7 wios=8 cost.usage=9 cost.wait=10\n",
        );

        let cpu = cpu(&dir).unwrap();
        assert_eq!((cpu.usage_nanos, cpu.user_nanos), (30_000, 20_000));
        assert_eq!((cpu.throttled_periods, cpu.throttled_nanos), (3, 2_000));
        assert_eq!((cpu.burst_periods, cpu.burst_nanos), (1, 5_000));
        let memory = memory(&dir).unwrap();
        assert_eq!((memory.usage, memory.working_set), (170, 130));
        assert_eq!((memory.limit, memory.swap_limit), (None, Some(0)));
        assert_eq!((memory.swap, memory.peak), (Some(11), None));
        assert_eq!((memory.high_events, memory.max_events), (1, 2));
        assert_eq!(oom_kills(&dir), 5);
        let pressure = pressure(&dir, "io").unwrap();
        assert_eq!(
            (pressure.some.total_micros, pressure.some.avg10),
            (2500, 1.5)
        );
        assert_eq!(pressure.full.total_micros, 40);
        let io = io(&dir);
        assert_eq!(io.len(), 2);
        assert_eq!((io[0].reads, io[0].written_bytes, io[0].cost), (3, 2, None));
        assert_eq!((io[1].major, io[1].cost.unwrap().wait), (259, 10));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
