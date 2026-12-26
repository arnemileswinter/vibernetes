//! The figures of one cgroup, from the files the kernel keeps in its directory.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The cgroup crun makes in the scope of a container for its processes.
pub(crate) const CRUN_CGROUP: &str = "container";
/// A container may make cgroups of its own; its processes are not searched for in more.
const MAX_CGROUPS_OF_CONTAINER: usize = 256;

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

/// The CPU time of the container with this scope. crun sets the quota a second time on the
/// cgroup below the scope, where it runs out first: the scope itself counts hardly any of
/// the throttling.
pub(crate) fn cpu_of_container(scope: &Path) -> Option<CpuTime> {
    let mut time = cpu(scope)?;
    if let Some(inner) = cpu(&scope.join(CRUN_CGROUP)) {
        time.periods = time.periods.max(inner.periods);
        time.throttled_periods = time.throttled_periods.max(inner.throttled_periods);
        time.throttled_nanos = time.throttled_nanos.max(inner.throttled_nanos);
        time.burst_periods = time.burst_periods.max(inner.burst_periods);
        time.burst_nanos = time.burst_nanos.max(inner.burst_nanos);
    }
    Some(time)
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

fn oom_kills_in(file: &Path) -> u64 {
    let events = std::fs::read_to_string(file).unwrap_or_default();
    keyed(&events).get("oom_kill").copied().unwrap_or(0)
}

/// Processes of this cgroup, not of those below it, that an OOM kill ended.
pub(crate) fn oom_kills(dir: &Path) -> u64 {
    oom_kills_in(&dir.join("memory.events.local"))
}

/// As [`oom_kills`], of a container, wherever below its scope the processes were.
pub(crate) fn oom_kills_of_container(scope: &Path) -> u64 {
    oom_kills_in(&scope.join("memory.events"))
}

/// The processes of this cgroup, not of those below it.
pub(crate) fn processes(dir: &Path) -> io::Result<Vec<u32>> {
    let listed = std::fs::read_to_string(dir.join("cgroup.procs"))?;
    Ok(listed.lines().filter_map(|pid| pid.parse().ok()).collect())
}

/// The processes of a container.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Processes {
    /// The one nearest to the container's scope, which is the one the runtime started
    /// unless the container moved it.
    pub first: Option<u32>,
    /// `None` when not all could be read.
    pub all: Option<Vec<u32>>,
}

/// The processes in the scope of a container and in the cgroups below it: runc leaves them
/// in the scope, crun puts them into a cgroup of their own there.
pub(crate) fn processes_of_container(scope: &Path) -> Processes {
    let mut first = None;
    let mut all = Vec::new();
    let mut complete = true;
    let mut seen = 1;
    let mut left = VecDeque::from([scope.to_path_buf()]);
    while let Some(dir) = left.pop_front() {
        match processes(&dir) {
            Ok(found) => {
                first = first.or_else(|| found.first().copied());
                all.extend(found);
            }
            // One below went since it was listed, or holds threads of processes that
            // are listed above it.
            Err(error)
                if dir != scope
                    && (error.kind() == io::ErrorKind::NotFound
                        || error.raw_os_error()
                            == Some(rustix::io::Errno::OPNOTSUPP.raw_os_error())) => {}
            Err(_) => complete = false,
        }
        let mut below: Vec<PathBuf> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.path())
            .take(MAX_CGROUPS_OF_CONTAINER + 1 - seen)
            .collect();
        seen += below.len();
        if seen > MAX_CGROUPS_OF_CONTAINER {
            complete = false;
            below.pop();
            seen -= 1;
        }
        below.sort_unstable();
        left.extend(below);
    }
    // One that moved meanwhile is found twice.
    all.sort_unstable();
    all.dedup();
    Processes {
        first,
        all: complete.then_some(all),
    }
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

    #[test]
    fn processes_of_a_container_are_found_below_its_scope() {
        let scope = std::env::temp_dir().join(format!("v8s-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scope);
        let write = |dir: &str, pids: &str| {
            let dir = scope.join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("cgroup.procs"), pids).unwrap();
        };
        assert_eq!(processes_of_container(&scope), Processes::default());
        write("", "9\n4\n");
        let found = |first: u32, all: &[u32]| Processes {
            first: Some(first),
            all: Some(all.to_vec()),
        };
        assert_eq!(processes_of_container(&scope), found(9, &[4, 9]));
        write("", "");
        write("container", "9\n");
        write("container/a", "4\n9\n");
        std::fs::create_dir(scope.join("container/gone")).unwrap();
        assert_eq!(processes_of_container(&scope), found(9, &[4, 9]));

        for number in 3..MAX_CGROUPS_OF_CONTAINER {
            write(&format!("container/a/{number}"), "");
        }
        std::fs::remove_dir(scope.join("container/gone")).unwrap();
        assert_eq!(processes_of_container(&scope), found(9, &[4, 9]));
        write("container/a/b", "");
        let too_many = processes_of_container(&scope);
        assert_eq!((too_many.first, too_many.all), (Some(9), None));
        std::fs::remove_dir_all(&scope).unwrap();
    }
}
