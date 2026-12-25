use std::fs;

use crate::encode::{Encoder, Kind};
use crate::family::{Collect, dropped_series};

/// The `process_*` metrics of this process, read from `/proc` when collected, and the
/// count of observations dropped by full families.
pub struct Process;

// USER_HZ, fixed by the kernel ABI on the architectures built for.
const TICKS_PER_SECOND: f64 = 100.0;

impl Collect for Process {
    #[expect(clippy::cast_precision_loss, reason = "the formats carry floats")]
    fn collect(&self, out: &mut Encoder) {
        let stat = fs::read_to_string("/proc/self/stat").unwrap_or_default();
        // The fields after the command, which may itself contain spaces and parentheses.
        let fields: Vec<&str> = stat
            .rsplit_once(')')
            .map_or("", |(_, rest)| rest)
            .split_ascii_whitespace()
            .collect();
        let field = |index: usize| fields.get(index).and_then(|v| v.parse::<f64>().ok());
        if let (Some(user), Some(system)) = (field(11), field(12)) {
            out.family(
                "process_cpu_seconds_total",
                "Total user and system CPU time spent in seconds.",
                Kind::Counter,
            );
            out.sample("", &[], (user + system) / TICKS_PER_SECOND);
        }
        if let Ok(entries) = fs::read_dir("/proc/self/fd") {
            out.family(
                "process_open_fds",
                "Number of open file descriptors.",
                Kind::Gauge,
            );
            out.sample("", &[], entries.count() as f64);
        }
        let limits = fs::read_to_string("/proc/self/limits").unwrap_or_default();
        let max_fds = limits
            .lines()
            .find_map(|line| line.strip_prefix("Max open files"))
            .and_then(|rest| rest.split_ascii_whitespace().next()?.parse::<f64>().ok());
        if let Some(max_fds) = max_fds {
            out.family(
                "process_max_fds",
                "Maximum number of open file descriptors.",
                Kind::Gauge,
            );
            out.sample("", &[], max_fds);
        }
        let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
        let kilobytes = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .and_then(|rest| rest.split_ascii_whitespace().next()?.parse::<f64>().ok())
        };
        if let Some(size) = kilobytes("VmSize:") {
            out.family(
                "process_virtual_memory_bytes",
                "Virtual memory size in bytes.",
                Kind::Gauge,
            );
            out.sample("", &[], size * 1024.0);
        }
        if let Some(resident) = kilobytes("VmRSS:") {
            out.family(
                "process_resident_memory_bytes",
                "Resident memory size in bytes.",
                Kind::Gauge,
            );
            out.sample("", &[], resident * 1024.0);
        }
        let boot = fs::read_to_string("/proc/stat").unwrap_or_default();
        let boot = boot
            .lines()
            .find_map(|line| line.strip_prefix("btime "))
            .and_then(|rest| rest.trim().parse::<f64>().ok());
        if let (Some(boot), Some(start)) = (boot, field(19)) {
            out.family(
                "process_start_time_seconds",
                "Start time of the process since unix epoch in seconds.",
                Kind::Gauge,
            );
            out.sample("", &[], boot + start / TICKS_PER_SECOND);
        }
        out.family(
            "vibernetes_metrics_dropped_series_total",
            "Observations dropped because their metric family already had all its series.",
            Kind::Counter,
        );
        out.sample("", &[], dropped_series() as f64);
    }
}
