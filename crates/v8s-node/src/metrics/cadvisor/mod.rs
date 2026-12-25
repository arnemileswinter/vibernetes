//! `/metrics/cadvisor`: usage per cgroup under cAdvisor's metric names and labels, as the
//! upstream kubelet serves it on cgroup v2. The machine is the series with `id="/"`, a
//! pod the series without a container, and its sandbox carries the network.

mod machine;
mod scan;
#[cfg(test)]
pub(super) mod tests;

use k8s_openapi::api::core::v1::Pod;
use v8s_metrics::{Encoder, Format, Kind};

pub use self::scan::Cgroups;
pub(crate) use self::scan::Scanner;
use self::scan::{Mounted, Row};
use super::summary::{float, seconds};
use crate::pod::resources::pod_cgroup_path;
use crate::stats::cgroup::{CpuTime, DeviceIo, IoCost, Memory, Pressure};
use crate::stats::host::Interface;

const OPEN_METRICS_END: &str = "# EOF\n";

type Labels<'a> = Vec<(&'static str, &'a str)>;
/// Name and help of a family, and what it says of a cgroup, a device or an interface.
type Family<F> = (&'static str, &'static str, Kind, F);

/// The document, one family after the other, so that only its text is ever held whole.
/// Families without a sample are left out.
struct Document {
    format: Format,
    text: String,
}

impl Document {
    fn family(&mut self, name: &str, help: &str, kind: Kind, samples: impl FnOnce(&mut Encoder)) {
        let mut out = Encoder::new(self.format);
        out.family(name, help, kind);
        samples(&mut out);
        let text = out.finish();
        let text = text.strip_suffix(OPEN_METRICS_END).unwrap_or(&text);
        if text.lines().any(|line| !line.starts_with('#')) {
            self.text.push_str(text);
        }
    }

    fn finish(mut self) -> String {
        if self.format == Format::OpenMetrics {
            self.text.push_str(OPEN_METRICS_END);
        }
        self.text
    }
}

/// `row`'s labels and `more`, by name.
fn labels<'a>(row: &'a Row, more: &[(&'static str, &'a str)]) -> Labels<'a> {
    let owner = &row.owner;
    let mut labels = vec![
        ("container", &*owner.container),
        ("id", &*row.id),
        ("image", &*owner.image),
        ("name", &*owner.id),
        ("namespace", &*owner.namespace),
        ("pod", &*owner.pod),
    ];
    labels.extend_from_slice(more);
    labels.sort_unstable_by_key(|(name, _)| *name);
    labels
}

/// The image of a container as the pod's status names it; the runtime knows only the
/// digest the agent asked for.
fn image<'a>(pod: &'a Pod, container: &str) -> Option<&'a str> {
    let statuses = pod.status.iter().flat_map(|status| {
        [
            &status.init_container_statuses,
            &status.container_statuses,
            &status.ephemeral_container_statuses,
        ]
        .into_iter()
        .flatten()
        .flatten()
        .map(|status| (&*status.name, &*status.image))
    });
    let spec = pod.spec.iter().flat_map(|spec| {
        let init = spec.init_containers.iter().flatten();
        init.chain(&spec.containers)
            .map(|c| (&*c.name, c.image.as_deref().unwrap_or_default()))
    });
    statuses
        .chain(spec)
        .find(|(name, image)| *name == container && !image.is_empty())
        .map(|(_, image)| image)
}

/// Puts the names on the cgroups that only the pods of the node explain.
fn name_pods(rows: &mut [Row], pods: &[Pod]) {
    for pod in pods {
        let namespace = pod.metadata.namespace.as_deref().unwrap_or_default();
        let name = pod.metadata.name.as_deref().unwrap_or_default();
        let id = format!("/{}", pod_cgroup_path(pod).display());
        for row in &mut *rows {
            let owner = &mut row.owner;
            if row.id == id {
                namespace.clone_into(&mut owner.namespace);
                name.clone_into(&mut owner.pod);
            } else if !owner.container.is_empty()
                && owner.pod == name
                && owner.namespace == namespace
                && let Some(image) = image(pod, &owner.container)
            {
                image.clone_into(&mut owner.image);
            }
        }
    }
}

fn micros(value: u64) -> f64 {
    value as f64 / 1e6
}

fn millis(value: u64) -> f64 {
    value as f64 / 1e3
}

type OfCgroup = fn(&Row) -> Option<f64>;
type OfCpu = fn(&CpuTime) -> f64;
type OfMemory = fn(&Memory) -> f64;
type OfPressure = fn(&Row) -> Option<Pressure>;
type OfDevice = fn(&DeviceIo) -> f64;
type OfFilesystem = fn(&Mounted) -> Option<f64>;
type OfInterface = fn(&Interface) -> u64;

/// Facts about a cgroup, without a time of their own.
const SPEC: [Family<OfCgroup>; 8] = [
    (
        "container_creation_time_seconds",
        "Container creation time since unix epoch in seconds.",
        Kind::Gauge,
        |r| Some(r.created as f64),
    ),
    (
        "container_start_time_seconds",
        "Start time of the container since unix epoch in seconds.",
        Kind::Gauge,
        |r| Some(r.started as f64),
    ),
    (
        "container_spec_cpu_period",
        "CPU period of the container.",
        Kind::Gauge,
        |r| Some(float(r.cpu_spec.period)),
    ),
    (
        "container_spec_cpu_quota",
        "CPU quota of the container.",
        Kind::Gauge,
        |r| r.cpu_spec.quota.map(float),
    ),
    (
        "container_spec_cpu_shares",
        "CPU share of the container.",
        Kind::Gauge,
        |r| Some(float(r.cpu_spec.shares)),
    ),
    (
        "container_spec_memory_limit_bytes",
        "Memory limit for the container.",
        Kind::Gauge,
        |r| Some(float(r.memory?.limit.unwrap_or(0))),
    ),
    (
        "container_spec_memory_swap_limit_bytes",
        "Memory swap limit for the container.",
        Kind::Gauge,
        |r| Some(float(r.memory?.swap_limit.unwrap_or(0))),
    ),
    (
        "container_spec_memory_reservation_limit_bytes",
        "Memory reservation limit for the container.",
        Kind::Gauge,
        |r| Some(float(r.memory?.guaranteed)),
    ),
];

const CPU: [Family<OfCpu>; 2] = [
    (
        "container_cpu_user_seconds_total",
        "Cumulative user cpu time consumed in seconds.",
        Kind::Counter,
        |c| seconds(c.user_nanos),
    ),
    (
        "container_cpu_system_seconds_total",
        "Cumulative system cpu time consumed in seconds.",
        Kind::Counter,
        |c| seconds(c.system_nanos),
    ),
];

/// Only of cgroups with a quota.
const QUOTA: [Family<OfCpu>; 5] = [
    (
        "container_cpu_cfs_periods_total",
        "Number of elapsed enforcement period intervals.",
        Kind::Counter,
        |c| float(c.periods),
    ),
    (
        "container_cpu_cfs_throttled_periods_total",
        "Number of throttled period intervals.",
        Kind::Counter,
        |c| float(c.throttled_periods),
    ),
    (
        "container_cpu_cfs_throttled_seconds_total",
        "Total time duration the container has been throttled.",
        Kind::Counter,
        |c| seconds(c.throttled_nanos),
    ),
    (
        "container_cpu_cfs_burst_periods_total",
        "Number of periods when burst occurs.",
        Kind::Counter,
        |c| float(c.burst_periods),
    ),
    (
        "container_cpu_cfs_burst_seconds_total",
        "Total time duration the container has been bursted.",
        Kind::Counter,
        |c| seconds(c.burst_nanos),
    ),
];

const MEMORY: [Family<OfMemory>; 19] = [
    (
        "container_memory_cache",
        "Number of bytes of page cache memory.",
        Kind::Gauge,
        |m| float(m.file),
    ),
    (
        "container_memory_rss",
        "Size of RSS in bytes.",
        Kind::Gauge,
        |m| float(m.anon),
    ),
    (
        "container_memory_kernel_usage",
        "Size of kernel memory allocated in bytes.",
        Kind::Gauge,
        |m| float(m.kernel),
    ),
    (
        "container_memory_mapped_file",
        "Size of memory mapped files in bytes.",
        Kind::Gauge,
        |m| float(m.mapped),
    ),
    (
        "container_memory_swap",
        "Container swap usage in bytes.",
        Kind::Gauge,
        |m| float(m.swap.unwrap_or(0)),
    ),
    (
        "container_memory_failcnt",
        "Number of memory usage hits limits",
        Kind::Counter,
        |m| float(m.max_events),
    ),
    (
        "container_memory_usage_bytes",
        "Current memory usage in bytes, including all memory regardless of when it was accessed",
        Kind::Gauge,
        |m| float(m.usage),
    ),
    (
        "container_memory_max_usage_bytes",
        "Maximum memory usage recorded in bytes",
        Kind::Gauge,
        |m| float(m.peak.unwrap_or(0)),
    ),
    (
        "container_memory_working_set_bytes",
        "Current working set in bytes.",
        Kind::Gauge,
        |m| float(m.working_set),
    ),
    (
        "container_memory_total_active_file_bytes",
        "Current total active file in bytes.",
        Kind::Gauge,
        |m| float(m.active_file),
    ),
    (
        "container_memory_total_inactive_file_bytes",
        "Current total inactive file in bytes.",
        Kind::Gauge,
        |m| float(m.inactive_file),
    ),
    (
        "container_memory_events_high_total",
        "Cumulative count of memory.high throttle events for the container",
        Kind::Counter,
        |m| float(m.high_events),
    ),
    (
        "container_memory_events_max_total",
        "Cumulative count of memory.max limit hit events for the container",
        Kind::Counter,
        |m| float(m.max_events),
    ),
    (
        "container_memory_file_dirty_bytes",
        "Number of bytes of file cache that has been modified but not yet written back to disk.",
        Kind::Gauge,
        |m| float(m.dirty),
    ),
    (
        "container_memory_file_writeback_bytes",
        "Number of bytes of file cache that is currently being written back to disk.",
        Kind::Gauge,
        |m| float(m.writeback),
    ),
    (
        "container_memory_pgscan_total",
        "Cumulative number of pages scanned by the page reclaim algorithm.",
        Kind::Counter,
        |m| float(m.pages_scanned),
    ),
    (
        "container_memory_pgsteal_total",
        "Cumulative number of pages reclaimed by the page reclaim algorithm.",
        Kind::Counter,
        |m| float(m.pages_reclaimed),
    ),
    (
        "container_memory_workingset_refault_file_total",
        "Cumulative number of refaults of previously evicted file pages.",
        Kind::Counter,
        |m| float(m.refaulted_file),
    ),
    (
        "container_memory_workingset_refault_anon_total",
        "Cumulative number of refaults of previously evicted anonymous pages.",
        Kind::Counter,
        |m| float(m.refaulted_anon),
    ),
];

/// Resource, then the family of stalled and that of waiting tasks.
const PRESSURE: [(&str, &str, OfPressure); 3] = [
    ("cpu", "CPU", |r| r.cpu_pressure),
    ("memory", "memory", |r| r.memory_pressure),
    ("io", "IO", |r| r.io_pressure),
];

const STATE: [Family<OfCgroup>; 8] = [
    (
        "container_processes",
        "Number of processes running inside the container.",
        Kind::Gauge,
        |r| r.processes.map(float),
    ),
    (
        "container_file_descriptors",
        "Number of open file descriptors for the container.",
        Kind::Gauge,
        |r| r.descriptors.map(float),
    ),
    (
        "container_sockets",
        "Number of open sockets for the container.",
        Kind::Gauge,
        |r| r.sockets.map(float),
    ),
    (
        "container_threads_max",
        "Maximum number of threads allowed inside the container, infinity if value is zero",
        Kind::Gauge,
        |r| Some(float(r.threads_max)),
    ),
    (
        "container_threads",
        "Number of threads running inside the container",
        Kind::Gauge,
        |r| r.threads.map(float),
    ),
    (
        "container_oom_events_total",
        "Count of out of memory events observed for the container",
        Kind::Counter,
        |r| Some(float(r.oom_kills)),
    ),
    (
        "container_last_seen",
        "Last time a container was seen by the exporter",
        Kind::Gauge,
        |r| Some((r.time_ms / 1000) as f64),
    ),
    // No container of the kubelet has a health check of the runtime's.
    (
        "container_health_state",
        "The result of the container's health check",
        Kind::Gauge,
        |_| Some(-1.0),
    ),
];

const FILESYSTEMS: [Family<OfFilesystem>; 5] = [
    (
        "container_fs_inodes_free",
        "Number of available Inodes",
        Kind::Gauge,
        |m| Some(float(m.fs.inodes_free)),
    ),
    (
        "container_fs_inodes_total",
        "Number of Inodes",
        Kind::Gauge,
        |m| Some(float(m.fs.inodes)),
    ),
    (
        "container_fs_limit_bytes",
        "Number of bytes that can be consumed by the container on this filesystem.",
        Kind::Gauge,
        |m| Some(float(m.fs.capacity_bytes)),
    ),
    (
        "container_fs_usage_bytes",
        "Number of bytes that are consumed by the container on this filesystem.",
        Kind::Gauge,
        |m| Some(float(m.fs.capacity_bytes.saturating_sub(m.fs.free_bytes))),
    ),
    (
        "container_fs_io_time_weighted_seconds_total",
        "Cumulative weighted I/O time in seconds",
        Kind::Counter,
        |m| Some(millis(m.disk.as_ref()?.weighted_millis)),
    ),
];

/// What cgroups count per device, and what the machine's row counts per filesystem
/// besides.
const IO: [Family<(Option<OfDevice>, OfFilesystem)>; 12] = [
    (
        "container_fs_reads_bytes_total",
        "Cumulative count of bytes read",
        Kind::Counter,
        (Some(|d| float(d.read_bytes)), |_| None),
    ),
    (
        "container_fs_reads_total",
        "Cumulative count of reads completed",
        Kind::Counter,
        (Some(|d| float(d.reads)), |m| {
            Some(float(m.disk.as_ref()?.reads))
        }),
    ),
    (
        "container_fs_sector_reads_total",
        "Cumulative count of sector reads completed",
        Kind::Counter,
        (None, |m| Some(float(m.disk.as_ref()?.sectors_read))),
    ),
    (
        "container_fs_reads_merged_total",
        "Cumulative count of reads merged",
        Kind::Counter,
        (None, |m| Some(float(m.disk.as_ref()?.reads_merged))),
    ),
    (
        "container_fs_read_seconds_total",
        "Cumulative count of seconds spent reading",
        Kind::Counter,
        (None, |m| Some(millis(m.disk.as_ref()?.read_millis))),
    ),
    (
        "container_fs_writes_bytes_total",
        "Cumulative count of bytes written",
        Kind::Counter,
        (Some(|d| float(d.written_bytes)), |_| None),
    ),
    (
        "container_fs_writes_total",
        "Cumulative count of writes completed",
        Kind::Counter,
        (Some(|d| float(d.writes)), |m| {
            Some(float(m.disk.as_ref()?.writes))
        }),
    ),
    (
        "container_fs_sector_writes_total",
        "Cumulative count of sector writes completed",
        Kind::Counter,
        (None, |m| Some(float(m.disk.as_ref()?.sectors_written))),
    ),
    (
        "container_fs_writes_merged_total",
        "Cumulative count of writes merged",
        Kind::Counter,
        (None, |m| Some(float(m.disk.as_ref()?.writes_merged))),
    ),
    (
        "container_fs_write_seconds_total",
        "Cumulative count of seconds spent writing",
        Kind::Counter,
        (None, |m| Some(millis(m.disk.as_ref()?.write_millis))),
    ),
    (
        "container_fs_io_current",
        "Number of I/Os currently in progress",
        Kind::Gauge,
        (None, |m| Some(float(m.disk.as_ref()?.in_progress))),
    ),
    (
        "container_fs_io_time_seconds_total",
        "Cumulative count of seconds spent doing I/Os",
        Kind::Counter,
        (None, |m| Some(millis(m.disk.as_ref()?.busy_millis))),
    ),
];

/// Name and help of a metric, and what reads its value.
type IoCostMetric = (&'static str, &'static str, fn(&IoCost) -> u64);
type ModuleMetric = (&'static str, &'static str, fn((u64, u64)) -> u64);

const IO_COST: [IoCostMetric; 4] = [
    (
        "container_fs_io_cost_usage_seconds_total",
        "Cumulative IOCost usage in seconds",
        |c| c.usage,
    ),
    (
        "container_fs_io_cost_wait_seconds_total",
        "Cumulative IOCost wait in seconds",
        |c| c.wait,
    ),
    (
        "container_fs_io_cost_indebt_seconds_total",
        "Cumulative IOCost debt in seconds",
        |c| c.indebt,
    ),
    (
        "container_fs_io_cost_indelay_seconds_total",
        "Cumulative IOCost delay in seconds",
        |c| c.indelay,
    ),
];

const NETWORK: [(&str, &str, OfInterface); 8] = [
    (
        "container_network_receive_bytes_total",
        "Cumulative count of bytes received",
        |i| i.received[0],
    ),
    (
        "container_network_receive_packets_total",
        "Cumulative count of packets received",
        |i| i.received[1],
    ),
    (
        "container_network_receive_packets_dropped_total",
        "Cumulative count of packets dropped while receiving",
        |i| i.received[3],
    ),
    (
        "container_network_receive_errors_total",
        "Cumulative count of errors encountered while receiving",
        |i| i.received[2],
    ),
    (
        "container_network_transmit_bytes_total",
        "Cumulative count of bytes transmitted",
        |i| i.transmitted[0],
    ),
    (
        "container_network_transmit_packets_total",
        "Cumulative count of packets transmitted",
        |i| i.transmitted[1],
    ),
    (
        "container_network_transmit_packets_dropped_total",
        "Cumulative count of packets dropped while transmitting",
        |i| i.transmitted[3],
    ),
    (
        "container_network_transmit_errors_total",
        "Cumulative count of errors encountered while transmitting",
        |i| i.transmitted[2],
    ),
];

impl Cgroups {
    fn device(&self, io: &DeviceIo) -> String {
        match self.devices.get(&(io.major, io.minor)) {
            Some(name) => format!("/dev/{name}"),
            None => format!("{}:{}", io.major, io.minor),
        }
    }

    fn write_cpu(&self, out: &mut Document) {
        let usage = (
            "container_cpu_usage_seconds_total",
            "Cumulative cpu time consumed in seconds.",
        );
        out.family(usage.0, usage.1, Kind::Counter, |out| {
            for row in &self.rows {
                if let Some(cpu) = row.cpu.filter(|cpu| cpu.usage_nanos > 0) {
                    let labels = labels(row, &[("cpu", "total")]);
                    out.sample_at(&labels, seconds(cpu.usage_nanos), row.time_ms);
                }
            }
        });
        for (families, quota) in [(&CPU[..], false), (&QUOTA[..], true)] {
            for (name, help, kind, value) in families {
                out.family(name, help, *kind, |out| {
                    for row in &self.rows {
                        if let Some(cpu) = &row.cpu
                            && (!quota || row.cpu_spec.quota.is_some())
                        {
                            out.sample_at(&labels(row, &[]), value(cpu), row.time_ms);
                        }
                    }
                });
            }
        }
    }

    fn write_memory(&self, out: &mut Document) {
        for (name, help, kind, value) in MEMORY {
            out.family(name, help, kind, |out| {
                for row in &self.rows {
                    if let Some(memory) = &row.memory {
                        out.sample_at(&labels(row, &[]), value(memory), row.time_ms);
                    }
                }
            });
        }
        let failures = (
            "container_memory_failures_total",
            "Cumulative count of memory allocation failures.",
        );
        out.family(failures.0, failures.1, Kind::Counter, |out| {
            for row in &self.rows {
                let Some(memory) = &row.memory else { continue };
                // The kernel counts the whole hierarchy; the two scopes are one here.
                for scope in ["container", "hierarchy"] {
                    for (kind, count) in [
                        ("pgfault", memory.page_faults),
                        ("pgmajfault", memory.major_page_faults),
                    ] {
                        let labels = labels(row, &[("failure_type", kind), ("scope", scope)]);
                        out.sample_at(&labels, float(count), row.time_ms);
                    }
                }
            }
        });
    }

    fn write_pressure(&self, out: &mut Document) {
        for (resource, title, of) in PRESSURE {
            let stalled = (
                format!("container_pressure_{resource}_stalled_seconds_total"),
                format!(
                    "Total time duration no tasks in the container could make progress due to \
                     {title} congestion."
                ),
                (|p: &Pressure| p.full.total_micros) as fn(&Pressure) -> u64,
            );
            let waiting = (
                format!("container_pressure_{resource}_waiting_seconds_total"),
                format!(
                    "Total time duration tasks in the container have waited due to {title} \
                     congestion."
                ),
                (|p: &Pressure| p.some.total_micros) as fn(&Pressure) -> u64,
            );
            for (name, help, total) in [stalled, waiting] {
                out.family(&name, &help, Kind::Counter, |out| {
                    for row in &self.rows {
                        if let Some(pressure) = of(row) {
                            let stall = micros(total(&pressure));
                            out.sample_at(&labels(row, &[]), stall, row.time_ms);
                        }
                    }
                });
            }
        }
    }

    fn write_io(&self, out: &mut Document) {
        for (name, help, kind, value) in FILESYSTEMS {
            out.family(name, help, kind, |out| {
                for row in &self.rows {
                    for mounted in &row.filesystems {
                        if let Some(value) = value(mounted) {
                            let labels = labels(row, &[("device", &*mounted.device)]);
                            out.sample_at(&labels, value, row.time_ms);
                        }
                    }
                }
            });
        }
        for (name, help, kind, (of_device, of_filesystem)) in IO {
            out.family(name, help, kind, |out| {
                for row in &self.rows {
                    let mut written = Vec::new();
                    if let Some(value) = of_device {
                        for io in &row.io {
                            let device = self.device(io);
                            let labels = labels(row, &[("device", &*device)]);
                            out.sample_at(&labels, value(io), row.time_ms);
                            written.push(device);
                        }
                    }
                    for mounted in &row.filesystems {
                        if let Some(value) = of_filesystem(mounted)
                            && !written.contains(&mounted.device)
                        {
                            let labels = labels(row, &[("device", &*mounted.device)]);
                            out.sample_at(&labels, value, row.time_ms);
                        }
                    }
                }
            });
        }
        for (name, help, value) in IO_COST {
            out.family(name, help, Kind::Counter, |out| {
                for row in &self.rows {
                    for io in &row.io {
                        if let Some(cost) = &io.cost {
                            let device = self.device(io);
                            let labels = labels(row, &[("device", &*device)]);
                            out.sample_at(&labels, micros(value(cost)), row.time_ms);
                        }
                    }
                }
            });
        }
        let usage = (
            "container_blkio_device_usage_total",
            "Blkio Device bytes usage",
        );
        out.family(usage.0, usage.1, Kind::Counter, |out| {
            for row in &self.rows {
                for io in &row.io {
                    let device = self.device(io);
                    let (major, minor) = (io.major.to_string(), io.minor.to_string());
                    for (operation, bytes) in [("Read", io.read_bytes), ("Write", io.written_bytes)]
                    {
                        let more = [
                            ("device", &*device),
                            ("major", &*major),
                            ("minor", &*minor),
                            ("operation", operation),
                        ];
                        out.sample_at(&labels(row, &more), float(bytes), row.time_ms);
                    }
                }
            }
        });
    }

    fn write_network(&self, out: &mut Document) {
        for (name, help, value) in NETWORK {
            out.family(name, help, Kind::Counter, |out| {
                for row in &self.rows {
                    for interface in &row.interfaces {
                        let labels = labels(row, &[("interface", &*interface.name)]);
                        out.sample_at(&labels, float(value(interface)), row.time_ms);
                    }
                }
            });
        }
    }

    fn write_state(&self, out: &mut Document) {
        for (name, help, kind, value) in STATE {
            out.family(name, help, kind, |out| {
                for row in &self.rows {
                    if let Some(value) = value(row) {
                        out.sample_at(&labels(row, &[]), value, row.time_ms);
                    }
                }
            });
        }
        let ulimits = (
            "container_ulimits_soft",
            "Soft ulimit values for the container root process. Unlimited if -1, except \
             priority and nice",
        );
        out.family(ulimits.0, ulimits.1, Kind::Gauge, |out| {
            for row in &self.rows {
                if let Some(limit) = row.open_files_limit {
                    let labels = labels(row, &[("ulimit", "max_open_files")]);
                    out.sample_at(&labels, limit as f64, row.time_ms);
                }
            }
        });
    }

    fn write_machine(&self, out: &mut Document) {
        let machine = &*self.machine;
        let base = [
            ("boot_id", &*machine.boot_id),
            ("machine_id", &*machine.machine_id),
        ];
        let with = |more: Option<(&'static str, &'static str)>| -> Labels<'_> {
            let mut labels: Labels<'_> = base.to_vec();
            labels.extend(more);
            labels.push(("system_uuid", &*machine.system_uuid));
            labels.sort_unstable_by_key(|(name, _)| *name);
            labels
        };
        let single: [(&str, &str, f64); 8] = [
            (
                "machine_cpu_physical_cores",
                "Number of physical CPU cores.",
                machine.physical_cores as f64,
            ),
            (
                "machine_cpu_cores",
                "Number of logical CPU cores.",
                machine.cores.into(),
            ),
            (
                "machine_cpu_sockets",
                "Number of CPU sockets.",
                machine.sockets as f64,
            ),
            // Only mainframes have books and drawers.
            ("machine_cpu_books", "Number of CPU books.", 0.0),
            ("machine_cpu_drawers", "Number of CPU drawers.", 0.0),
            (
                "machine_memory_bytes",
                "Amount of memory installed on the machine.",
                float(machine.memory_bytes),
            ),
            (
                "machine_swap_bytes",
                "Amount of swap memory available on the machine.",
                float(machine.swap_bytes),
            ),
            (
                "machine_nvm_avg_power_budget_watts",
                "NVM power budget.",
                0.0,
            ),
        ];
        for (name, help, value) in single {
            out.family(name, help, Kind::Gauge, |out| {
                out.sample(&with(None), value);
            });
        }
        let capacity = (
            "machine_nvm_capacity",
            "NVM capacity value labeled by NVM mode (memory mode or app direct mode).",
        );
        out.family(capacity.0, capacity.1, Kind::Gauge, |out| {
            for mode in ["app_direct_mode", "memory_mode"] {
                out.sample(&with(Some(("mode", mode))), 0.0);
            }
        });
        if !machine.modules.is_empty() {
            let modules: [ModuleMetric; 2] = [
                (
                    "machine_dimm_count",
                    "Number of RAM DIMM (all types memory modules) value labeled by dimm type.",
                    |(count, _)| count,
                ),
                (
                    "machine_dimm_capacity_bytes",
                    "Total RAM DIMM capacity (all types memory modules) value labeled by dimm type.",
                    |(_, bytes)| bytes,
                ),
            ];
            for (name, help, value) in modules {
                out.family(name, help, Kind::Gauge, |out| {
                    for (kind, module) in &machine.modules {
                        let mut labels = with(None);
                        labels.push(("type", &**kind));
                        out.sample(&labels, float(value(*module)));
                    }
                });
            }
        }
        out.family(
            "machine_scrape_error",
            "1 if there was an error while getting machine metrics, 0 otherwise.",
            Kind::Gauge,
            |out| out.sample(&[], 0.0),
        );
        out.family(
            "cadvisor_version_info",
            "A metric with a constant '1' value labeled by kernel version, OS version, docker \
             version, cadvisor version & cadvisor revision.",
            Kind::Gauge,
            |out| {
                let labels = [
                    ("cadvisorRevision", ""),
                    ("cadvisorVersion", ""),
                    ("dockerVersion", ""),
                    ("kernelVersion", &*machine.kernel),
                    ("osVersion", &*machine.os),
                ];
                out.sample(&labels, 1.0);
            },
        );
    }

    /// The document in `format`. `pods` are the pods of the node.
    pub(super) fn write(mut self, pods: &[Pod], format: Format) -> String {
        name_pods(&mut self.rows, pods);
        let mut out = Document {
            format,
            text: String::new(),
        };
        for (name, help, kind, value) in SPEC {
            out.family(name, help, kind, |out| {
                for row in &self.rows {
                    if let Some(value) = value(row) {
                        out.sample(&labels(row, &[]), value);
                    }
                }
            });
        }
        self.write_cpu(&mut out);
        self.write_memory(&mut out);
        self.write_pressure(&mut out);
        self.write_io(&mut out);
        self.write_network(&mut out);
        self.write_state(&mut out);
        self.write_machine(&mut out);
        out.family(
            "container_scrape_error",
            "1 if there was an error while getting container metrics, 0 otherwise",
            Kind::Gauge,
            |out| out.sample(&[], f64::from(u8::from(self.incomplete))),
        );
        out.finish()
    }
}
