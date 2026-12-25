//! `/metrics`: the kubelet's own metrics.

use std::any::type_name;
use std::future::Future;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use k8s_openapi::api::core::v1::Pod;
use v8s_metrics::{Counter, CounterVec, Encoder, HistogramVec, Kind, Process};

use super::RuntimeCounts;
use super::summary::{Fs, Summary, float};
use crate::KUBERNETES_VERSION;

type ReadFs = fn(&Fs) -> Option<u64>;

pub(super) const DEFAULT_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
/// Operation names are those of the CRI calls, a fixed set.
const OPERATIONS: usize = 64;

static POD_WORKER_DURATION: HistogramVec<1> = HistogramVec::new(
    "kubelet_pod_worker_duration_seconds",
    "Duration in seconds to sync a single pod. Broken down by operation type: create, update, or sync",
    ["operation_type"],
    8,
    DEFAULT_BUCKETS,
);
static CGROUP_MANAGER_DURATION: HistogramVec<1> = HistogramVec::new(
    "kubelet_cgroup_manager_duration_seconds",
    "Duration in seconds for cgroup manager operations. Broken down by method.",
    ["operation_type"],
    4,
    DEFAULT_BUCKETS,
);
static PLEG_RELIST_DURATION: HistogramVec<0> = HistogramVec::new(
    "kubelet_pleg_relist_duration_seconds",
    "Duration in seconds for relisting pods in PLEG.",
    [],
    1,
    DEFAULT_BUCKETS,
);
static PLEG_RELIST_INTERVAL: HistogramVec<0> = HistogramVec::new(
    "kubelet_pleg_relist_interval_seconds",
    "Interval in seconds between relisting in PLEG.",
    [],
    1,
    DEFAULT_BUCKETS,
);
static RUNTIME_OPERATIONS: CounterVec<1> = CounterVec::new(
    "kubelet_runtime_operations_total",
    "Cumulative number of runtime operations by operation type.",
    ["operation_type"],
    OPERATIONS,
    (),
);
static VOLUME_REQUESTED_RESIZES: CounterVec<2> = CounterVec::new(
    "kubelet_volume_requested_resizes_total",
    "Number of requested resizes for volumes. Counts resize requests by medium and operation.",
    ["medium", "operation"],
    8,
    (),
);
static POD_INFEASIBLE_RESIZES: CounterVec<3> = CounterVec::new(
    "kubelet_pod_infeasible_resizes_total",
    "Number of infeasible resizes for pods. Labels 'container_resources' and 'pod_resources' report whether the resize changes container-level and pod-level spec resources, respectively.",
    ["reason_detail", "container_resources", "pod_resources"],
    32,
    (),
);
static RUNTIME_OPERATIONS_ERRORS: CounterVec<1> = CounterVec::new(
    "kubelet_runtime_operations_errors_total",
    "Cumulative number of runtime operation errors by operation type.",
    ["operation_type"],
    OPERATIONS,
    (),
);
static RUNTIME_OPERATIONS_DURATION: HistogramVec<1> = HistogramVec::new(
    "kubelet_runtime_operations_duration_seconds",
    "Duration in seconds of runtime operations. Broken down by operation type.",
    ["operation_type"],
    OPERATIONS,
    &RUNTIME_BUCKETS,
);

const RUNTIME_BUCKETS: [f64; 14] = exponential(0.005, 2.5);

const fn exponential<const N: usize>(start: f64, factor: f64) -> [f64; N] {
    let mut bounds = [0.0; N];
    let mut bound = start;
    let mut index = 0;
    while index < N {
        bounds[index] = bound;
        bound *= factor;
        index += 1;
    }
    bounds
}

static LAST_RELIST: Mutex<Option<Instant>> = Mutex::new(None);

/// `RunPodSandboxRequest` as `run_podsandbox`: the kubelet's name for the call a CRI
/// request message belongs to.
fn operation<M>() -> String {
    let message = type_name::<M>().rsplit("::").next().unwrap_or_default();
    let message = message.strip_suffix("Request").unwrap_or(message);
    let mut name = String::with_capacity(message.len() + 4);
    for c in message.chars() {
        if c.is_ascii_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.push(c.to_ascii_lowercase());
    }
    name.replace("pod_sandbox", "podsandbox")
}

/// Measures one CRI call whose request message is `M`; the outer error is the local
/// deadline, the inner one the runtime's answer.
pub(crate) async fn runtime_operation<M, T, E, D>(
    call: impl Future<Output = Result<Result<T, E>, D>>,
) -> Result<Result<T, E>, D> {
    let operation = operation::<M>();
    let labels = [&*operation];
    let started = Instant::now();
    let result = call.await;
    RUNTIME_OPERATIONS.with(&labels).inc();
    RUNTIME_OPERATIONS_DURATION
        .with(&labels)
        .observe(started.elapsed().as_secs_f64());
    if !matches!(result, Ok(Ok(_))) {
        RUNTIME_OPERATIONS_ERRORS.with(&labels).inc();
    }
    result
}

/// Measures one comparison of the pods with what the runtime lists.
pub(crate) async fn relist<T>(relist: impl Future<Output = T>) -> T {
    let started = Instant::now();
    let last = LAST_RELIST
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .replace(started);
    if let Some(last) = last {
        PLEG_RELIST_INTERVAL
            .get()
            .observe(started.duration_since(last).as_secs_f64());
    }
    let result = relist.await;
    PLEG_RELIST_DURATION
        .get()
        .observe(started.elapsed().as_secs_f64());
    result
}

/// Measures one pass of a pod's worker. `operation` is what called for it: `create`,
/// `update`, `sync`, `kill` or `terminated`.
pub(crate) async fn pod_worker<T>(operation: &str, sync: impl Future<Output = T>) -> T {
    let started = Instant::now();
    let result = sync.await;
    POD_WORKER_DURATION
        .with(&[operation])
        .observe(started.elapsed().as_secs_f64());
    result
}

/// Measures a change of a pod's cgroup: `create`, `update` or `destroy`.
pub(crate) async fn cgroup_operation<T>(operation: &str, change: impl Future<Output = T>) -> T {
    let started = Instant::now();
    let result = change.await;
    CGROUP_MANAGER_DURATION
        .with(&[operation])
        .observe(started.elapsed().as_secs_f64());
    result
}

/// Counts a change asked of a volume's size.
pub(crate) fn volume_resize_requested(medium: &str, operation: &str) {
    VOLUME_REQUESTED_RESIZES.with(&[medium, operation]).inc();
}

/// The resizes the node can never carry out, by why and by whose resources they change.
pub(crate) fn infeasible_resizes(detail: &str, containers: bool, whole_pod: bool) -> Counter {
    let text = |changed| if changed { "true" } else { "false" };
    POD_INFEASIBLE_RESIZES.with(&[detail, text(containers), text(whole_pod)])
}

pub(super) fn write(node_name: &str, counts: Option<RuntimeCounts>, out: &mut Encoder) {
    out.family(
        "kubelet_node_name",
        "The node's name. The count is always 1.",
        Kind::Gauge,
    );
    out.sample(&[("node", node_name)], 1.0);
    if let Some(counts) = counts {
        out.family(
            "kubelet_running_pods",
            "Number of pods that have a running pod sandbox",
            Kind::Gauge,
        );
        out.sample(&[], counts.running_pods as f64);
        out.family(
            "kubelet_running_containers",
            "Number of containers currently running",
            Kind::Gauge,
        );
        for (state, count) in [
            ("created", counts.created),
            ("exited", counts.exited),
            ("running", counts.running),
            ("unknown", counts.unknown),
        ] {
            out.sample(&[("container_state", state)], count as f64);
        }
    }
    out.collect(&POD_WORKER_DURATION);
    super::pods::write(out);
    super::volumes::write(out);
    super::certificates::write(out);
    out.collect(&CGROUP_MANAGER_DURATION);
    out.collect(&PLEG_RELIST_DURATION);
    out.collect(&PLEG_RELIST_INTERVAL);
    out.collect(&RUNTIME_OPERATIONS);
    out.collect(&VOLUME_REQUESTED_RESIZES);
    out.collect(&POD_INFEASIBLE_RESIZES);
    out.collect(&RUNTIME_OPERATIONS_ERRORS);
    out.collect(&RUNTIME_OPERATIONS_DURATION);
    crate::supervision::collect(out);
    crate::resource_managers::collect_metrics(out);
    crate::devices::collect_metrics(out);
    crate::pod_resources::collect_metrics(out);
    crate::pods_api::collect_metrics(out);
    crate::volume::collect_metrics(out);
    let minor = KUBERNETES_VERSION.split('.').nth(1).unwrap_or_default();
    let platform = if cfg!(target_arch = "aarch64") {
        "linux/arm64"
    } else {
        "linux/amd64"
    };
    out.family(
        "kubernetes_build_info",
        "A metric with a constant '1' value labeled by major, minor, git version, git commit, git tree state, build date, Go version, and compiler from which Kubernetes was built, and platform on which it is running.",
        Kind::Gauge,
    );
    out.sample(
        &[
            ("build_date", ""),
            ("compiler", "rustc"),
            ("git_commit", ""),
            ("git_tree_state", "clean"),
            ("git_version", KUBERNETES_VERSION),
            ("go_version", ""),
            ("major", "1"),
            ("minor", minor),
            ("platform", platform),
        ],
        1.0,
    );
    out.collect(&Process);
}

/// The volumes of persistent volume claims, by claim. A claim mounted by several pods
/// is reported once.
pub(super) fn write_volumes(summary: &Summary, pods: &[Pod], out: &mut Encoder) {
    let mut claims: Vec<(&str, &str, &Fs)> = Vec::new();
    for stats in &summary.pods {
        let namespace = &*stats.pod_ref.namespace;
        let pod = pods.iter().find(|pod| {
            pod.metadata.namespace.as_deref() == Some(namespace)
                && pod.metadata.name.as_deref() == Some(&*stats.pod_ref.name)
        });
        for volume in &stats.volumes {
            let claim = volume.pvc.as_ref().map(|pvc| &*pvc.name).or_else(|| {
                let volumes = pod?.spec.as_ref()?.volumes.as_ref()?;
                let source = volumes.iter().find(|v| v.name == volume.name)?;
                Some(&*source.persistent_volume_claim.as_ref()?.claim_name)
            });
            if let Some(claim) = claim
                && !claims
                    .iter()
                    .any(|(ns, name, _)| *ns == namespace && *name == claim)
            {
                claims.push((namespace, claim, &volume.fs));
            }
        }
    }
    claims.sort_unstable_by_key(|(namespace, claim, _)| (*namespace, *claim));
    let families: [(&str, &str, ReadFs); 6] = [
        (
            "kubelet_volume_stats_available_bytes",
            "Number of available bytes in the volume",
            |fs| fs.available_bytes,
        ),
        (
            "kubelet_volume_stats_capacity_bytes",
            "Capacity in bytes of the volume",
            |fs| fs.capacity_bytes,
        ),
        (
            "kubelet_volume_stats_inodes",
            "Maximum number of inodes in the volume",
            |fs| fs.inodes,
        ),
        (
            "kubelet_volume_stats_inodes_free",
            "Number of free inodes in the volume",
            |fs| fs.inodes_free,
        ),
        (
            "kubelet_volume_stats_inodes_used",
            "Number of used inodes in the volume",
            |fs| fs.inodes_used,
        ),
        (
            "kubelet_volume_stats_used_bytes",
            "Number of used bytes in the volume",
            |fs| fs.used_bytes,
        ),
    ];
    for (name, help, value) in families {
        if !claims.iter().any(|(_, _, fs)| value(fs).is_some()) {
            continue;
        }
        out.family(name, help, Kind::Gauge);
        for (namespace, claim, fs) in &claims {
            if let Some(value) = value(fs) {
                out.sample(
                    &[("namespace", *namespace), ("persistentvolumeclaim", *claim)],
                    float(value),
                );
            }
        }
    }
}
