//! The kubelet's metric families for the CPU, memory and topology managers, with the
//! names, labels and meanings upstream gives them.

use v8s_metrics::{CounterVec, Encoder, GaugeVec, HistogramVec};

pub(super) const SCOPE_CONTAINER: &str = "container";
pub(super) const SCOPE_POD: &str = "pod";
pub(super) const BOUNDARY_PHYSICAL_CPU: &str = "physical_cpu";
pub(super) const BOUNDARY_NUMA_NODE: &str = "numa_node";
pub(super) const BOUNDARY_UNCORE_CACHE: &str = "uncore_cache";

pub(super) static CPU_PINNING_REQUESTS: CounterVec<0> = CounterVec::new(
    "kubelet_cpu_manager_pinning_requests_total",
    "The number of cpu core allocations which required pinning.",
    [],
    1,
    (),
);
pub(super) static CPU_PINNING_ERRORS: CounterVec<0> = CounterVec::new(
    "kubelet_cpu_manager_pinning_errors_total",
    "The number of cpu core allocations which required pinning failed.",
    [],
    1,
    (),
);
pub(super) static CPU_SHARED_POOL_MILLICORES: GaugeVec<0> = GaugeVec::new(
    "kubelet_cpu_manager_shared_pool_size_millicores",
    "The size of the shared CPU pool for non-guaranteed QoS pods, in millicores.",
    [],
    1,
    (),
);
pub(super) static CPU_EXCLUSIVE_COUNT: GaugeVec<0> = GaugeVec::new(
    "kubelet_cpu_manager_exclusive_cpu_allocation_count",
    "The total number of CPUs exclusively allocated to containers running on this node",
    [],
    1,
    (),
);
pub(super) static CPU_PER_NUMA: GaugeVec<1> = GaugeVec::new(
    "kubelet_cpu_manager_allocation_per_numa",
    "Number of CPUs allocated per NUMA node",
    [BOUNDARY_NUMA_NODE],
    64,
    (),
);
pub(super) static ALIGNED: CounterVec<2> = CounterVec::new(
    "kubelet_container_aligned_compute_resources_count",
    "Cumulative number of aligned compute resources allocated to containers by alignment type.",
    ["scope", "boundary"],
    8,
    (),
);
pub(super) static ALIGNMENT_FAILURES: CounterVec<2> = CounterVec::new(
    "kubelet_container_aligned_compute_resources_failure_count",
    "Cumulative number of failures to allocate aligned compute resources to containers by alignment type.",
    ["scope", "boundary"],
    8,
    (),
);
pub(super) static MEMORY_PINNING_REQUESTS: CounterVec<0> = CounterVec::new(
    "kubelet_memory_manager_pinning_requests_total",
    "The number of memory pages allocations which required pinning.",
    [],
    1,
    (),
);
pub(super) static MEMORY_PINNING_ERRORS: CounterVec<0> = CounterVec::new(
    "kubelet_memory_manager_pinning_errors_total",
    "The number of memory pages allocations which required pinning that failed.",
    [],
    1,
    (),
);
pub(super) static TOPOLOGY_ADMISSION_REQUESTS: CounterVec<0> = CounterVec::new(
    "kubelet_topology_manager_admission_requests_total",
    "The number of admission requests where resources have to be aligned.",
    [],
    1,
    (),
);
pub(super) static TOPOLOGY_ADMISSION_ERRORS: CounterVec<0> = CounterVec::new(
    "kubelet_topology_manager_admission_errors_total",
    "The number of admission request failures where resources could not be aligned.",
    [],
    1,
    (),
);
pub(super) static TOPOLOGY_ADMISSION_DURATION: HistogramVec<0> = HistogramVec::new(
    "kubelet_topology_manager_admission_duration_ms",
    "Duration in milliseconds to serve a pod admission request.",
    [],
    1,
    &[
        0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 3.2, 6.4, 12.8, 25.6, 51.2, 102.4, 204.8, 409.6, 819.2,
    ],
);

/// Has the series upstream writes from the start exist before the first allocation.
pub(super) fn start() {
    for scope in [SCOPE_CONTAINER, SCOPE_POD] {
        ALIGNED.with(&[scope, BOUNDARY_NUMA_NODE]).add(0);
        ALIGNMENT_FAILURES.with(&[scope, BOUNDARY_NUMA_NODE]).add(0);
    }
    ALIGNMENT_FAILURES
        .with(&[SCOPE_CONTAINER, BOUNDARY_PHYSICAL_CPU])
        .add(0);
    ALIGNED
        .with(&[SCOPE_CONTAINER, BOUNDARY_PHYSICAL_CPU])
        .add(0);
    ALIGNED
        .with(&[SCOPE_CONTAINER, BOUNDARY_UNCORE_CACHE])
        .add(0);
}

/// Writes the managers' families.
pub(crate) fn collect(out: &mut Encoder) {
    out.collect(&CPU_PINNING_REQUESTS);
    out.collect(&CPU_PINNING_ERRORS);
    out.collect(&CPU_SHARED_POOL_MILLICORES);
    out.collect(&CPU_EXCLUSIVE_COUNT);
    out.collect(&CPU_PER_NUMA);
    out.collect(&ALIGNED);
    out.collect(&ALIGNMENT_FAILURES);
    out.collect(&MEMORY_PINNING_REQUESTS);
    out.collect(&MEMORY_PINNING_ERRORS);
    out.collect(&TOPOLOGY_ADMISSION_REQUESTS);
    out.collect(&TOPOLOGY_ADMISSION_ERRORS);
    out.collect(&TOPOLOGY_ADMISSION_DURATION);
}
