//! The `endpoint_slice_mirroring_controller_*` metrics, under the upstream names.

use std::time::Duration;

use v8s_metrics::{CounterVec, GaugeVec, Group, HistogramVec};

use crate::endpointslice::metrics::{ENDPOINT_COUNTS, Families, number};

static ENDPOINTS_ADDED: HistogramVec<0> = HistogramVec::new(
    "endpoint_slice_mirroring_controller_endpoints_added_per_sync",
    "Number of endpoints added on each Endpoints sync",
    [],
    1,
    ENDPOINT_COUNTS,
);
static ENDPOINTS_UPDATED: HistogramVec<0> = HistogramVec::new(
    "endpoint_slice_mirroring_controller_endpoints_updated_per_sync",
    "Number of endpoints updated on each Endpoints sync",
    [],
    1,
    ENDPOINT_COUNTS,
);
static ENDPOINTS_REMOVED: HistogramVec<0> = HistogramVec::new(
    "endpoint_slice_mirroring_controller_endpoints_removed_per_sync",
    "Number of endpoints removed on each Endpoints sync",
    [],
    1,
    ENDPOINT_COUNTS,
);
static ADDRESSES_SKIPPED: HistogramVec<0> = HistogramVec::new(
    "endpoint_slice_mirroring_controller_addresses_skipped_per_sync",
    "Number of addresses skipped on each Endpoints sync due to being invalid or exceeding MaxEndpointsPerSubset",
    [],
    1,
    ENDPOINT_COUNTS,
);
static SYNC_DURATION: HistogramVec<0> = HistogramVec::new(
    "endpoint_slice_mirroring_controller_endpoints_sync_duration",
    "Duration of syncEndpoints() in seconds",
    [],
    1,
    &[
        0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
        8.192, 16.384,
    ],
);
static ENDPOINTS_DESIRED: GaugeVec<0> = GaugeVec::new(
    "endpoint_slice_mirroring_controller_endpoints_desired",
    "Number of endpoints desired",
    [],
    1,
    (),
);
static SLICES: GaugeVec<0> = GaugeVec::new(
    "endpoint_slice_mirroring_controller_num_endpoint_slices",
    "Number of EndpointSlices",
    [],
    1,
    (),
);
static DESIRED_SLICES: GaugeVec<0> = GaugeVec::new(
    "endpoint_slice_mirroring_controller_desired_endpoint_slices",
    "Number of EndpointSlices that would exist with perfect endpoint allocation",
    [],
    1,
    (),
);
static CHANGES: CounterVec<1> = CounterVec::new(
    "endpoint_slice_mirroring_controller_changes",
    "Number of EndpointSlice changes",
    ["operation"],
    3,
    (),
);

pub(super) static FAMILIES: Families = Families {
    added: &ENDPOINTS_ADDED,
    removed: &ENDPOINTS_REMOVED,
    endpoints: &ENDPOINTS_DESIRED,
    slices: &SLICES,
    desired_slices: &DESIRED_SLICES,
};

pub static METRICS: Group = Group(&[
    &ENDPOINTS_ADDED,
    &ENDPOINTS_UPDATED,
    &ENDPOINTS_REMOVED,
    &ADDRESSES_SKIPPED,
    &SYNC_DURATION,
    &ENDPOINTS_DESIRED,
    &SLICES,
    &DESIRED_SLICES,
    &CHANGES,
]);

/// What a sync planned beyond [`FAMILIES`].
pub(super) fn planned(updated: usize, skipped: usize) {
    ENDPOINTS_UPDATED.get().observe(number(updated));
    ADDRESSES_SKIPPED.get().observe(number(skipped));
}

/// A slice was written; `operation` is `create`, `update` or `delete`.
pub(super) fn wrote(operation: &str) {
    CHANGES.with(&[operation]).inc();
}

pub(super) fn synced(took: Duration) {
    SYNC_DURATION.get().observe(took.as_secs_f64());
}
