//! The `node_collector_*` metrics, under the upstream names. A zone is named by its
//! [`super::zones::zone_key`].

use tokio::time::Instant;
use v8s_metrics::{CounterVec, GaugeVec, Group, HistogramVec};

const ZONES: usize = 256;

static ZONE_HEALTH: GaugeVec<1> = GaugeVec::new(
    "node_collector_zone_health",
    "Gauge measuring percentage of healthy nodes per zone.",
    ["zone"],
    ZONES,
    (),
);
static ZONE_SIZE: GaugeVec<1> = GaugeVec::new(
    "node_collector_zone_size",
    "Gauge measuring number of registered Nodes per zones.",
    ["zone"],
    ZONES,
    (),
);
static UNHEALTHY_NODES: GaugeVec<1> = GaugeVec::new(
    "node_collector_unhealthy_nodes_in_zone",
    "Gauge measuring number of not Ready Nodes per zones.",
    ["zone"],
    ZONES,
    (),
);
static EVICTIONS: CounterVec<1> = CounterVec::new(
    "node_collector_evictions_total",
    "Number of Node evictions that happened since current instance of NodeController started.",
    ["zone"],
    ZONES,
    (),
);
static NODE_HEALTH_DURATION: HistogramVec<0> = HistogramVec::new(
    "node_collector_update_node_health_duration_seconds",
    "Duration in seconds for NodeController to update the health of a single node.",
    [],
    1,
    &[0.001, 0.004, 0.016, 0.064, 0.256, 1.024, 4.096, 16.384],
);
static ALL_NODES_HEALTH_DURATION: HistogramVec<0> = HistogramVec::new(
    "node_collector_update_all_nodes_health_duration_seconds",
    "Duration in seconds for NodeController to update the health of all nodes.",
    [],
    1,
    &[0.01, 0.04, 0.16, 0.64, 2.56, 10.24, 40.96, 163.84],
);

pub static METRICS: Group = Group(&[
    &ZONE_HEALTH,
    &ZONE_SIZE,
    &UNHEALTHY_NODES,
    &EVICTIONS,
    &NODE_HEALTH_DURATION,
    &ALL_NODES_HEALTH_DURATION,
]);

/// Shows the counter of a zone before anything is evicted from it.
pub(super) fn zone_added(zone: &str) {
    EVICTIONS.with(&[zone]).add(0);
}

pub(super) fn evicted(zone: &str) {
    EVICTIONS.with(&[zone]).inc();
}

/// A zone with as many nodes that count, `unhealthy` of them not ready.
#[expect(clippy::cast_precision_loss, reason = "node counts")]
pub(super) fn zone_seen(zone: &str, size: usize, unhealthy: usize) {
    let health = if size == 0 {
        100.0
    } else {
        (100 * (size - unhealthy)) as f64 / size as f64
    };
    ZONE_SIZE.with(&[zone]).set(size as f64);
    ZONE_HEALTH.with(&[zone]).set(health);
    UNHEALTHY_NODES.with(&[zone]).set(unhealthy as f64);
}

/// Observes the time until it is dropped.
pub(super) struct Timer {
    family: &'static HistogramVec<0>,
    since: Instant,
}

impl Timer {
    pub(super) fn node() -> Self {
        Self::of(&NODE_HEALTH_DURATION)
    }

    pub(super) fn all_nodes() -> Self {
        Self::of(&ALL_NODES_HEALTH_DURATION)
    }

    fn of(family: &'static HistogramVec<0>) -> Self {
        Self {
            family,
            since: Instant::now(),
        }
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        let took = self.since.elapsed();
        self.family.get().observe(took.as_secs_f64());
    }
}
