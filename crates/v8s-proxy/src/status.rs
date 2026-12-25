//! What the proxy tells the rest of the agent about itself: health and counters.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    /// False once a change has waited for the dataplane longer than the health timeout.
    pub healthy: bool,
    /// When the dataplane last matched the API state the proxy knew.
    pub last_updated: Option<SystemTime>,
}

/// Counters named after the `kubeproxy_*` metric each one feeds, so that the metrics
/// endpoint can publish them under the names existing dashboards expect.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Metrics {
    /// `sync_proxy_rules_duration_seconds`: count and sum.
    pub sync_proxy_rules_count: u64,
    pub sync_proxy_rules_duration_seconds_sum: f64,
    /// `sync_full_proxy_rules_duration_seconds`: count and sum.
    pub sync_full_proxy_rules_count: u64,
    pub sync_full_proxy_rules_duration_seconds_sum: f64,
    /// `sync_partial_proxy_rules_duration_seconds`: count and sum.
    pub sync_partial_proxy_rules_count: u64,
    pub sync_partial_proxy_rules_duration_seconds_sum: f64,
    pub sync_proxy_rules_last_timestamp_seconds: f64,
    pub sync_proxy_rules_last_queued_timestamp_seconds: f64,
    pub sync_proxy_rules_service_changes_total: u64,
    pub sync_proxy_rules_endpoint_changes_total: u64,
    pub sync_proxy_rules_nftables_sync_failures_total: u64,
    pub sync_proxy_rules_nftables_cleanup_failures_total: u64,
    /// `sync_proxy_rules_no_local_endpoints_total`, by `traffic_policy`.
    pub sync_proxy_rules_no_local_endpoints_internal: u64,
    pub sync_proxy_rules_no_local_endpoints_external: u64,
    pub conntrack_reconciler_deleted_entries_total: u64,
    /// `conntrack_reconciler_sync_duration_seconds`: count and sum.
    pub conntrack_reconciler_sync_count: u64,
    pub conntrack_reconciler_sync_duration_seconds_sum: f64,
}

#[derive(Debug, Default)]
struct Inner {
    metrics: Metrics,
    last_updated: Option<SystemTime>,
    oldest_pending: Option<Instant>,
    health_timeout: Duration,
}

/// Shared between the proxy, which writes, and the agent, which reads.
#[derive(Debug, Default)]
pub struct Status(Mutex<Inner>);

fn unix_seconds() -> f64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0.0, |since| since.as_secs_f64())
}

impl Status {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn health(&self) -> Health {
        let inner = self.lock();
        Health {
            healthy: inner
                .oldest_pending
                .is_none_or(|since| since.elapsed() < inner.health_timeout),
            last_updated: inner.last_updated,
        }
    }

    #[must_use]
    pub fn metrics(&self) -> Metrics {
        self.lock().metrics
    }

    pub(crate) fn set_health_timeout(&self, timeout: Duration) {
        self.lock().health_timeout = timeout;
    }

    pub(crate) fn update(&self, update: impl FnOnce(&mut Metrics)) {
        update(&mut self.lock().metrics);
    }

    /// A change is waiting for the dataplane.
    pub(crate) fn queued(&self) {
        let mut inner = self.lock();
        inner.oldest_pending.get_or_insert_with(Instant::now);
        inner.metrics.sync_proxy_rules_last_queued_timestamp_seconds = unix_seconds();
    }

    /// The dataplane reflects everything received so far.
    pub(crate) fn synced(&self) {
        let mut inner = self.lock();
        inner.oldest_pending = None;
        inner.last_updated = Some(SystemTime::now());
        inner.metrics.sync_proxy_rules_last_timestamp_seconds = unix_seconds();
    }
}
