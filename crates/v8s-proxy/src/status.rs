//! What the proxy tells the rest of the agent about itself: health and counters.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use tokio::time::Instant;

use crate::latency::Durations;
use crate::ruleset::Family;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    /// False once a change has waited for the dataplane longer than the health timeout.
    pub healthy: bool,
    /// When the dataplane last matched the API state the proxy knew, or the proxy started.
    pub last_updated: Option<SystemTime>,
}

/// Answers of a health endpoint by their status, 200 and 503.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Answers {
    pub ok: u64,
    pub unavailable: u64,
}

/// Counters named after the `kubeproxy_*` metric each one feeds, so that the metrics
/// endpoint can publish them under the names existing dashboards expect.
#[derive(Debug, Clone, PartialEq)]
pub struct Metrics {
    pub sync_proxy_rules_duration_seconds: Durations,
    pub sync_full_proxy_rules_duration_seconds: Durations,
    pub sync_partial_proxy_rules_duration_seconds: Durations,
    /// From the change of a pod or Service to its rules, by EndpointSlice.
    pub network_programming_duration_seconds: Durations,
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
    pub conntrack_reconciler_sync_duration_seconds: Durations,
    pub proxy_healthz_total: Answers,
    pub proxy_livez_total: Answers,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            sync_proxy_rules_duration_seconds: Durations::of_syncs(),
            sync_full_proxy_rules_duration_seconds: Durations::of_syncs(),
            sync_partial_proxy_rules_duration_seconds: Durations::of_syncs(),
            network_programming_duration_seconds: Durations::of_network_programming(),
            sync_proxy_rules_last_timestamp_seconds: 0.0,
            sync_proxy_rules_last_queued_timestamp_seconds: 0.0,
            sync_proxy_rules_service_changes_total: 0,
            sync_proxy_rules_endpoint_changes_total: 0,
            sync_proxy_rules_nftables_sync_failures_total: 0,
            sync_proxy_rules_nftables_cleanup_failures_total: 0,
            sync_proxy_rules_no_local_endpoints_internal: 0,
            sync_proxy_rules_no_local_endpoints_external: 0,
            conntrack_reconciler_deleted_entries_total: 0,
            conntrack_reconciler_sync_duration_seconds: Durations::of_syncs(),
            proxy_healthz_total: Answers::default(),
            proxy_livez_total: Answers::default(),
        }
    }
}

/// How far one address family's table is.
#[derive(Debug, Clone, Copy)]
struct Progress {
    last_updated: SystemTime,
    oldest_pending: Option<Instant>,
}

#[derive(Debug, Default)]
struct Inner {
    metrics: Metrics,
    families: BTreeMap<Family, Progress>,
    health_timeout: Duration,
    node_eligible: bool,
}

/// Shared between the proxy, which writes, and the agent, which reads.
#[derive(Debug, Default)]
pub struct Status(Mutex<Inner>);

pub(crate) fn unix_seconds() -> f64 {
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

    /// The proxy as a whole: healthy when every address family is.
    #[must_use]
    pub fn health(&self) -> Health {
        let families = self.families();
        Health {
            healthy: families.values().all(|family| family.healthy),
            last_updated: families
                .values()
                .filter_map(|family| family.last_updated)
                .max(),
        }
    }

    pub(crate) fn families(&self) -> BTreeMap<Family, Health> {
        let inner = self.lock();
        let on_time = |since: Instant| since.elapsed() < inner.health_timeout;
        inner
            .families
            .iter()
            .map(|(family, progress)| {
                let health = Health {
                    healthy: progress.oldest_pending.is_none_or(on_time),
                    last_updated: Some(progress.last_updated),
                };
                (*family, health)
            })
            .collect()
    }

    /// Whether the node is known and is there to stay, so that new connections may come.
    pub(crate) fn node_eligible(&self) -> bool {
        self.lock().node_eligible
    }

    #[must_use]
    pub fn metrics(&self) -> Metrics {
        self.lock().metrics.clone()
    }

    /// The proxy begins to keep the tables of `families`. A change to one that waits for
    /// `timeout` makes it unhealthy.
    pub(crate) fn start(&self, families: &[Family], timeout: Duration) {
        let started = Progress {
            last_updated: SystemTime::now(),
            oldest_pending: None,
        };
        let mut inner = self.lock();
        inner.families = families.iter().map(|family| (*family, started)).collect();
        inner.health_timeout = timeout;
    }

    pub(crate) fn set_node_eligible(&self, eligible: bool) {
        self.lock().node_eligible = eligible;
    }

    pub(crate) fn update(&self, update: impl FnOnce(&mut Metrics)) {
        update(&mut self.lock().metrics);
    }

    /// A change is waiting for the tables of every family.
    pub(crate) fn queued(&self) {
        let mut inner = self.lock();
        for progress in inner.families.values_mut() {
            progress.oldest_pending.get_or_insert_with(Instant::now);
        }
        inner.metrics.sync_proxy_rules_last_queued_timestamp_seconds = unix_seconds();
    }

    /// The table of `family` could not be written and is to be tried again.
    pub(crate) fn failed(&self, family: Family) {
        let mut inner = self.lock();
        if let Some(progress) = inner.families.get_mut(&family) {
            progress.oldest_pending.get_or_insert_with(Instant::now);
        }
        inner.metrics.sync_proxy_rules_last_queued_timestamp_seconds = unix_seconds();
    }

    /// The table of `family` reflects everything received so far.
    pub(crate) fn written(&self, family: Family) {
        if let Some(progress) = self.lock().families.get_mut(&family) {
            progress.last_updated = SystemTime::now();
            progress.oldest_pending = None;
        }
    }
}
