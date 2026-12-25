//! The `volume_operation_*` metrics, under the upstream names: how long provisioning and
//! deleting a volume takes from the first attempt to the end, and how often a step fails.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::time::Instant;
use v8s_api::client::cache::ObjectKey;
use v8s_metrics::{CounterVec, Group, HistogramVec};

/// Provisioners named by storage classes, by the two operations.
const SERIES: usize = 64 * 2;
/// Operations timed at once; those beyond are not measured.
const OPERATIONS: usize = 4096;
/// The plugin name of a volume that nothing provisions or deletes.
const NO_PLUGIN: &str = "N/A";

static ERRORS: CounterVec<2> = CounterVec::new(
    "volume_operation_errors_total",
    "Total volume operation errors",
    ["plugin_name", "operation_name"],
    SERIES,
    (),
);
static DURATION: HistogramVec<2> = HistogramVec::new(
    "volume_operation_total_seconds",
    "Storage operation end to end duration in seconds",
    ["plugin_name", "operation_name"],
    SERIES,
    &[
        0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 15.0, 25.0, 50.0, 120.0, 300.0, 600.0,
    ],
);

pub static METRICS: Group = Group(&[&ERRORS, &DURATION]);

struct Operation {
    name: &'static str,
    plugin: String,
    since: Instant,
}

/// The operations under way: `provision` under the key of the claim until it is bound,
/// `delete` under the key of the volume until it is gone.
#[derive(Default)]
pub(super) struct Operations(Mutex<BTreeMap<ObjectKey, Operation>>);

impl Operations {
    fn entries(&self) -> MutexGuard<'_, BTreeMap<ObjectKey, Operation>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts the clock, unless it runs already.
    pub(super) fn begin(&self, key: &ObjectKey, name: &'static str, plugin: Option<String>) {
        let mut entries = self.entries();
        if entries.len() < OPERATIONS && !entries.contains_key(key) {
            let plugin = plugin
                .filter(|plugin| !plugin.is_empty())
                .unwrap_or_else(|| NO_PLUGIN.to_owned());
            let since = Instant::now();
            entries.insert(
                key.clone(),
                Operation {
                    name,
                    plugin,
                    since,
                },
            );
        }
    }

    /// Counts a failed step of the operation under `key`, if there is one; it goes on.
    pub(super) fn failed(&self, key: &ObjectKey) {
        if let Some(operation) = self.entries().get(key) {
            ERRORS
                .with(&[operation.plugin.as_str(), operation.name])
                .inc();
        }
    }

    /// Measures the operation under `key`, if there is one; it has come to its end.
    pub(super) fn completed(&self, key: &ObjectKey) {
        if let Some(operation) = self.entries().remove(key) {
            DURATION
                .with(&[operation.plugin.as_str(), operation.name])
                .observe(operation.since.elapsed().as_secs_f64());
        }
    }

    pub(super) fn abandoned(&self, key: &ObjectKey) {
        self.entries().remove(key);
    }
}
