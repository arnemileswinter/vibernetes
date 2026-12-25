//! Metrics of the reloaded configuration, under upstream's names.

use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use v8s_metrics::{Collect, CounterVec, Encoder, GaugeVec, Group, Kind};

static RELOADS: CounterVec<2> = CounterVec::new(
    "apiserver_encryption_config_controller_automatic_reloads_total",
    "Total number of reload successes and failures of encryption configuration split by apiserver \
     identity.",
    ["status", "apiserver_id_hash"],
    2,
    (),
);

static LAST_RELOAD: GaugeVec<2> = GaugeVec::new(
    "apiserver_encryption_config_controller_automatic_reload_last_timestamp_seconds",
    "Timestamp of the last successful or failed automatic reload of encryption configuration split \
     by apiserver identity.",
    ["status", "apiserver_id_hash"],
    2,
    (),
);

/// A server exposes only itself, so the identity is left empty.
const IDENTITY: &str = "";

static APPLIED: Mutex<Option<String>> = Mutex::new(None);

struct LastConfig;

impl Collect for LastConfig {
    fn collect(&self, out: &mut Encoder) {
        let applied = APPLIED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(hash) = &*applied {
            out.family(
                "apiserver_encryption_config_controller_last_config_info",
                "Information about the last applied encryption configuration with hash as label, \
                 split by apiserver identity.",
                Kind::Gauge,
            );
            out.sample(&[("apiserver_id_hash", IDENTITY), ("hash", hash)], 1.0);
        }
    }
}

/// What a metrics endpoint exposes of the encryption configuration.
pub static METRICS: Group = Group(&[&RELOADS, &LAST_RELOAD, &LastConfig]);

pub(super) fn applied(hash: &[u8; 32]) {
    let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    *APPLIED.lock().unwrap_or_else(PoisonError::into_inner) = Some(format!("sha256:{hex}"));
}

pub(super) fn reloaded(succeeded: bool) {
    let labels = [if succeeded { "success" } else { "failure" }, IDENTITY];
    RELOADS.with(&labels).inc();
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    LAST_RELOAD
        .with(&labels)
        .set(now.unwrap_or_default().as_secs_f64());
}
