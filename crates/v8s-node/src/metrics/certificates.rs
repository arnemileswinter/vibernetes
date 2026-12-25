//! The serving certificate of the kubelet API.

use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use v8s_metrics::{Encoder, HistogramVec, Kind};

/// When the certificate in use begins and ends to be valid, in seconds since the Unix
/// epoch.
static SERVING: Mutex<Option<(i64, i64)>> = Mutex::new(None);

static ROTATION: HistogramVec<0> = HistogramVec::new(
    "kubelet_certificate_manager_server_rotation_seconds",
    "Histogram of the number of seconds the previous certificate lived before being rotated.",
    [],
    1,
    &[
        60.0,
        3600.0,
        14400.0,
        86400.0,
        604_800.0,
        2_592_000.0,
        7_776_000.0,
        15_552_000.0,
        31_104_000.0,
        124_416_000.0,
    ],
);

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or(0)
}

/// The kubelet API serves a certificate valid between these times from now on.
pub(crate) fn serving_certificate(not_before: i64, not_after: i64) {
    let before = SERVING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .replace((not_before, not_after));
    if let Some((not_before, _)) = before {
        ROTATION
            .get()
            .observe(now().saturating_sub(not_before).max(0) as f64);
    }
}

pub(super) fn write(out: &mut Encoder) {
    out.collect(&ROTATION);
    out.family(
        "kubelet_certificate_manager_server_ttl_seconds",
        "Gauge of the shortest TTL (time-to-live) of the Kubelet's serving certificate. The value is in seconds until certificate expiry (negative if already expired). If serving certificate is invalid or unused, the value will be +INF.",
        Kind::Gauge,
    );
    let serving = *SERVING.lock().unwrap_or_else(PoisonError::into_inner);
    let left = serving.map_or(f64::INFINITY, |(_, not_after)| {
        not_after.saturating_sub(now()) as f64
    });
    out.sample(&[], left);
}
