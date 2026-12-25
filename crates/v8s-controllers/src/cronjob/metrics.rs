//! The `cronjob_controller_*` metrics, under the upstream names.

use k8s_openapi::jiff::SignedDuration;
use v8s_metrics::{Group, HistogramVec};

static CREATION_SKEW: HistogramVec<0> = HistogramVec::new(
    "cronjob_controller_job_creation_skew_duration_seconds",
    "Time between when a cronjob is scheduled to be run, and when the corresponding job is created",
    [],
    1,
    &[1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0],
);

pub static METRICS: Group = Group(&[&CREATION_SKEW]);

/// A job was created this long after its scheduled time.
pub(super) fn job_created(late: SignedDuration) {
    CREATION_SKEW.get().observe(late.as_secs_f64());
}
