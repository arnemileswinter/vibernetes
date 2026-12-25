//! The `horizontal_pod_autoscaler_controller_*` metrics, under the upstream names.

use std::time::Duration;

use v8s_metrics::{CounterVec, Group, HistogramVec};

use super::Failure;

const BUCKETS: &[f64] = &[
    0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
    8.192, 16.384,
];
/// Three actions by three errors.
const OUTCOMES: usize = 3 * 3;
const METRIC_TYPES: usize = 5;

static RECONCILIATIONS: CounterVec<2> = CounterVec::new(
    "horizontal_pod_autoscaler_controller_reconciliations_total",
    "Number of reconciliations of HPA controller. The label 'action' should be either 'scale_down', 'scale_up', or 'none'. Also, the label 'error' should be either 'spec', 'internal', or 'none'. Note that if both spec and internal errors happen during a reconciliation, the first one to occur is reported in `error` label.",
    ["action", "error"],
    OUTCOMES,
    (),
);
static RECONCILIATION_DURATION: HistogramVec<2> = HistogramVec::new(
    "horizontal_pod_autoscaler_controller_reconciliation_duration_seconds",
    "The time(seconds) that the HPA controller takes to reconcile once. The label 'action' should be either 'scale_down', 'scale_up', or 'none'. Also, the label 'error' should be either 'spec', 'internal', or 'none'. Note that if both spec and internal errors happen during a reconciliation, the first one to occur is reported in `error` label.",
    ["action", "error"],
    OUTCOMES,
    BUCKETS,
);
static COMPUTATIONS: CounterVec<3> = CounterVec::new(
    "horizontal_pod_autoscaler_controller_metric_computation_total",
    "Number of metric computations. The label 'action' should be either 'scale_down', 'scale_up', or 'none'. Also, the label 'error' should be either 'spec', 'internal', or 'none'. The label 'metric_type' corresponds to HPA.spec.metrics[*].type",
    ["action", "error", "metric_type"],
    OUTCOMES * METRIC_TYPES,
    (),
);
static COMPUTATION_DURATION: HistogramVec<3> = HistogramVec::new(
    "horizontal_pod_autoscaler_controller_metric_computation_duration_seconds",
    "The time(seconds) that the HPA controller takes to calculate one metric. The label 'action' should be either 'scale_down', 'scale_up', or 'none'. The label 'error' should be either 'spec', 'internal', or 'none'. The label 'metric_type' corresponds to HPA.spec.metrics[*].type",
    ["action", "error", "metric_type"],
    OUTCOMES * METRIC_TYPES,
    BUCKETS,
);

pub static METRICS: Group = Group(&[
    &RECONCILIATIONS,
    &RECONCILIATION_DURATION,
    &COMPUTATIONS,
    &COMPUTATION_DURATION,
]);

/// The direction a target is scaled in, or a metric asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    None,
    ScaleUp,
    ScaleDown,
}

impl Action {
    pub(super) fn between(current: i32, desired: i32) -> Self {
        match desired.cmp(&current) {
            std::cmp::Ordering::Greater => Self::ScaleUp,
            std::cmp::Ordering::Less => Self::ScaleDown,
            std::cmp::Ordering::Equal => Self::None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ScaleUp => "scale_up",
            Self::ScaleDown => "scale_down",
        }
    }
}

const fn error_label(failure: Option<&Failure>) -> &'static str {
    match failure {
        None => "none",
        Some(Failure::Spec(_)) => "spec",
        Some(Failure::Internal(_)) => "internal",
    }
}

pub(super) fn reconciled(action: Action, failure: Option<&Failure>, took: Duration) {
    let labels = [action.as_str(), error_label(failure)];
    RECONCILIATIONS.with(&labels).inc();
    RECONCILIATION_DURATION
        .with(&labels)
        .observe(took.as_secs_f64());
}

/// One metric of an autoscaler gave a replica count, or failed to.
pub(super) fn computed(
    metric_type: &str,
    action: Action,
    failure: Option<&Failure>,
    took: Duration,
) {
    let labels = [action.as_str(), error_label(failure), metric_type];
    COMPUTATIONS.with(&labels).inc();
    COMPUTATION_DURATION
        .with(&labels)
        .observe(took.as_secs_f64());
}
