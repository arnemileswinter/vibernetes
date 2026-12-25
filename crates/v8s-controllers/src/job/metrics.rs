//! The `job_controller_*` metrics, under the upstream names.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use v8s_api::client::Object;
use v8s_metrics::{CounterVec, Group, HistogramVec};

use super::api::{COMPLETE, Condition, Spec, Status};
use super::has_tracking_finalizer;
use super::indexed::Intervals;

/// What a sync did about its pods.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    /// It did not get to managing them.
    Reconciling,
    Tracking,
    PodsCreated,
    PodsDeleted,
}

impl Action {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reconciling => "reconciling",
            Self::Tracking => "tracking",
            Self::PodsCreated => "pods_created",
            Self::PodsDeleted => "pods_deleted",
        }
    }
}

static SYNC_DURATION: HistogramVec<3> = HistogramVec::new(
    "job_controller_job_sync_duration_seconds",
    "The time it took to sync a job",
    ["completion_mode", "result", "action"],
    2 * 2 * 4,
    &[
        0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096, 8.192, 16.384,
        32.768, 65.536,
    ],
);
static SYNCS: CounterVec<3> = CounterVec::new(
    "job_controller_job_syncs_total",
    "The number of job syncs",
    ["completion_mode", "result", "action"],
    2 * 2 * 4,
    (),
);
static FINISHED: CounterVec<3> = CounterVec::new(
    "job_controller_jobs_finished_total",
    "The number of finished jobs",
    ["completion_mode", "result", "reason"],
    // Seven reasons, each with one result.
    2 * 7,
    (),
);
static PODS_FINISHED: CounterVec<2> = CounterVec::new(
    "job_controller_job_pods_finished_total",
    "The number of finished Pods that are fully tracked",
    ["completion_mode", "result"],
    2 * 2,
    (),
);
static FAILURES_HANDLED: CounterVec<1> = CounterVec::new(
    "job_controller_pod_failures_handled_by_failure_policy_total",
    "The number of failed Pods handled by failure policy with\n\t\t\trespect to the failure policy action applied based on the matched\n\t\t\trule. Possible values of the action label correspond to the\n\t\t\tpossible values for the failure policy rule action, which are:\n\t\t\t\"FailJob\", \"Ignore\" and \"Count\".",
    ["action"],
    4,
    (),
);
static TERMINATED_PODS: CounterVec<1> = CounterVec::new(
    "job_controller_terminated_pods_tracking_finalizer_total",
    "The number of terminated pods (phase=Failed|Succeeded)\nthat have the finalizer batch.kubernetes.io/job-tracking\nThe event label can be \"add\" or \"delete\".",
    ["event"],
    2,
    (),
);

pub static METRICS: Group = Group(&[
    &SYNC_DURATION,
    &SYNCS,
    &FINISHED,
    &PODS_FINISHED,
    &FAILURES_HANDLED,
    &TERMINATED_PODS,
]);

fn completion_mode(spec: &Spec) -> &'static str {
    if spec.is_indexed() {
        "Indexed"
    } else {
        "NonIndexed"
    }
}

pub(super) fn synced(spec: &Spec, ok: bool, action: Action, took: Duration) {
    let result = if ok { "success" } else { "error" };
    let labels = [completion_mode(spec), result, action.as_str()];
    SYNC_DURATION.with(&labels).observe(took.as_secs_f64());
    SYNCS.with(&labels).inc();
}

/// The job got its final condition.
pub(super) fn finished(spec: &Spec, with: &Condition) {
    let result = if with.type_ == COMPLETE {
        "succeeded"
    } else {
        "failed"
    };
    FINISHED
        .with(&[completion_mode(spec), result, &with.reason])
        .inc();
}

/// The pods that failed since the last sync, by the action of the `podFailurePolicy` rule
/// they matched.
pub(super) fn failures_handled(by_action: &BTreeMap<&'static str, u64>) {
    for (&action, &pods) in by_action {
        FAILURES_HANDLED.with(&[action]).add(pods);
    }
}

/// The counters of a job as the API server last took them.
pub(super) struct Counters {
    succeeded: i32,
    failed: i32,
    completed_indexes: String,
}

impl Counters {
    pub(super) fn of(status: &Status) -> Self {
        Self {
            succeeded: status.succeeded,
            failed: status.failed,
            completed_indexes: status.completed_indexes.clone(),
        }
    }

    /// Counts the pods `status`, which was just written, has more than these.
    pub(super) fn advance(&mut self, spec: &Spec, status: &Status) {
        // An index beyond a lowered `completions` no longer counts as succeeded.
        let succeeded = if spec.is_indexed() {
            let completions = spec.completions().unwrap_or(0);
            let total = |indexes: &str| Intervals::parse(indexes, completions).total();
            if self.completed_indexes == status.completed_indexes {
                0
            } else {
                total(&status.completed_indexes) - total(&self.completed_indexes)
            }
        } else {
            status.succeeded - self.succeeded
        };
        let mode = completion_mode(spec);
        let count = |result: &str, pods: i32| {
            PODS_FINISHED
                .with(&[mode, result])
                .add(u64::try_from(pods).unwrap_or(0));
        };
        count("succeeded", succeeded);
        count("failed", status.failed - self.failed);
        *self = Self::of(status);
    }
}

#[derive(Deserialize)]
struct Phased {
    #[serde(default)]
    status: Phase,
}

#[derive(Default, Deserialize)]
struct Phase {
    phase: Option<String>,
}

fn terminated_and_tracked(pod: &Object) -> bool {
    has_tracking_finalizer(&pod.meta)
        && pod
            .decode::<Phased>()
            .is_ok_and(|pod| matches!(pod.status.phase.as_deref(), Some("Failed" | "Succeeded")))
}

/// A pod of any owner came, changed or went.
pub(super) fn pod_changed(old: Option<&Object>, new: Option<&Object>) {
    let was = old.is_some_and(terminated_and_tracked);
    let is = new.is_some_and(terminated_and_tracked);
    if was != is {
        TERMINATED_PODS
            .with(&[if is { "add" } else { "delete" }])
            .inc();
    }
}
