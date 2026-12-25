//! The scheduler's metrics under the upstream names. [`METRICS`] is what an endpoint
//! exposes; the rest is what the scheduling loop reports through.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use v8s_metrics::{CounterVec, GaugeVec, Group, HistogramVec};

/// Series of a metric that tells profiles apart; more profiles than this allows for go
/// uncounted.
const PROFILE_SERIES: usize = 64;
// 1 ms doubling fifteen times, as upstream.
const SECONDS: &[f64] = &[
    0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
    8.192, 16.384,
];

static ATTEMPTS: CounterVec<2> = CounterVec::new(
    "scheduler_schedule_attempts_total",
    "Number of attempts to schedule pods, by the result. 'unschedulable' means a pod could not be scheduled, while 'error' means an internal scheduler problem.",
    ["result", "profile"],
    PROFILE_SERIES,
    (),
);
static ATTEMPT_DURATION: HistogramVec<2> = HistogramVec::new(
    "scheduler_scheduling_attempt_duration_seconds",
    "Scheduling attempt latency in seconds (scheduling algorithm + binding)",
    ["result", "profile"],
    PROFILE_SERIES,
    SECONDS,
);
static ALGORITHM_DURATION: HistogramVec<0> = HistogramVec::new(
    "scheduler_scheduling_algorithm_duration_seconds",
    "Scheduling algorithm latency in seconds",
    [],
    1,
    SECONDS,
);
static PENDING: GaugeVec<1> = GaugeVec::new(
    "scheduler_pending_pods",
    "Number of pending pods, by the queue type. 'active' means number of pods in activeQ; 'backoff' means number of pods in backoffQ; 'unschedulable' means number of pods in unschedulablePods that the scheduler attempted to schedule and failed; 'gated' is the number of unschedulable pods that the scheduler never attempted to schedule because they are gated.",
    ["queue"],
    4,
    (),
);
static SLI_DURATION: HistogramVec<1> = HistogramVec::new(
    "scheduler_pod_scheduling_sli_duration_seconds",
    "E2e latency for a pod being scheduled, from the time the pod enters the scheduling queue and might involve multiple scheduling attempts.",
    ["attempts"],
    16,
    &[
        0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.64, 1.28, 2.56, 5.12, 10.24, 20.48, 40.96, 81.92,
        163.84, 327.68, 655.36, 1310.72, 2621.44, 5242.88,
    ],
);
static POD_ATTEMPTS: HistogramVec<0> = HistogramVec::new(
    "scheduler_pod_scheduling_attempts",
    "Number of attempts to successfully schedule a pod.",
    [],
    1,
    &[1.0, 2.0, 4.0, 8.0, 16.0],
);
static PREEMPTION_ATTEMPTS: CounterVec<0> = CounterVec::new(
    "scheduler_preemption_attempts_total",
    "Total preemption attempts in the cluster till now",
    [],
    1,
    (),
);
static PREEMPTION_VICTIMS: HistogramVec<0> = HistogramVec::new(
    "scheduler_preemption_victims",
    "Number of selected preemption victims",
    [],
    1,
    &[1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0],
);

static RESIZE_PREEMPTION_ATTEMPTS: CounterVec<0> = CounterVec::new(
    "scheduler_resize_preemption_attempts_total",
    "Total preemption attempts initiated by deferred resize pods in the cluster till now",
    [],
    1,
    (),
);
static RESIZE_PREEMPTION_VICTIMS: HistogramVec<0> = HistogramVec::new(
    "scheduler_resize_preemption_victims",
    "Number of selected preemption victims for preemption initiated by a deferred resize pod",
    [],
    1,
    &[1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0],
);

pub static METRICS: Group = Group(&[
    &ATTEMPTS,
    &ATTEMPT_DURATION,
    &ALGORITHM_DURATION,
    &PENDING,
    &SLI_DURATION,
    &POD_ATTEMPTS,
    &PREEMPTION_ATTEMPTS,
    &PREEMPTION_VICTIMS,
    &RESIZE_PREEMPTION_ATTEMPTS,
    &RESIZE_PREEMPTION_VICTIMS,
]);

// The result of the attempt under way and its profile; there is one scheduling loop.
static RESULT: Mutex<Option<(&str, Box<str>)>> = Mutex::new(None);

fn last_result() -> MutexGuard<'static, Option<(&'static str, Box<str>)>> {
    RESULT.lock().unwrap_or_else(PoisonError::into_inner)
}

fn result(result: &'static str, profile: &str) {
    ATTEMPTS.with(&[result, profile]).inc();
    *last_result() = Some((result, profile.into()));
}

pub(crate) struct Attempt(Instant);

impl Attempt {
    pub(crate) fn begin() -> Self {
        *last_result() = None;
        Self(Instant::now())
    }

    /// `pending` is the queue's count of pods by place.
    #[expect(clippy::cast_precision_loss, reason = "a number of pods")]
    pub(crate) fn end(self, pending: &BTreeMap<&'static str, usize>) {
        if let Some((result, profile)) = last_result().take() {
            ATTEMPT_DURATION
                .with(&[result, &profile])
                .observe(self.0.elapsed().as_secs_f64());
        }
        for queue in ["active", "backoff", "unschedulable", "gated"] {
            let pods = pending.get(queue).copied().unwrap_or(0);
            PENDING.with(&[queue]).set(pods as f64);
        }
    }
}

pub(crate) fn placed(took: Duration) {
    ALGORITHM_DURATION.get().observe(took.as_secs_f64());
}

/// The pod was bound; `history` is its attempts and the time since it became schedulable.
pub(crate) fn scheduled(profile: &str, history: Option<(u32, Duration)>) {
    result("scheduled", profile);
    if let Some((attempts, since)) = history {
        let label = if attempts >= 15 {
            "15+".to_owned()
        } else {
            attempts.to_string()
        };
        SLI_DURATION.with(&[&label]).observe(since.as_secs_f64());
        POD_ATTEMPTS.get().observe(f64::from(attempts));
    }
}

pub(crate) fn resize_preemption_attempted() {
    RESIZE_PREEMPTION_ATTEMPTS.get().inc();
}

#[expect(clippy::cast_precision_loss, reason = "a number of pods")]
pub(crate) fn preempting_for_resize(victims: usize) {
    RESIZE_PREEMPTION_VICTIMS.get().observe(victims as f64);
}

pub(crate) fn unschedulable(profile: &str) {
    result("unschedulable", profile);
}

pub(crate) fn failed(profile: &str) {
    result("error", profile);
}

#[expect(clippy::cast_precision_loss, reason = "a number of pods")]
pub(crate) fn preempting(victims: usize) {
    PREEMPTION_ATTEMPTS.get().inc();
    PREEMPTION_VICTIMS.get().observe(victims as f64);
}

#[cfg(test)]
mod tests {
    use v8s_metrics::{Format, Sample, missing, parse, render};

    use super::*;

    const PROFILE: &str = "default-scheduler";

    #[tokio::test(start_paused = true)]
    async fn the_scheduling_loop_reports_under_upstream_names() {
        let pending = BTreeMap::from([("active", 2), ("gated", 1), ("in-flight", 1)]);
        let attempt = Attempt::begin();
        placed(Duration::from_millis(2));
        tokio::time::advance(Duration::from_millis(40)).await;
        scheduled(PROFILE, Some((1, Duration::from_secs(3))));
        attempt.end(&pending);

        let attempt = Attempt::begin();
        preempting(2);
        unschedulable(PROFILE);
        attempt.end(&pending);
        let attempt = Attempt::begin();
        failed(PROFILE);
        attempt.end(&pending);
        // A pod that left the queue before it was tried is no attempt.
        Attempt::begin().end(&pending);
        scheduled(PROFILE, Some((17, Duration::from_secs(400))));

        let text = render(Format::Text, &[&METRICS]);
        assert_eq!(
            missing(&text, include_str!("metrics_mixin.txt")),
            Vec::<String>::new()
        );
        let samples: Vec<Sample<'_>> = parse(&text).map(Result::unwrap).collect();
        let get = |name: &str, labels: &[(&str, &str)]| {
            let found = samples.iter().find(|sample| {
                sample.name == name
                    && labels
                        .iter()
                        .all(|(label, value)| sample.label(label) == Some(*value))
            });
            found.map(|sample| sample.value)
        };
        let scheduled = [("result", "scheduled"), ("profile", "default-scheduler")];
        assert_eq!(
            get("scheduler_schedule_attempts_total", &scheduled),
            Some(2.0)
        );
        assert_eq!(
            get(
                "scheduler_schedule_attempts_total",
                &[("result", "unschedulable")]
            ),
            Some(1.0)
        );
        assert_eq!(
            get("scheduler_schedule_attempts_total", &[("result", "error")]),
            Some(1.0)
        );
        assert_eq!(
            get(
                "scheduler_scheduling_attempt_duration_seconds_count",
                &scheduled
            ),
            Some(1.0)
        );
        assert_eq!(
            get(
                "scheduler_scheduling_attempt_duration_seconds_sum",
                &scheduled
            ),
            Some(0.04)
        );
        assert_eq!(
            get("scheduler_scheduling_algorithm_duration_seconds_count", &[]),
            Some(1.0)
        );
        assert_eq!(
            get("scheduler_pending_pods", &[("queue", "active")]),
            Some(2.0)
        );
        assert_eq!(
            get("scheduler_pending_pods", &[("queue", "backoff")]),
            Some(0.0)
        );
        assert_eq!(
            get(
                "scheduler_pod_scheduling_sli_duration_seconds_sum",
                &[("attempts", "1")]
            ),
            Some(3.0)
        );
        assert_eq!(
            get(
                "scheduler_pod_scheduling_sli_duration_seconds_count",
                &[("attempts", "15+")]
            ),
            Some(1.0)
        );
        assert_eq!(get("scheduler_preemption_victims_sum", &[]), Some(2.0));
    }
}
