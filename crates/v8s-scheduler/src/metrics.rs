//! The scheduler's metrics under the upstream names. [`METRICS`] is what an endpoint
//! exposes; the rest is what the scheduling loop reports through.

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::time::Instant;
use v8s_metrics::{CounterVec, GaugeVec, Group, HistogramVec};

use crate::preemption::{Candidate, Outcome};
use crate::queue::History;

/// Series of a metric that tells profiles apart; more profiles than this allows for go
/// uncounted.
const PROFILE_SERIES: usize = 64;
// 1 ms doubling fifteen times, as upstream.
const SECONDS: &[f64] = &[
    0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
    8.192, 16.384,
];
const PREEMPTION_SECONDS: &[f64] = &[
    0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
    8.192, 16.384, 32.768,
];
/// The one kind of preemptor there is, as a label value.
const POD: &str = "pod";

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
static PREEMPTION_EVALUATION: HistogramVec<3> = HistogramVec::new(
    "scheduler_preemption_evaluation_duration_seconds",
    "Duration in seconds for identifying the target preemption victims.",
    ["preemptor", "result", "operation"],
    6,
    PREEMPTION_SECONDS,
);
static PREEMPTION_EXECUTION: HistogramVec<3> = HistogramVec::new(
    "scheduler_preemption_execution_duration_seconds",
    "Duration in seconds for preempting the target preemption victims.",
    ["preemptor", "result", "operation"],
    4,
    PREEMPTION_SECONDS,
);
static BUDGET_VIOLATIONS: CounterVec<2> = CounterVec::new(
    "scheduler_preemption_pdb_violations_total",
    "Total number of pod disruption budget violations caused by preemption.",
    ["preemptor", "operation"],
    2,
    (),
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
    &PREEMPTION_EVALUATION,
    &PREEMPTION_EXECUTION,
    &BUDGET_VIOLATIONS,
]);

/// An attempt is over; `history` is that of a pod the queue still knows.
fn result(result: &'static str, profile: &str, history: Option<&History>) {
    ATTEMPTS.with(&[result, profile]).inc();
    if let Some(history) = history {
        ATTEMPT_DURATION
            .with(&[result, profile])
            .observe(history.tried.elapsed().as_secs_f64());
    }
}

/// `counts` is the queue's count of pods by place.
#[expect(clippy::cast_precision_loss, reason = "a number of pods")]
pub(crate) fn pending(counts: &BTreeMap<&'static str, usize>) {
    for queue in ["active", "backoff", "unschedulable", "gated"] {
        let pods = counts.get(queue).copied().unwrap_or(0);
        PENDING.with(&[queue]).set(pods as f64);
    }
}

pub(crate) fn placed(took: Duration) {
    ALGORITHM_DURATION.get().observe(took.as_secs_f64());
}

pub(crate) fn scheduled(profile: &str, history: Option<&History>) {
    result("scheduled", profile, history);
    if let Some(History {
        attempts,
        schedulable,
        ..
    }) = history.copied()
    {
        let label = if attempts >= 15 {
            "15+".to_owned()
        } else {
            attempts.to_string()
        };
        SLI_DURATION
            .with(&[&label])
            .observe(schedulable.elapsed().as_secs_f64());
        POD_ATTEMPTS.get().observe(f64::from(attempts));
    }
}

pub(crate) fn unschedulable(profile: &str, history: Option<&History>) {
    result("unschedulable", profile, history);
}

pub(crate) fn failed(profile: &str, history: Option<&History>) {
    result("error", profile, history);
}

fn operation(resize: bool) -> &'static str {
    if resize {
        "pod_resize"
    } else {
        "initial_placement"
    }
}

/// The search for pods to evict. It failed unless it is told what was found.
pub(crate) struct Evaluation {
    began: Instant,
    operation: &'static str,
    result: &'static str,
}

impl Evaluation {
    pub(crate) fn begin(resize: bool) -> Self {
        let attempts = if resize {
            &RESIZE_PREEMPTION_ATTEMPTS
        } else {
            &PREEMPTION_ATTEMPTS
        };
        attempts.get().inc();
        Self {
            began: Instant::now(),
            operation: operation(resize),
            result: "Error",
        }
    }

    pub(crate) fn found(mut self, outcome: &Outcome) {
        self.result = match outcome {
            Outcome::Preempt(_) => "Success",
            Outcome::NotEligible(_) | Outcome::NoCandidate(_) => "Unschedulable",
            Outcome::Failed(_) => "Error",
        };
    }
}

impl Drop for Evaluation {
    fn drop(&mut self) {
        PREEMPTION_EVALUATION
            .with(&[POD, self.result, self.operation])
            .observe(self.began.elapsed().as_secs_f64());
    }
}

/// The candidate's victims are evicted.
#[expect(clippy::cast_precision_loss, reason = "a number of pods")]
pub(crate) fn preempting(resize: bool, candidate: &Candidate) {
    let victims = if resize {
        &RESIZE_PREEMPTION_VICTIMS
    } else {
        &PREEMPTION_VICTIMS
    };
    victims.get().observe(candidate.victims.len() as f64);
    if candidate.budget_violations > 0 {
        BUDGET_VIOLATIONS
            .with(&[POD, operation(resize)])
            .add(candidate.budget_violations as u64);
    }
}

pub(crate) fn preempted(resize: bool, succeeded: bool, took: Duration) {
    let result = if succeeded { "success" } else { "error" };
    PREEMPTION_EXECUTION
        .with(&[POD, result, operation(resize)])
        .observe(took.as_secs_f64());
}

#[cfg(test)]
mod tests {
    use v8s_metrics::{Format, Sample, missing, parse, render};

    use super::*;

    const PROFILE: &str = "default-scheduler";

    #[tokio::test(start_paused = true)]
    async fn the_scheduling_loop_reports_under_upstream_names() {
        pending(&BTreeMap::from([
            ("active", 2),
            ("gated", 1),
            ("in-flight", 1),
        ]));
        placed(Duration::from_millis(2));
        let mut history = History {
            attempts: 1,
            schedulable: Instant::now(),
            tried: Instant::now() + Duration::from_millis(2960),
        };
        tokio::time::advance(Duration::from_secs(3)).await;
        scheduled(PROFILE, Some(&history));

        let candidate = Candidate {
            node: "n".into(),
            victims: Vec::new(),
            budget_violations: 2,
        };
        Evaluation::begin(false).found(&Outcome::Preempt(candidate.clone()));
        Evaluation::begin(false).found(&Outcome::NotEligible("no"));
        drop(Evaluation::begin(true));
        preempting(false, &candidate);
        preempted(false, true, Duration::from_millis(5));
        unschedulable(PROFILE, Some(&history));
        failed(PROFILE, None);
        history.attempts = 17;
        scheduled(PROFILE, Some(&history));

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
            Some(2.0)
        );
        assert_eq!(
            get(
                "scheduler_scheduling_attempt_duration_seconds_sum",
                &scheduled
            ),
            Some(0.08)
        );
        // How long an attempt took on a pod that is gone is not known.
        assert_eq!(
            get(
                "scheduler_scheduling_attempt_duration_seconds_count",
                &[("result", "error")]
            ),
            None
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
        assert_eq!(get("scheduler_preemption_attempts_total", &[]), Some(2.0));
        assert_eq!(
            get("scheduler_resize_preemption_attempts_total", &[]),
            Some(1.0)
        );
        assert_eq!(get("scheduler_preemption_victims_count", &[]), Some(1.0));
        assert_eq!(
            get("scheduler_preemption_pdb_violations_total", &[]),
            Some(2.0)
        );
        let evaluated = |result, operation| {
            get(
                "scheduler_preemption_evaluation_duration_seconds_count",
                &[("result", result), ("operation", operation)],
            )
        };
        assert_eq!(evaluated("Success", "initial_placement"), Some(1.0));
        assert_eq!(evaluated("Unschedulable", "initial_placement"), Some(1.0));
        assert_eq!(evaluated("Error", "pod_resize"), Some(1.0));
        assert_eq!(
            get(
                "scheduler_preemption_execution_duration_seconds_count",
                &[("preemptor", "pod"), ("result", "success")]
            ),
            Some(1.0)
        );
    }
}
