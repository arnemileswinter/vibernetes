//! The `workqueue_*` metrics of the controllers [`super::run_workers`] drives and which
//! control loops this process leads, under the upstream names. [`METRICS`] is what an
//! endpoint exposes.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use v8s_metrics::{CounterVec, Encoder, GaugeVec, Group, HistogramVec, Kind};

// 10 ns to 10 s by powers of ten, as upstream.
const BUCKETS: &[f64] = &[1e-8, 1e-7, 1e-6, 1e-5, 1e-4, 1e-3, 1e-2, 1e-1, 1.0, 10.0];
/// Controllers are a fixed set in code.
const QUEUES: usize = 64;

static DEPTH: GaugeVec<1> = GaugeVec::new(
    "workqueue_depth",
    "Current depth of workqueue",
    ["name"],
    QUEUES,
    (),
);
static ADDS: CounterVec<1> = CounterVec::new(
    "workqueue_adds_total",
    "Total number of adds handled by workqueue",
    ["name"],
    QUEUES,
    (),
);
static QUEUE_DURATION: HistogramVec<1> = HistogramVec::new(
    "workqueue_queue_duration_seconds",
    "How long in seconds an item stays in workqueue before being requested.",
    ["name"],
    QUEUES,
    BUCKETS,
);
static WORK_DURATION: HistogramVec<1> = HistogramVec::new(
    "workqueue_work_duration_seconds",
    "How long in seconds processing an item from workqueue takes.",
    ["name"],
    QUEUES,
    BUCKETS,
);
static RETRIES: CounterVec<1> = CounterVec::new(
    "workqueue_retries_total",
    "Total number of retries handled by workqueue",
    ["name"],
    QUEUES,
    (),
);
static WORKER_RESTARTS: CounterVec<1> = CounterVec::new(
    "v8s_controller_worker_restarts_total",
    "Counter of controller workers and informers started again after they ended, by controller or resource.",
    ["name"],
    QUEUES,
    (),
);
/// When the syncs under way began, by controller; no more than there are workers.
static UNDER_WAY: Mutex<BTreeMap<&'static str, Vec<Instant>>> = Mutex::new(BTreeMap::new());

static LEADING: GaugeVec<1> = GaugeVec::new(
    "leader_election_master_status",
    "Gauge of if the reporting system is master of the relevant lease, 0 indicates backup, 1 indicates master. 'name' is the string used to identify the lease. Please make sure to group by name.",
    ["name"],
    8,
    (),
);

pub static METRICS: Group = Group(&[
    &DEPTH,
    &ADDS,
    &QUEUE_DURATION,
    &WORK_DURATION,
    &unfinished_work,
    &RETRIES,
    &WORKER_RESTARTS,
    &LEADING,
]);

/// Whether this process runs the control loops known under `name`, such as
/// `kube-controller-manager`.
pub fn leading(name: &str, leading: bool) {
    LEADING.with(&[name]).set(f64::from(u8::from(leading)));
}

// An add is counted when its key is handed to a worker: every queued key is, and the
// queue itself keeps no count.
#[expect(clippy::cast_precision_loss, reason = "a queue length")]
pub(super) fn taken(name: &str, waited: Duration, depth: usize) {
    ADDS.with(&[name]).inc();
    QUEUE_DURATION.with(&[name]).observe(waited.as_secs_f64());
    DEPTH.with(&[name]).set(depth as f64);
}

#[expect(clippy::cast_precision_loss, reason = "a queue length")]
pub(super) fn worked(name: &str, took: Duration, depth: usize) {
    WORK_DURATION.with(&[name]).observe(took.as_secs_f64());
    DEPTH.with(&[name]).set(depth as f64);
}

fn under_way() -> MutexGuard<'static, BTreeMap<&'static str, Vec<Instant>>> {
    UNDER_WAY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A sync that is under way until this is dropped.
pub(super) struct UnderWay {
    name: &'static str,
    since: Instant,
}

impl UnderWay {
    pub(super) fn start(name: &'static str, since: Instant) -> Self {
        under_way().entry(name).or_default().push(since);
        Self { name, since }
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        if let Some(starts) = under_way().get_mut(self.name)
            && let Some(at) = starts.iter().position(|since| *since == self.since)
        {
            starts.swap_remove(at);
        }
    }
}

/// Tells how long the syncs under way have been so, at the time of asking.
fn unfinished_work(out: &mut Encoder) {
    let now = Instant::now();
    let ages: Vec<(&str, Duration, Duration)> = under_way()
        .iter()
        .map(|(name, starts)| {
            let (mut total, mut longest) = (Duration::ZERO, Duration::ZERO);
            for since in starts {
                let age = now.duration_since(*since);
                total += age;
                longest = longest.max(age);
            }
            (*name, total, longest)
        })
        .collect();
    out.family(
        "workqueue_unfinished_work_seconds",
        "How many seconds of work has done that is in progress and hasn't been observed by work_duration. Large values indicate stuck threads. One can deduce the number of stuck threads by observing the rate at which this increases.",
        Kind::Gauge,
    );
    for (name, total, _) in &ages {
        out.sample(&[("name", *name)], total.as_secs_f64());
    }
    out.family(
        "workqueue_longest_running_processor_seconds",
        "How many seconds has the longest running processor for workqueue been running.",
        Kind::Gauge,
    );
    for (name, _, longest) in &ages {
        out.sample(&[("name", *name)], longest.as_secs_f64());
    }
}

pub(super) fn retried(name: &str) {
    RETRIES.with(&[name]).inc();
}

pub(super) fn worker_restarted(name: &str) {
    WORKER_RESTARTS.with(&[name]).inc();
}

/// How often a worker or an informer of `name` was started again.
#[must_use]
pub fn worker_restarts(name: &str) -> u64 {
    WORKER_RESTARTS.with(&[name]).get()
}

#[cfg(test)]
mod tests {
    use v8s_metrics::{Format, Sample, missing, parse, render};

    use super::*;

    #[test]
    fn workers_report_under_upstream_names() {
        taken("deployment", Duration::from_millis(5), 3);
        retried("deployment");
        worked("deployment", Duration::from_millis(20), 2);
        leading("kube-controller-manager", true);

        let text = render(Format::Text, &[&METRICS]);
        assert_eq!(
            missing(&text, include_str!("metrics_mixin.txt")),
            Vec::<String>::new()
        );
        let samples: Vec<Sample<'_>> = parse(&text).map(Result::unwrap).collect();
        let get = |name: &str| {
            samples
                .iter()
                .find(|sample| sample.name == name)
                .map(|sample| sample.value)
        };
        assert_eq!(get("workqueue_depth"), Some(2.0));
        assert_eq!(get("workqueue_adds_total"), Some(1.0));
        assert_eq!(get("workqueue_retries_total"), Some(1.0));
        assert_eq!(get("workqueue_queue_duration_seconds_sum"), Some(0.005));
        assert_eq!(get("workqueue_work_duration_seconds_sum"), Some(0.02));
        assert_eq!(get("leader_election_master_status"), Some(1.0));
        let bounds: Vec<f64> = samples
            .iter()
            .filter(|sample| {
                sample.name == "workqueue_queue_duration_seconds_bucket"
                    && sample.label("name") == Some("deployment")
            })
            .map(|sample| sample.label("le").unwrap().parse().unwrap())
            .collect();
        assert_eq!(bounds, [BUCKETS, &[f64::INFINITY]].concat());
        leading("kube-controller-manager", false);
        let text = render(Format::Text, &[&METRICS]);
        let status = parse(&text)
            .map(Result::unwrap)
            .find(|sample| sample.name == "leader_election_master_status")
            .map(|sample| sample.value);
        assert_eq!(status, Some(0.0));
    }
}
