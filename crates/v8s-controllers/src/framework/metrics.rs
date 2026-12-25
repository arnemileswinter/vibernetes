//! The `workqueue_*` metrics of the controllers [`super::run_workers`] drives and which
//! control loops this process leads, under the upstream names. [`METRICS`] is what an
//! endpoint exposes.

use std::time::Duration;

use v8s_metrics::{CounterVec, GaugeVec, Group, HistogramVec};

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
