//! `/metrics/probes`: results of container probes, counted per container while its pod
//! is on the node.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use v8s_metrics::{Encoder, Kind};

use super::kubelet::DEFAULT_BUCKETS;
use crate::pod::runtime_pod::{name, namespace, uid};

/// Series kept; results of further containers are not counted until pods leave.
const MAX_SERIES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    namespace: String,
    pod: String,
    pod_uid: String,
    container: String,
    probe_type: &'static str,
    result: &'static str,
}

static RESULTS: Mutex<BTreeMap<Key, u64>> = Mutex::new(BTreeMap::new());

fn results() -> MutexGuard<'static, BTreeMap<Key, u64>> {
    RESULTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One probe ran. `probe_type` is `Liveness`, `Readiness` or `Startup`.
pub(crate) fn probed(pod: &Pod, container: &str, probe_type: &'static str, success: bool) {
    let key = Key {
        namespace: namespace(pod).to_owned(),
        pod: name(pod).to_owned(),
        pod_uid: uid(pod).to_owned(),
        container: container.to_owned(),
        probe_type,
        result: if success { "successful" } else { "failed" },
    };
    let mut results = results();
    if results.len() < MAX_SERIES || results.contains_key(&key) {
        *results.entry(key).or_default() += 1;
    }
}

/// Whose probe took its time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Probe {
    namespace: String,
    pod: String,
    container: String,
    probe_type: &'static str,
}

struct Durations {
    /// Not a label: a pod that takes the name of another starts anew.
    pod_uid: String,
    counts: [u64; DEFAULT_BUCKETS.len() + 1],
    sum: f64,
}

static DURATIONS: Mutex<BTreeMap<Probe, Durations>> = Mutex::new(BTreeMap::new());

fn durations() -> MutexGuard<'static, BTreeMap<Probe, Durations>> {
    DURATIONS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How long a probe took that succeeded.
pub(crate) fn probe_took(pod: &Pod, container: &str, probe_type: &'static str, took: Duration) {
    let probe = Probe {
        namespace: namespace(pod).to_owned(),
        pod: name(pod).to_owned(),
        container: container.to_owned(),
        probe_type,
    };
    let none = || Durations {
        pod_uid: uid(pod).to_owned(),
        counts: [0; DEFAULT_BUCKETS.len() + 1],
        sum: 0.0,
    };
    let mut durations = durations();
    if durations.len() >= MAX_SERIES && !durations.contains_key(&probe) {
        return;
    }
    let of_probe = durations.entry(probe).or_insert_with(none);
    if of_probe.pod_uid != uid(pod) {
        *of_probe = none();
    }
    let seconds = took.as_secs_f64();
    let bucket = DEFAULT_BUCKETS.partition_point(|bound| *bound < seconds);
    of_probe.counts[bucket] += 1;
    of_probe.sum += seconds;
}

/// The pod's probes have ended.
pub(crate) fn forget(pod_uid: &str) {
    results().retain(|key, _| key.pod_uid != pod_uid);
    durations().retain(|_, durations| durations.pod_uid != pod_uid);
}

pub(super) fn write(out: &mut Encoder) {
    out.family(
        "prober_probe_total",
        "Cumulative number of a liveness, readiness or startup probe for a container by result.",
        Kind::Counter,
    );
    for (key, count) in results().iter() {
        let labels = [
            ("container", &*key.container),
            ("namespace", &*key.namespace),
            ("pod", &*key.pod),
            ("pod_uid", &*key.pod_uid),
            ("probe_type", key.probe_type),
            ("result", key.result),
        ];
        out.sample(&labels, *count as f64);
    }
    let durations = durations();
    if durations.is_empty() {
        return;
    }
    out.family(
        "prober_probe_duration_seconds",
        "Duration in seconds for a probe response.",
        Kind::Histogram,
    );
    for (probe, durations) in durations.iter() {
        let labels = [
            ("container", &*probe.container),
            ("namespace", &*probe.namespace),
            ("pod", &*probe.pod),
            ("probe_type", probe.probe_type),
        ];
        out.histogram(&labels, DEFAULT_BUCKETS, &durations.counts, durations.sum);
    }
}
