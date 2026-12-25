//! `/metrics/probes`: results of container probes, counted per container while its pod
//! is on the node.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use k8s_openapi::api::core::v1::Pod;
use v8s_metrics::{Encoder, Kind};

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

/// The pod's probes have ended.
pub(crate) fn forget(pod_uid: &str) {
    results().retain(|key, _| key.pod_uid != pod_uid);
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
        out.sample("", &labels, *count as f64);
    }
}
