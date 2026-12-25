//! What becomes of pods: how long they take to start, what is started for them, and who
//! has to leave.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::{ContainerStatus, Pod, PodStatus};
use tokio::time::Instant;
use v8s_metrics::{CounterVec, Encoder, HistogramVec};

use super::kubelet::DEFAULT_BUCKETS;
use crate::pod::runtime_pod::uid;

const START_BUCKETS: &[f64] = &[
    0.5, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0, 20.0, 30.0, 45.0, 60.0, 120.0, 180.0, 240.0,
    300.0, 360.0, 480.0, 600.0, 900.0, 1200.0, 1800.0, 2700.0, 3600.0,
];
const PULL_BUCKETS: &[f64] = &[
    1.0, 5.0, 10.0, 20.0, 30.0, 60.0, 120.0, 180.0, 240.0, 300.0, 360.0, 480.0, 600.0, 900.0,
    1200.0, 1800.0, 2700.0, 3600.0,
];
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
/// Names of image sizes by what they are above, largest first.
const IMAGE_SIZES: [(u64, &str); 12] = [
    (100 * GIB, "GT100GB"),
    (60 * GIB, "60GB-100GB"),
    (40 * GIB, "40GB-60GB"),
    (30 * GIB, "30GB-40GB"),
    (20 * GIB, "20GB-30GB"),
    (10 * GIB, "10GB-20GB"),
    (5 * GIB, "5GB-10GB"),
    (GIB, "1GB-5GB"),
    (500 * MIB, "500MB-1GB"),
    (100 * MIB, "100MB-500MB"),
    (10 * MIB, "10MB-100MB"),
    (0, "0-10MB"),
];

static START_DURATION: HistogramVec<0> = HistogramVec::new(
    "kubelet_pod_start_duration_seconds",
    "Duration in seconds from kubelet seeing a pod for the first time to the pod starting to run",
    [],
    1,
    START_BUCKETS,
);
static START_SLI_DURATION: HistogramVec<0> = HistogramVec::new(
    "kubelet_pod_start_sli_duration_seconds",
    "Duration in seconds to start a pod, excluding time to pull images and run init containers, measured from pod creation timestamp to when all its containers are reported as started and observed via watch",
    [],
    1,
    START_BUCKETS,
);
static START_TOTAL_DURATION: HistogramVec<0> = HistogramVec::new(
    "kubelet_pod_start_total_duration_seconds",
    "Duration in seconds to start a pod since creation, including time to pull images and run init containers, measured from pod creation timestamp to when all its containers are reported as started and observed via watch",
    [],
    1,
    START_BUCKETS,
);
static WORKER_START_DURATION: HistogramVec<0> = HistogramVec::new(
    "kubelet_pod_worker_start_duration_seconds",
    "Duration in seconds from kubelet seeing a pod to starting a worker.",
    [],
    1,
    DEFAULT_BUCKETS,
);
static IMAGE_PULL_DURATION: HistogramVec<1> = HistogramVec::new(
    "kubelet_image_pull_duration_seconds",
    "Duration in seconds to pull an image.",
    ["image_size_in_bytes"],
    IMAGE_SIZES.len() + 1,
    PULL_BUCKETS,
);
static STARTED_PODS: CounterVec<0> = CounterVec::new(
    "kubelet_started_pods_total",
    "Cumulative number of pods started",
    [],
    1,
    (),
);
static STARTED_PODS_ERRORS: CounterVec<0> = CounterVec::new(
    "kubelet_started_pods_errors_total",
    "Cumulative number of errors when starting pods",
    [],
    1,
    (),
);
static STARTED_CONTAINERS: CounterVec<1> = CounterVec::new(
    "kubelet_started_containers_total",
    "Cumulative number of containers started",
    ["container_type"],
    3,
    (),
);
/// Codes are the reasons a container waits with, a fixed set.
static STARTED_CONTAINERS_ERRORS: CounterVec<2> = CounterVec::new(
    "kubelet_started_containers_errors_total",
    "Cumulative number of errors when starting containers",
    ["code", "container_type"],
    64,
    (),
);
static EVICTIONS: CounterVec<1> = CounterVec::new(
    "kubelet_evictions",
    "Cumulative number of pod evictions by eviction signal",
    ["eviction_signal"],
    16,
    (),
);
static EVICTION_STATS_AGE: HistogramVec<1> = HistogramVec::new(
    "kubelet_eviction_stats_age_seconds",
    "Time between when stats are collected, and when pod is evicted based on those stats by eviction signal",
    ["eviction_signal"],
    16,
    DEFAULT_BUCKETS,
);
/// Resources of devices are named by whoever makes them.
static PREEMPTIONS: CounterVec<1> = CounterVec::new(
    "kubelet_preemptions",
    "Cumulative number of pod preemptions by preemption resource",
    ["preemption_signal"],
    32,
    (),
);

/// How long images were pulled for each pod that has not started yet.
static PULLING: Mutex<BTreeMap<String, Duration>> = Mutex::new(BTreeMap::new());

fn pulling() -> MutexGuard<'static, BTreeMap<String, Duration>> {
    PULLING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Measures the start of one pod, from when the agent first saw it.
pub(crate) struct Startup {
    seen: Instant,
    worker_started: bool,
    ran: bool,
    /// Set while the pod's start since its creation is still to be measured: only of
    /// pods this agent started.
    pod_uid: Option<String>,
}

impl Startup {
    pub(crate) fn new(pod: &Pod, seen: Instant) -> Self {
        let status = pod.status.as_ref();
        let is_new = status.is_none_or(|status| status.start_time.is_none());
        let pod_uid = is_new.then(|| uid(pod).to_owned());
        if let Some(pod_uid) = &pod_uid {
            pulling().insert(pod_uid.clone(), Duration::ZERO);
        }
        Self {
            seen,
            worker_started: false,
            ran: !is_new,
            pod_uid,
        }
    }

    /// The pod's worker is at work.
    pub(crate) fn worker_started(&mut self) {
        if !std::mem::replace(&mut self.worker_started, true) {
            WORKER_START_DURATION
                .get()
                .observe(self.seen.elapsed().as_secs_f64());
        }
    }

    /// `status` was generated for the pod.
    pub(crate) fn generated(&mut self, status: &PodStatus) {
        if !self.ran && status.phase.as_deref() == Some("Running") {
            self.ran = true;
            START_DURATION
                .get()
                .observe(self.seen.elapsed().as_secs_f64());
        }
    }

    /// The API has `status`, at `now` in nanoseconds since the Unix epoch.
    pub(crate) fn published(&mut self, pod: &Pod, status: &PodStatus, now: i64) {
        if matches!(status.phase.as_deref(), Some("Succeeded" | "Failed")) {
            self.forget();
            return;
        }
        if !all_running(status) {
            return;
        }
        let (Some(created), Some(pulled)) = (&pod.metadata.creation_timestamp, self.forget())
        else {
            return;
        };
        let total = (now as f64 / 1e9 - created.0.as_second() as f64).max(0.0);
        START_TOTAL_DURATION.get().observe(total);
        if !is_stateful(pod) {
            let own = total - pulled.as_secs_f64() - init_seconds(status);
            START_SLI_DURATION.get().observe(own.max(0.0));
        }
    }

    /// Ends the measurement and tells for how long images were pulled.
    fn forget(&mut self) -> Option<Duration> {
        pulling().remove(&self.pod_uid.take()?)
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        self.forget();
    }
}

fn all_running(status: &PodStatus) -> bool {
    let containers = status.container_statuses.as_deref().unwrap_or_default();
    !containers.is_empty()
        && containers.iter().all(|container| {
            let running = container.state.as_ref().and_then(|s| s.running.as_ref());
            running.is_some_and(|running| running.started_at.is_some())
        })
}

/// How long the init containers of the pod ran that have ended.
fn init_seconds(status: &PodStatus) -> f64 {
    let ran = |container: &ContainerStatus| {
        let ended = container.state.as_ref()?.terminated.as_ref()?;
        let (start, end) = (ended.started_at.as_ref()?, ended.finished_at.as_ref()?);
        Some((end.0.as_second() - start.0.as_second()).max(0) as f64)
    };
    status
        .init_container_statuses
        .iter()
        .flatten()
        .filter_map(ran)
        .sum()
}

/// Whether the pod has a volume that outlives it, which its start may wait for.
fn is_stateful(pod: &Pod) -> bool {
    let mut volumes = pod
        .spec
        .iter()
        .flat_map(|spec| spec.volumes.iter().flatten());
    volumes.any(|volume| {
        volume.secret.is_none()
            && volume.config_map.is_none()
            && volume.downward_api.is_none()
            && volume.empty_dir.is_none()
            && volume.projected.is_none()
    })
}

/// A pull for the pod ended after `took`, the wait for its turn included. `size` is that
/// of the image in bytes, `None` when the pull failed.
pub(crate) fn image_pulled(pod_uid: &str, took: Duration, size: Option<u64>) {
    if let Some(total) = pulling().get_mut(pod_uid) {
        *total += took;
    }
    if let Some(size) = size {
        IMAGE_PULL_DURATION
            .with(&[size_name(size)])
            .observe(took.as_secs_f64());
    }
}

fn size_name(size: u64) -> &'static str {
    IMAGE_SIZES
        .iter()
        .find(|(above, _)| size > *above)
        .map_or("N/A", |(_, name)| *name)
}

/// Counts an attempt to make a pod's sandbox and what came of it.
pub(crate) async fn pod_started<T, E>(start: impl Future<Output = Result<T, E>>) -> Result<T, E> {
    STARTED_PODS.get().inc();
    let started = start.await;
    if started.is_err() {
        STARTED_PODS_ERRORS.get().inc();
    }
    started
}

/// A container of the type `container`, `init_container` or `ephemeral_container` is
/// about to start.
pub(crate) fn container_starting(container_type: &str) {
    STARTED_CONTAINERS.with(&[container_type]).inc();
}

pub(crate) fn container_not_started(container_type: &str, code: &str) {
    STARTED_CONTAINERS_ERRORS
        .with(&[code, container_type])
        .inc();
}

/// A pod was evicted for `signal`; `stats_age` is that of the figures that decided it,
/// where the pressure of the node did.
pub(crate) fn evicted(signal: &str, stats_age: Option<Duration>) {
    EVICTIONS.with(&[signal]).inc();
    if let Some(age) = stats_age {
        EVICTION_STATS_AGE
            .with(&[signal])
            .observe(age.as_secs_f64());
    }
}

/// A pod was stopped so that a critical one gets the `resource` it lacked.
pub(crate) fn preempted(resource: &str) {
    PREEMPTIONS.with(&[resource]).inc();
}

pub(super) fn write(out: &mut Encoder) {
    for histogram in [
        &START_DURATION,
        &START_SLI_DURATION,
        &START_TOTAL_DURATION,
        &WORKER_START_DURATION,
    ] {
        out.collect(histogram);
    }
    out.collect(&IMAGE_PULL_DURATION);
    out.collect(&STARTED_PODS);
    out.collect(&STARTED_PODS_ERRORS);
    out.collect(&STARTED_CONTAINERS);
    out.collect(&STARTED_CONTAINERS_ERRORS);
    out.collect(&EVICTIONS);
    out.collect(&EVICTION_STATS_AGE);
    out.collect(&PREEMPTIONS);
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn images_are_named_by_their_size() {
        for (size, name) in [
            (0, "N/A"),
            (1, "0-10MB"),
            (10 * MIB, "0-10MB"),
            (10 * MIB + 1, "10MB-100MB"),
            (700 * MIB, "500MB-1GB"),
            (3 * GIB, "1GB-5GB"),
            (101 * GIB, "GT100GB"),
        ] {
            assert_eq!(size_name(size), name, "{size}");
        }
    }

    #[test]
    fn only_volumes_that_outlive_the_pod_make_it_stateful() {
        for (volume, stateful) in [
            (json!({"name": "v", "emptyDir": {}}), false),
            (json!({"name": "v", "projected": {"sources": []}}), false),
            (json!({"name": "v", "hostPath": {"path": "/x"}}), true),
            (
                json!({"name": "v", "persistentVolumeClaim": {"claimName": "c"}}),
                true,
            ),
        ] {
            let pod = json!({"spec": {"containers": [], "volumes": [volume.clone()]}});
            let pod: Pod = serde_json::from_value(pod).unwrap();
            assert_eq!(is_stateful(&pod), stateful, "{volume}");
        }
    }

    #[test]
    fn a_start_is_measured_once_all_containers_run() {
        let pod: Pod = serde_json::from_value(json!({"metadata": {
            "uid": "start-1", "creationTimestamp": "2026-01-02T03:00:00Z",
        }}))
        .unwrap();
        let status = |state: serde_json::Value| -> PodStatus {
            let terminated = json!({"exitCode": 0,
                "startedAt": "2026-01-02T03:00:01Z", "finishedAt": "2026-01-02T03:00:04Z"});
            let container = |name: &str, state: serde_json::Value| {
                json!({"name": name,
                "image": "", "imageID": "", "ready": true, "restartCount": 0, "state": state})
            };
            serde_json::from_value(json!({
                "phase": "Running",
                "initContainerStatuses": [container("init", json!({"terminated": terminated}))],
                "containerStatuses": [container("app", state)],
            }))
            .unwrap()
        };
        let running = status(json!({"running": {"startedAt": "2026-01-02T03:00:05Z"}}));
        assert_eq!(init_seconds(&running), 3.0);

        let mut startup = Startup::new(&pod, Instant::now());
        image_pulled("start-1", Duration::from_secs(2), None);
        assert_eq!(pulling().get("start-1"), Some(&Duration::from_secs(2)));
        let waiting = status(json!({"waiting": {"reason": "ContainerCreating"}}));
        startup.published(&pod, &waiting, 0);
        assert!(startup.pod_uid.is_some());
        startup.published(&pod, &running, 0);
        assert!(startup.pod_uid.is_none());
        assert!(!pulling().contains_key("start-1"));

        let mut known = pod.clone();
        known.status =
            Some(serde_json::from_value(json!({"startTime": "2026-01-02T03:00:00Z"})).unwrap());
        assert!(Startup::new(&known, Instant::now()).pod_uid.is_none());
        drop(Startup::new(&pod, Instant::now()));
        assert!(!pulling().contains_key("start-1"));
    }
}
