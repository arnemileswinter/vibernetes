//! The wait before a failed pod is replaced: it doubles with every failure since the last
//! success.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::{ContainerStatus, Pod};
use k8s_openapi::jiff::{SignedDuration, Timestamp};

use super::indexed::index_absolute_failure_count;
use crate::framework::pod_condition;

pub(super) const DEFAULT_POD_FAILURE_BACKOFF: Duration = Duration::from_secs(10);
pub(super) const MAX_POD_FAILURE_BACKOFF: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct BackoffRecord {
    pub failures_after_last_success: i32,
    pub last_failure_time: Option<Timestamp>,
}

impl BackoffRecord {
    /// This record after the pods that finished since it was taken.
    pub(super) fn after(self, new_succeeded: &[&Pod], new_failed: &[&Pod]) -> Self {
        let latest = |pods: &[&Pod]| pods.iter().map(|pod| finished_time(pod)).max();
        match (latest(new_succeeded), latest(new_failed)) {
            (None, None) => self,
            (None, Some(last_failure)) => Self {
                failures_after_last_success: self
                    .failures_after_last_success
                    .saturating_add(i32::try_from(new_failed.len()).unwrap_or(i32::MAX)),
                last_failure_time: Some(last_failure),
            },
            (Some(_), None) => Self::default(),
            (Some(last_success), Some(last_failure)) => {
                let later = new_failed
                    .iter()
                    .filter(|pod| finished_time(pod) > last_success)
                    .count();
                Self {
                    failures_after_last_success: i32::try_from(later).unwrap_or(i32::MAX),
                    last_failure_time: (later > 0).then_some(last_failure),
                }
            }
        }
    }

    pub(super) fn remaining_time(&self, now: Timestamp) -> Duration {
        remaining_time_for_failures(
            self.failures_after_last_success,
            self.last_failure_time,
            now,
            DEFAULT_POD_FAILURE_BACKOFF,
            MAX_POD_FAILURE_BACKOFF,
        )
    }
}

/// Backoff state of the jobs that are not finished. One entry per such job.
#[derive(Default)]
pub(super) struct BackoffStore {
    records: Mutex<HashMap<String, BackoffRecord>>,
}

impl BackoffStore {
    fn records(&self) -> MutexGuard<'_, HashMap<String, BackoffRecord>> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn get(&self, key: &str) -> BackoffRecord {
        self.records().get(key).copied().unwrap_or_default()
    }

    pub(super) fn update(&self, key: &str, record: BackoffRecord) {
        self.records().insert(key.to_owned(), record);
    }

    pub(super) fn remove(&self, key: &str) {
        self.records().remove(key);
    }
}

fn finish_time_from_containers(pod: &Pod) -> Option<Timestamp> {
    let finished_at = |status: &ContainerStatus| {
        status
            .state
            .as_ref()?
            .terminated
            .as_ref()?
            .finished_at
            .as_ref()
            .map(|time| time.0)
    };
    let status = pod.status.as_ref();
    let mut latest: Option<Timestamp> = None;
    for container in status
        .and_then(|status| status.container_statuses.as_ref())
        .into_iter()
        .flatten()
    {
        latest = latest.max(Some(finished_at(container)?));
    }
    // Sidecars stop after the regular containers.
    let sidecars: Vec<&str> = pod
        .spec
        .as_ref()
        .and_then(|spec| spec.init_containers.as_ref())
        .into_iter()
        .flatten()
        .filter(|container| container.restart_policy.as_deref() == Some("Always"))
        .map(|container| container.name.as_str())
        .collect();
    for container in status
        .and_then(|status| status.init_container_statuses.as_ref())
        .into_iter()
        .flatten()
        .filter(|container| sidecars.contains(&container.name.as_str()))
    {
        latest = latest.max(Some(finished_at(container)?));
    }
    latest
}

/// When a pod finished: the latest end of its containers if all have ended, else when it
/// turned not ready, else when its deletion was asked for, else when it was created.
pub(super) fn finished_time(pod: &Pod) -> Timestamp {
    if let Some(time) = finish_time_from_containers(pod) {
        return time;
    }
    if let Some(time) = pod_condition(pod, "Ready")
        .filter(|condition| condition.status == "False")
        .and_then(|condition| condition.last_transition_time.as_ref())
    {
        return time.0;
    }
    if let Some(deleted) = &pod.metadata.deletion_timestamp {
        let grace = pod.metadata.deletion_grace_period_seconds.unwrap_or(0);
        return deleted
            .0
            .checked_sub(SignedDuration::from_secs(grace))
            .unwrap_or(deleted.0);
    }
    pod.metadata
        .creation_timestamp
        .as_ref()
        .map_or(Timestamp::MIN, |time| time.0)
}

/// How long an index must still wait for the replacement of `last_failed`, its latest
/// failed pod.
pub(super) fn remaining_time_per_index(last_failed: Option<&Pod>, now: Timestamp) -> Duration {
    let Some(last_failed) = last_failed else {
        return Duration::ZERO;
    };
    remaining_time_for_failures(
        index_absolute_failure_count(last_failed).saturating_add(1),
        Some(finished_time(last_failed)),
        now,
        DEFAULT_POD_FAILURE_BACKOFF,
        MAX_POD_FAILURE_BACKOFF,
    )
}

pub(super) fn remaining_time_for_failures(
    failures: i32,
    last_failure_time: Option<Timestamp>,
    now: Timestamp,
    default_backoff: Duration,
    max_backoff: Duration,
) -> Duration {
    let Some(last_failure_time) = last_failure_time.filter(|_| failures > 0) else {
        return Duration::ZERO;
    };
    let mut backoff = default_backoff;
    for _ in 1..failures {
        backoff = backoff.saturating_mul(2);
        if backoff >= max_backoff {
            backoff = max_backoff;
            break;
        }
    }
    let remaining = SignedDuration::try_from(backoff)
        .ok()
        .and_then(|backoff| backoff.checked_sub(now.duration_since(last_failure_time)))
        .unwrap_or(SignedDuration::MAX);
    Duration::try_from(remaining).unwrap_or(Duration::ZERO)
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::{Container, PodSpec};

    use super::*;
    use crate::job::tests::{at, pod};

    const T: i64 = 1_257_894_000;

    fn ms(offset: i64) -> Timestamp {
        at(T) + SignedDuration::from_millis(offset)
    }

    fn finished(times: &[i64]) -> Vec<Pod> {
        times
            .iter()
            .map(|offset| pod().container("main", Some(ms(*offset))).build())
            .collect()
    }

    #[test]
    fn a_record_counts_the_failures_after_the_last_success() {
        struct Case {
            name: &'static str,
            before: i32,
            succeeded: &'static [i64],
            failed: &'static [i64],
            want: (i32, Option<i64>),
        }
        let cases = [
            Case {
                name: "one new failure",
                before: 0,
                succeeded: &[],
                failed: &[0],
                want: (1, Some(0)),
            },
            Case {
                name: "two new failures",
                before: 0,
                succeeded: &[],
                failed: &[0, -1],
                want: (2, Some(0)),
            },
            Case {
                name: "two failures followed by success",
                before: 0,
                succeeded: &[0],
                failed: &[-2, -1],
                want: (0, None),
            },
            Case {
                name: "two failures, one success and two more failures",
                before: 0,
                succeeded: &[-2],
                failed: &[0, -4, -3, -1],
                want: (2, Some(0)),
            },
            Case {
                name: "failure count 2 and one new failure",
                before: 2,
                succeeded: &[],
                failed: &[0],
                want: (3, Some(0)),
            },
            Case {
                name: "success and failure at the same time",
                before: 0,
                succeeded: &[0],
                failed: &[0],
                want: (0, None),
            },
            Case {
                name: "nothing new",
                before: 0,
                succeeded: &[],
                failed: &[],
                want: (0, None),
            },
            Case {
                name: "one success",
                before: 3,
                succeeded: &[0],
                failed: &[],
                want: (0, None),
            },
        ];
        for case in cases {
            let (succeeded, failed) = (finished(case.succeeded), finished(case.failed));
            let before = BackoffRecord {
                failures_after_last_success: case.before,
                last_failure_time: None,
            };
            let after = before.after(
                &succeeded.iter().collect::<Vec<_>>(),
                &failed.iter().collect::<Vec<_>>(),
            );
            let want = BackoffRecord {
                failures_after_last_success: case.want.0,
                last_failure_time: case.want.1.map(ms),
            };
            assert_eq!(after, want, "{}", case.name);
        }
    }

    #[test]
    fn the_store_keeps_one_record_per_job() {
        let store = BackoffStore::default();
        assert_eq!(store.get("ns/job"), BackoffRecord::default());
        let record = BackoffRecord {
            failures_after_last_success: 2,
            last_failure_time: Some(at(T)),
        };
        store.update("ns/job", record);
        assert_eq!(store.get("ns/job"), record);
        assert_eq!(store.get("ns/other"), BackoffRecord::default());
        store.remove("ns/job");
        assert_eq!(store.get("ns/job"), BackoffRecord::default());
    }

    #[test]
    fn a_pod_finished_when_its_last_container_did_or_by_the_next_best_sign() {
        let now = at(T);
        let earlier = |secs: i64| now - SignedDuration::from_secs(secs);
        let stopped_without_time = || pod().exited("main", 0);
        let mut with_sidecar = pod().container("main", Some(earlier(1))).build();
        with_sidecar.spec = Some(PodSpec {
            init_containers: Some(vec![Container {
                name: "sidecar".into(),
                restart_policy: Some("Always".into()),
                ..Container::default()
            }]),
            ..PodSpec::default()
        });
        let sidecar_status = pod().container("sidecar", Some(now)).build();
        with_sidecar
            .status
            .as_mut()
            .unwrap()
            .init_container_statuses = sidecar_status.status.unwrap().container_statuses;
        let cases = [
            (
                "all containers terminated",
                pod()
                    .container("a", Some(earlier(1)))
                    .container("b", Some(now))
                    .container("c", Some(earlier(2)))
                    .build(),
                now,
            ),
            (
                "one container still runs: deletion timestamp",
                pod()
                    .container("a", Some(earlier(1)))
                    .container("b", None)
                    .container("c", Some(earlier(2)))
                    .deleted_at(now)
                    .build(),
                now,
            ),
            (
                "deletion timestamp less the grace period",
                pod().container("a", None).deleted_at(now).grace(30).build(),
                earlier(30),
            ),
            (
                "not ready since",
                stopped_without_time()
                    .condition("Ready", "False", Some(now))
                    .build(),
                now,
            ),
            (
                "a ready pod's condition says nothing",
                stopped_without_time()
                    .condition("Ready", "True", Some(earlier(30)))
                    .deleted_at(now)
                    .build(),
                now,
            ),
            (
                "creation",
                stopped_without_time().created_at(now).build(),
                now,
            ),
            ("sidecar stops last", with_sidecar, now),
        ];
        for (name, pod, want) in cases {
            assert_eq!(finished_time(&pod), want, "{name}");
        }
    }

    #[test]
    fn the_wait_doubles_with_each_failure_up_to_the_maximum() {
        let (default, max) = (Duration::from_secs(5), Duration::from_secs(700));
        for (name, failures, elapsed, want) in [
            ("no failures", 0, 0, 0),
            ("one failure just now", 1, 0, 5),
            ("one failure a second ago", 1, 1, 4),
            ("one failure, backoff over", 1, 5, 0),
            ("one failure, backoff long over", 1, 6, 0),
            ("three failures", 3, 0, 20),
            ("eight failures", 8, 0, 640),
            ("nine failures hit the maximum", 9, 0, 700),
        ] {
            let last = (failures > 0).then_some(at(T));
            let now = at(T + elapsed);
            assert_eq!(
                remaining_time_for_failures(failures, last, now, default, max),
                Duration::from_secs(want),
                "{name}"
            );
        }
    }

    #[test]
    fn an_index_waits_by_its_counted_and_ignored_failures() {
        let now = at(T);
        assert_eq!(remaining_time_per_index(None, now), Duration::ZERO);
        let two_counted = pod()
            .phase("Failed")
            .index_failure_count("2")
            .deleted_at(now)
            .build();
        assert_eq!(
            remaining_time_per_index(Some(&two_counted), now),
            Duration::from_secs(40)
        );
        let one_each = pod()
            .phase("Failed")
            .index_failure_count("1")
            .index_ignored_failure_count("1")
            .deleted_at(now)
            .build();
        assert_eq!(
            remaining_time_per_index(Some(&one_each), now),
            Duration::from_secs(40)
        );
    }
}
