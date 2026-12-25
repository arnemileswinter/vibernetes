//! When the change happened that a Service's endpoints are written for. The service proxies
//! measure from it how long changes take to reach their rules.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, PoisonError};

use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use v8s_api::client::cache::ObjectKey;
use v8s_api::time::Time;

use super::pod::EndpointPod;

const TRIGGER_TIME_ANNOTATION: &str = "endpoints.kubernetes.io/last-change-trigger-time";

struct Seen {
    created: Option<Time>,
    pods: BTreeMap<Box<str>, Time>,
}

/// What was seen of each Service at its last sync: one entry per Service with a selector.
#[derive(Default)]
pub(crate) struct TriggerTimes(Mutex<HashMap<ObjectKey, Seen>>);

impl TriggerTimes {
    /// The earliest change since the last call for `service`, as far as the times on the
    /// objects tell.
    pub(crate) fn next(
        &self,
        service: &ObjectKey,
        created: Option<Time>,
        pods: &[EndpointPod],
    ) -> Option<Time> {
        let now = Seen {
            created,
            pods: pods
                .iter()
                .filter_map(|pod| Some((pod.name.clone(), pod.readiness_changed()?)))
                .collect(),
        };
        let mut services = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let earliest = match services.get(service) {
            None => now.created,
            Some(before) => now
                .pods
                .iter()
                .filter(|(pod, time)| before.pods.get(*pod).is_none_or(|last| last < *time))
                .map(|(_, time)| *time)
                .chain(now.created.filter(|_| before.created < now.created))
                .min(),
        };
        services.insert(service.clone(), now);
        earliest
    }

    pub(crate) fn forget(&self, service: &ObjectKey) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(service);
    }
}

/// Notes on an object that it is written for a change at `time`.
pub(crate) fn annotate(metadata: &mut ObjectMeta, time: Option<Time>) {
    let annotations = &mut metadata.annotations;
    match time {
        Some(time) => {
            annotations
                .get_or_insert_default()
                .insert(TRIGGER_TIME_ANNOTATION.to_owned(), time.to_string());
        }
        None => {
            if let Some(annotations) = annotations {
                annotations.remove(TRIGGER_TIME_ANNOTATION);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tests::{endpoint_pod, pod};
    use super::*;

    fn ready_since(name: &str, time: &str) -> EndpointPod {
        let mut pod = pod(name, "10.1.0.1", true);
        pod["status"]["conditions"][0]["lastTransitionTime"] = json!(time);
        endpoint_pod(&pod)
    }

    fn at(second: u32) -> String {
        format!("2026-01-01T00:00:{second:02}Z")
    }

    #[test]
    fn the_earliest_change_since_the_last_sync_counts() {
        let times = TriggerTimes::default();
        let key = ObjectKey::new("ns", "web");
        let created = Some(at(5).parse().unwrap());
        let next =
            |pods: &[EndpointPod]| times.next(&key, created, pods).map(|time| time.to_string());
        let (a, b) = (ready_since("a", &at(10)), ready_since("b", &at(20)));
        assert_eq!(next(std::slice::from_ref(&a)), Some(at(5)));
        assert_eq!(next(&[a.clone(), b]), Some(at(20)));
        let both = [ready_since("a", &at(40)), ready_since("b", &at(30))];
        assert_eq!(next(&both), Some(at(30)));
        assert_eq!(next(&both), None);
        // Nothing on the objects tells when a pod went away.
        assert_eq!(next(&[]), None);

        times.forget(&key);
        assert_eq!(next(&[a]), Some(at(5)));
    }

    #[test]
    fn an_object_carries_the_time_of_its_last_change_only() {
        let mut metadata = ObjectMeta::default();
        annotate(&mut metadata, None);
        assert_eq!(metadata.annotations, None);
        annotate(&mut metadata, Some(at(5).parse().unwrap()));
        assert_eq!(
            metadata.annotations.as_ref().unwrap()[TRIGGER_TIME_ANNOTATION],
            at(5)
        );
        annotate(&mut metadata, None);
        assert_eq!(metadata.annotations, Some(BTreeMap::new()));
    }
}
