//! How long changes take: durations sorted into the buckets of the upstream proxy, and the
//! times from a change of a pod or Service to the rules that follow it.

use std::collections::BTreeMap;

use serde::Deserialize;
use v8s_api::client::Object;
use v8s_api::time::Time;

use crate::cache::{SERVICE_NAME_LABEL, ServiceName};

const TRIGGER_TIME_ANNOTATION: &str = "endpoints.kubernetes.io/last-change-trigger-time";
/// Changes whose time is remembered until the rules are written. While the kernel refuses
/// rules for long, later ones are not counted.
const MAX_WAITING: usize = 10_000;

const SYNC_BOUNDS: [f64; 15] = [
    0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
    8.192, 16.384,
];

/// 0, 0.25 and 0.5 s, every second to 59 s, every 5 s to 115 s, every 30 s to 5 min.
const NETWORK_PROGRAMMING_BOUNDS: [f64; 81] = {
    let mut bounds = [0.0; 81];
    bounds[1] = 0.25;
    bounds[2] = 0.5;
    let mut i = 3;
    let mut next = 1_i32;
    while i < bounds.len() {
        bounds[i] = next as f64;
        next += match next {
            ..60 => 1,
            60..120 => 5,
            _ => 30,
        };
        i += 1;
    }
    bounds
};

/// Observed durations in seconds, counted by bucket.
#[derive(Debug, Clone, PartialEq)]
pub struct Durations {
    bounds: &'static [f64],
    /// One more than `bounds`, for what is above the last.
    counts: Box<[u64]>,
    sum: f64,
}

impl Durations {
    fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            counts: vec![0; bounds.len() + 1].into(),
            sum: 0.0,
        }
    }

    pub(crate) fn of_syncs() -> Self {
        Self::new(&SYNC_BOUNDS)
    }

    pub(crate) fn of_network_programming() -> Self {
        Self::new(&NETWORK_PROGRAMMING_BOUNDS)
    }

    pub(crate) fn observe(&mut self, seconds: f64) {
        let bucket = self.bounds.partition_point(|bound| *bound < seconds);
        self.counts[bucket] += 1;
        self.sum += seconds;
    }

    #[must_use]
    pub fn count(&self) -> u64 {
        self.counts.iter().sum()
    }

    #[must_use]
    pub const fn sum(&self) -> f64 {
        self.sum
    }

    pub(crate) const fn bounds(&self) -> &'static [f64] {
        self.bounds
    }

    pub(crate) fn counts(&self) -> &[u64] {
        &self.counts
    }
}

#[derive(Deserialize)]
struct Annotated {
    metadata: Annotations,
}

#[derive(Deserialize)]
struct Annotations {
    #[serde(default)]
    annotations: Option<BTreeMap<String, String>>,
}

fn trigger_time(slice: &Object) -> Option<Time> {
    let annotated: Annotated = serde_json::from_slice(&slice.bytes).ok()?;
    annotated
        .metadata
        .annotations?
        .get(TRIGGER_TIME_ANNOTATION)?
        .parse()
        .ok()
}

fn service_of(slice: &Object) -> ServiceName {
    let service = slice.meta.labels.get(SERVICE_NAME_LABEL);
    ServiceName::new(&slice.meta.namespace, service.unwrap_or_default())
}

/// The times of the changes that wait for their rules, as the EndpointSlice controller notes
/// them on the slices.
#[derive(Debug)]
pub(crate) struct Waiting {
    /// Seconds since the epoch. What changed before the proxy ran is not its delay.
    since: f64,
    changes: Vec<(ServiceName, Time)>,
}

impl Waiting {
    pub(crate) const fn new(now: f64) -> Self {
        Self {
            since: now,
            changes: Vec::new(),
        }
    }

    /// Whether the change that led to `slice` can be timed.
    pub(crate) fn is_timed(&self, slice: &Object) -> bool {
        trigger_time(slice).is_some_and(|time| time.unix() as f64 > self.since)
    }

    pub(crate) fn changed(&mut self, slice: &Object) {
        if self.changes.len() < MAX_WAITING
            && let Some(time) = trigger_time(slice)
            && time.unix() as f64 > self.since
        {
            self.changes.push((service_of(slice), time));
        }
    }

    /// A deleted slice still carries the time of the change before.
    pub(crate) fn deleted(&mut self, slice: &Object) {
        let service = service_of(slice);
        self.changes.retain(|(changed, _)| *changed != service);
    }

    /// The seconds each change took whose rules are in force at `now`.
    pub(crate) fn finish(&mut self, now: f64) -> Vec<f64> {
        self.changes
            .drain(..)
            .map(|(_, time)| now - time.unix() as f64)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tests::{endpoint, object, slice};

    fn changed_at(service: &str, time: &str) -> Object {
        let slice = slice("ns", service, "p", 80, json!([endpoint("10.0.0.1", "n")]));
        let mut slice: serde_json::Value = serde_json::from_slice(&slice.bytes).unwrap();
        slice["metadata"]["annotations"] = json!({ TRIGGER_TIME_ANNOTATION: time });
        object(&slice)
    }

    #[test]
    fn the_buckets_are_those_of_the_upstream_proxy() {
        let bounds = NETWORK_PROGRAMMING_BOUNDS;
        assert_eq!(bounds[..5], [0.0, 0.25, 0.5, 1.0, 2.0]);
        assert_eq!(bounds[60..64], [58.0, 59.0, 60.0, 65.0]);
        assert_eq!(
            bounds[72..],
            [
                110.0, 115.0, 120.0, 150.0, 180.0, 210.0, 240.0, 270.0, 300.0
            ]
        );

        let mut syncs = Durations::of_syncs();
        for seconds in [0.001, 0.0011, 16.0, 17.0] {
            syncs.observe(seconds);
        }
        assert_eq!(syncs.count(), 4);
        assert_eq!(syncs.counts()[..3], [1, 1, 0]);
        assert_eq!(syncs.counts()[14..], [1, 1]);
    }

    #[test]
    fn only_changes_since_the_start_are_timed_and_deletions_are_not() {
        let start: Time = "2026-01-01T00:00:10Z".parse().unwrap();
        let mut waiting = Waiting::new(start.unix() as f64);
        waiting.changed(&changed_at("early", "2026-01-01T00:00:09Z"));
        waiting.changed(&changed_at("gone", "2026-01-01T00:00:12Z"));
        waiting.changed(&changed_at("late", "2026-01-01T00:00:12.5Z"));
        waiting.changed(&changed_at("odd", "yesterday"));
        waiting.deleted(&changed_at("gone", "2026-01-01T00:00:12Z"));
        let now = start.unix() as f64 + 5.0;
        assert_eq!(waiting.finish(now), [3.0]);
        assert!(waiting.finish(now).is_empty());
    }
}
