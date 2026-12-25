//! The `endpoint_slice_controller_*` metrics, under the upstream names. Upstream's `changes`
//! is left out: it is hidden there in favour of `changes_total`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};

use v8s_api::client::cache::ObjectKey;
use v8s_metrics::{CounterVec, GaugeVec, Group, HistogramVec};

use super::SyncError;

/// `PreferClose`, `PreferSameZone` and `PreferSameNode`.
const DISTRIBUTIONS: usize = 3;

/// Buckets for numbers of endpoints.
pub(crate) const ENDPOINT_COUNTS: &[f64] = &[
    2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0, 512.0, 1024.0, 2048.0, 4096.0, 8192.0, 16384.0,
    32768.0,
];

static ENDPOINTS_ADDED: HistogramVec<0> = HistogramVec::new(
    "endpoint_slice_controller_endpoints_added_per_sync",
    "Number of endpoints added on each Service sync",
    [],
    1,
    ENDPOINT_COUNTS,
);
static ENDPOINTS_REMOVED: HistogramVec<0> = HistogramVec::new(
    "endpoint_slice_controller_endpoints_removed_per_sync",
    "Number of endpoints removed on each Service sync",
    [],
    1,
    ENDPOINT_COUNTS,
);
static ENDPOINTS_DESIRED: GaugeVec<0> = GaugeVec::new(
    "endpoint_slice_controller_endpoints_desired",
    "Number of endpoints desired",
    [],
    1,
    (),
);
static SLICES: GaugeVec<0> = GaugeVec::new(
    "endpoint_slice_controller_num_endpoint_slices",
    "Number of EndpointSlices",
    [],
    1,
    (),
);
static DESIRED_SLICES: GaugeVec<0> = GaugeVec::new(
    "endpoint_slice_controller_desired_endpoint_slices",
    "Number of EndpointSlices that would exist with perfect endpoint allocation",
    [],
    1,
    (),
);
static CHANGES: CounterVec<1> = CounterVec::new(
    "endpoint_slice_controller_changes_total",
    "Number of EndpointSlice changes",
    ["operation"],
    3,
    (),
);
static SLICES_CHANGED: HistogramVec<2> = HistogramVec::new(
    "endpoint_slice_controller_endpointslices_changed_per_sync",
    "Number of EndpointSlices changed on each Service sync",
    ["topology", "traffic_distribution"],
    // By the annotation, by neither, and by each distribution.
    2 + DISTRIBUTIONS,
    &[
        0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
    ],
);
static SYNCS: CounterVec<1> = CounterVec::new(
    "endpoint_slice_controller_syncs",
    "Number of EndpointSlice syncs",
    ["result"],
    3,
    (),
);
static SERVICES_BY_DISTRIBUTION: GaugeVec<1> = GaugeVec::new(
    "endpoint_slice_controller_services_count_by_traffic_distribution",
    "Number of Services using some specific trafficDistribution",
    ["traffic_distribution"],
    DISTRIBUTIONS,
    (),
);

pub(super) static FAMILIES: Families = Families {
    added: &ENDPOINTS_ADDED,
    removed: &ENDPOINTS_REMOVED,
    endpoints: &ENDPOINTS_DESIRED,
    slices: &SLICES,
    desired_slices: &DESIRED_SLICES,
};

pub static METRICS: Group = Group(&[
    &ENDPOINTS_ADDED,
    &ENDPOINTS_REMOVED,
    &ENDPOINTS_DESIRED,
    &SLICES,
    &DESIRED_SLICES,
    &CHANGES,
    &SLICES_CHANGED,
    &SYNCS,
    &SERVICES_BY_DISTRIBUTION,
]);

#[expect(
    clippy::cast_precision_loss,
    reason = "counts of endpoints, slices and Services"
)]
pub(crate) fn number(count: usize) -> f64 {
    count as f64
}

/// What a sync finds and does for the slices of an object, or one address type of them.
#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Measured {
    pub(crate) added: usize,
    pub(crate) removed: usize,
    pub(crate) endpoints: usize,
    pub(crate) slices: usize,
    /// As few slices as hold the endpoints.
    pub(crate) desired_slices: usize,
    /// Slices written, which only the slices of Services report.
    pub(crate) changed: usize,
}

impl Measured {
    /// Counts the endpoints wanted for one port set.
    pub(crate) fn want(&mut self, endpoints: usize, max_per_slice: usize) {
        self.endpoints += endpoints;
        self.desired_slices += endpoints.div_ceil(max_per_slice);
    }
}

pub(super) fn synced(result: &Result<(), SyncError>) {
    let result = match result {
        Ok(()) => "success",
        Err(SyncError::Stale) => "stale",
        Err(SyncError::Api(_)) => "error",
    };
    SYNCS.with(&[result]).inc();
}

/// A slice was written; `operation` is `create`, `update` or `delete`.
pub(super) fn wrote(operation: &str) {
    CHANGES.with(&[operation]).inc();
}

/// A sync wrote everything it planned. `labels` are those of [`super::hints::metric_labels`].
pub(super) fn applied(labels: &[&str; 2], measured: &[Measured]) {
    for part in measured {
        SLICES_CHANGED.with(labels).observe(number(part.changed));
    }
}

/// The metrics that both the slices of Services and those mirrored from Endpoints have.
pub(crate) struct Families {
    pub(crate) added: &'static HistogramVec<0>,
    pub(crate) removed: &'static HistogramVec<0>,
    pub(crate) endpoints: &'static GaugeVec<0>,
    pub(crate) slices: &'static GaugeVec<0>,
    pub(crate) desired_slices: &'static GaugeVec<0>,
}

/// The part of one Service or Endpoints object in the sums.
struct Part {
    endpoints: usize,
    slices: usize,
    desired_slices: usize,
    /// Empty where `trafficDistribution` has no effect.
    distribution: Box<str>,
}

impl Part {
    fn new(distribution: &str, measured: &[Measured]) -> Self {
        Self {
            endpoints: measured.iter().map(|m| m.endpoints).sum(),
            slices: measured.iter().map(|m| m.slices).sum(),
            desired_slices: measured.iter().map(|m| m.desired_slices).sum(),
            distribution: distribution.into(),
        }
    }
}

#[derive(Default)]
struct State {
    parts: HashMap<ObjectKey, Part>,
    endpoints: usize,
    slices: usize,
    desired_slices: usize,
    /// How many Services use each `trafficDistribution` seen so far.
    distributions: BTreeMap<Box<str>, usize>,
}

impl State {
    fn remove(&mut self, key: &ObjectKey) {
        let Some(old) = self.parts.remove(key) else {
            return;
        };
        self.endpoints -= old.endpoints;
        self.slices -= old.slices;
        self.desired_slices -= old.desired_slices;
        if let Some(count) = self.distributions.get_mut(&old.distribution) {
            *count -= 1;
        }
    }

    fn insert(&mut self, key: &ObjectKey, part: Part) {
        self.remove(key);
        self.endpoints += part.endpoints;
        self.slices += part.slices;
        self.desired_slices += part.desired_slices;
        if !part.distribution.is_empty() {
            *self
                .distributions
                .entry(part.distribution.clone())
                .or_default() += 1;
        }
        self.parts.insert(key.clone(), part);
    }

    fn publish(&self, families: &Families) {
        families.endpoints.get().set(number(self.endpoints));
        families.slices.get().set(number(self.slices));
        families
            .desired_slices
            .get()
            .set(number(self.desired_slices));
        for (distribution, services) in &self.distributions {
            SERVICES_BY_DISTRIBUTION
                .with(&[distribution])
                .set(number(*services));
        }
    }
}

/// The sums behind the gauges of a controller, which are zero again once a controller that no
/// longer leads is dropped.
pub(crate) struct Totals {
    families: &'static Families,
    state: Mutex<State>,
}

impl Totals {
    pub(crate) fn new(families: &'static Families) -> Self {
        Self {
            families,
            state: Mutex::default(),
        }
    }

    /// Takes in what a sync of the object `key` found.
    pub(crate) fn planned(&self, key: &ObjectKey, distribution: &str, measured: &[Measured]) {
        for part in measured {
            self.families.added.get().observe(number(part.added));
            self.families.removed.get().observe(number(part.removed));
        }
        let mut state = self.lock();
        state.insert(key, Part::new(distribution, measured));
        state.publish(self.families);
    }

    pub(crate) fn forget(&self, key: &ObjectKey) {
        let mut state = self.lock();
        state.remove(key);
        state.publish(self.families);
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Totals {
    fn drop(&mut self) {
        let mut state = self.lock();
        let seen = std::mem::take(&mut state.distributions);
        *state = State {
            distributions: seen.into_keys().map(|name| (name, 0)).collect(),
            ..State::default()
        };
        state.publish(self.families);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> ObjectKey {
        ObjectKey::new("ns1", name)
    }

    /// From the endpoints and slices of each port set.
    fn measured(port_sets: &[(usize, usize)]) -> [Measured; 1] {
        let mut measured = Measured::default();
        for (endpoints, slices) in port_sets {
            measured.want(*endpoints, 100);
            measured.slices += slices;
        }
        [measured]
    }

    /// Desired slices, slices and endpoints.
    fn sums(state: &State) -> (usize, usize, usize) {
        (state.desired_slices, state.slices, state.endpoints)
    }

    #[test]
    fn endpoints_and_slices_are_summed_over_the_services() {
        let mut state = State::default();
        let efficient = measured(&[(45, 1), (35, 1)]);
        let inefficient = measured(&[(12, 5), (18, 8)]);
        state.insert(&key("svc1"), Part::new("", &inefficient));
        assert_eq!(sums(&state), (2, 13, 30));
        state.insert(&key("svc2"), Part::new("", &efficient));
        assert_eq!(sums(&state), (4, 15, 110));
        state.insert(&key("svc3"), Part::new("", &inefficient));
        assert_eq!(sums(&state), (6, 28, 140));
        state.insert(&key("svc1"), Part::new("", &efficient));
        assert_eq!(sums(&state), (6, 17, 190));
        state.remove(&key("svc3"));
        assert_eq!(sums(&state), (4, 4, 160));
        state.remove(&key("svc3"));
        assert_eq!(sums(&state), (4, 4, 160));
    }

    #[test]
    fn both_address_types_of_a_service_count() {
        let mut state = State::default();
        let [v4] = measured(&[(150, 2)]);
        let v6 = Measured {
            slices: 1,
            desired_slices: 1,
            ..Measured::default()
        };
        state.insert(&key("svc1"), Part::new("", &[v4, v6]));
        assert_eq!(sums(&state), (3, 3, 150));
    }

    #[test]
    fn services_are_counted_by_traffic_distribution() {
        let mut state = State::default();
        // Each step sets the distribution of a Service, or forgets the Service.
        type Step<'a> = (&'a str, Option<&'a str>, &'a [(&'a str, usize)]);
        let steps: [Step<'_>; 9] = [
            ("svc1", Some("PreferClose"), &[("PreferClose", 1)]),
            ("svc1", Some("PreferClose"), &[("PreferClose", 1)]),
            ("svc2", Some("PreferClose"), &[("PreferClose", 2)]),
            (
                "svc3",
                Some("PreferSameZone"),
                &[("PreferClose", 2), ("PreferSameZone", 1)],
            ),
            (
                "svc4",
                Some(""),
                &[("PreferClose", 2), ("PreferSameZone", 1)],
            ),
            (
                "svc2",
                Some("PreferSameNode"),
                &[
                    ("PreferClose", 1),
                    ("PreferSameNode", 1),
                    ("PreferSameZone", 1),
                ],
            ),
            (
                "svc3",
                None,
                &[
                    ("PreferClose", 1),
                    ("PreferSameNode", 1),
                    ("PreferSameZone", 0),
                ],
            ),
            (
                "svc1",
                Some(""),
                &[
                    ("PreferClose", 0),
                    ("PreferSameNode", 1),
                    ("PreferSameZone", 0),
                ],
            ),
            (
                "svc2",
                Some(""),
                &[
                    ("PreferClose", 0),
                    ("PreferSameNode", 0),
                    ("PreferSameZone", 0),
                ],
            ),
        ];
        for (step, (service, distribution, expected)) in steps.into_iter().enumerate() {
            match distribution {
                Some(distribution) => {
                    state.insert(&key(service), Part::new(distribution, &[]));
                }
                None => state.remove(&key(service)),
            }
            let counts: Vec<(&str, usize)> = state
                .distributions
                .iter()
                .map(|(name, count)| (&**name, *count))
                .collect();
            assert_eq!(counts, expected, "step {step}");
        }
    }
}
