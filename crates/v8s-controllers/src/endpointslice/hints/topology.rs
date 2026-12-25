//! Hints for the topology annotation: endpoints are shared out among the zones in proportion
//! to the CPUs of their nodes, which takes some endpoints away from their own zone.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use k8s_openapi::api::discovery::v1::{Endpoint, EndpointSlice};
use serde::Deserialize;
use v8s_api::client::Object;
use v8s_api::client::cache::ObjectKey;
use v8s_api::quantity::Quantity;

use super::{HintEvent, Slices, for_zone, is_ready, zone_hints};
use crate::endpointslice::{AddressType, LABEL_ZONE, endpoints_of};
use crate::framework::Informer;

/// How much more than its share of the traffic an endpoint may get.
const OVERLOAD_THRESHOLD: f64 = 0.2;

/// Nodes with one of these labels do not count: workloads are not meant for them.
const EXCLUDED_LABELS: [&str; 2] = [
    "node-role.kubernetes.io/control-plane",
    "node-role.kubernetes.io/master",
];

/// Endpoints by the zone they are hinted for.
pub(super) type ZoneCounts = BTreeMap<String, i64>;

/// Each zone's part of the cluster's CPUs.
pub(super) type CpuRatios = BTreeMap<String, f64>;

/// What a node contributes to the CPU ratios.
#[derive(Debug, PartialEq)]
struct NodeShare {
    excluded: bool,
    ready: bool,
    zone: String,
    cpu: Quantity,
}

impl NodeShare {
    fn of(node: &Object) -> Self {
        #[derive(Deserialize)]
        struct Wire {
            #[serde(default)]
            status: Option<NodeStatus>,
        }
        #[derive(Default, Deserialize)]
        struct NodeStatus {
            #[serde(default)]
            allocatable: Option<Allocatable>,
            #[serde(default)]
            conditions: Option<Vec<Condition>>,
        }
        #[derive(Deserialize)]
        struct Allocatable {
            #[serde(default)]
            cpu: Quantity,
        }
        #[derive(Deserialize)]
        struct Condition {
            #[serde(rename = "type")]
            type_: String,
            status: String,
        }
        let status = node
            .decode::<Wire>()
            .ok()
            .and_then(|wire| wire.status)
            .unwrap_or_default();
        let labels = &node.meta.labels;
        Self {
            excluded: EXCLUDED_LABELS.iter().any(|l| labels.contains_key(l)),
            ready: status
                .conditions
                .iter()
                .flatten()
                .find(|condition| condition.type_ == "Ready")
                .is_some_and(|condition| condition.status == "True"),
            zone: labels.get(LABEL_ZONE).unwrap_or_default().to_owned(),
            cpu: status.allocatable.map(|a| a.cpu).unwrap_or_default(),
        }
    }
}

/// Whether a change of a node changes what it contributes.
pub(in crate::endpointslice) fn node_differs(old: Option<&Object>, new: Option<&Object>) -> bool {
    old.map(NodeShare::of) != new.map(NodeShare::of)
}

/// `None` when a node lacks its zone or CPUs or when there are fewer than two zones: hints
/// would then lead traffic astray or be of no use.
pub(super) fn cpu_ratios(nodes: &[Object]) -> Option<CpuRatios> {
    let mut total = Quantity::default();
    let mut by_zone: BTreeMap<String, Quantity> = BTreeMap::new();
    for node in nodes.iter().map(NodeShare::of) {
        if node.excluded || !node.ready {
            continue;
        }
        if node.zone.is_empty() || node.cpu.is_zero() {
            return None;
        }
        total.add(&node.cpu);
        by_zone.entry(node.zone).or_default().add(&node.cpu);
    }
    let total = total.milli_value() as f64;
    (by_zone.len() >= 2).then(|| {
        by_zone
            .into_iter()
            .map(|(zone, cpu)| (zone, cpu.milli_value() as f64 / total))
            .collect()
    })
}

/// The endpoints a zone should have hints for.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(super) struct Allocation {
    pub(super) maximum: i64,
    pub(super) desired: f64,
}

/// The fewest endpoints that carry a zone's part of the traffic within the threshold.
fn minimum(endpoints: i64, ratio: f64) -> i64 {
    (endpoints as f64 * ratio * (1.0 / (1.0 + OVERLOAD_THRESHOLD))).ceil() as i64
}

/// Fails with the reason when no distribution keeps every zone within the threshold.
fn allocations(
    ratios: Option<&CpuRatios>,
    endpoints: i64,
) -> Result<BTreeMap<&str, Allocation>, String> {
    let ratios = ratios.ok_or(
        "Insufficient Node information: allocatable CPU or zone not specified on one or more nodes",
    )?;
    let zones = ratios.len();
    if zones as i64 > endpoints {
        return Err(format!(
            "Insufficient number of endpoints ({endpoints} endpoints, {zones} zones)"
        ));
    }
    let spare = endpoints - ratios.values().map(|r| minimum(endpoints, *r)).sum::<i64>();
    if spare < 0 {
        return Err(format!(
            "Unable to allocate minimum required endpoints to each zone without exceeding \
             overload threshold ({endpoints} endpoints, {zones} zones)"
        ));
    }
    Ok(ratios
        .iter()
        .map(|(zone, ratio)| {
            let minimum = minimum(endpoints, *ratio);
            let allocation = Allocation {
                maximum: minimum + spare,
                desired: (ratio * endpoints as f64).max(minimum as f64),
            };
            (zone.as_str(), allocation)
        })
        .collect())
}

/// The hints a slice adds to those `allocated`. `None` when they cannot stay: a ready
/// endpoint has none, a zone is not one to allocate to or would get more than its maximum.
pub(super) fn valid_hints(
    slice: &EndpointSlice,
    allocated: &ZoneCounts,
    allocations: &BTreeMap<&str, Allocation>,
) -> Option<ZoneCounts> {
    let mut counts = ZoneCounts::new();
    for endpoint in endpoints_of(slice).iter().filter(|e| is_ready(e)) {
        let zones = zone_hints(endpoint);
        if zones.is_empty() {
            return None;
        }
        for zone in zones {
            *counts.entry(zone.name.clone()).or_default() += 1;
        }
    }
    counts
        .iter()
        .all(|(zone, count)| {
            allocations.get(zone.as_str()).is_some_and(|allocation| {
                count + allocated.get(zone).copied().unwrap_or_default() <= allocation.maximum
            })
        })
        .then_some(counts)
}

/// The zone furthest from what it desires, by how many endpoints.
fn furthest<'a>(zones: &BTreeMap<&'a str, f64>) -> Option<(&'a str, f64)> {
    let mut furthest: Option<(&'a str, f64)> = None;
    for (zone, distance) in zones {
        if *distance > furthest.map_or(0.0, |(_, d)| d) {
            furthest = Some((*zone, *distance));
        }
    }
    furthest
}

/// How many endpoints zones should give away and how many others should receive.
pub(super) fn exchange<'a>(
    allocations: &BTreeMap<&'a str, Allocation>,
    allocated: &ZoneCounts,
) -> (BTreeMap<&'a str, i64>, BTreeMap<&'a str, i64>) {
    let mut surplus = BTreeMap::new();
    let mut shortage = BTreeMap::new();
    for (zone, allocation) in allocations {
        let has = allocated.get(*zone).copied().unwrap_or_default() as f64;
        if has > allocation.desired {
            surplus.insert(*zone, has - allocation.desired);
        } else if has < allocation.desired {
            shortage.insert(*zone, allocation.desired - has);
        }
    }
    let mut giving = BTreeMap::new();
    let mut receiving = BTreeMap::new();
    while let (Some((giver, gives)), Some((receiver, receives))) =
        (furthest(&surplus), furthest(&shortage))
    {
        // The own zone is preferred to a distribution that is only a little better.
        if (gives < 1.0 && receives < 1.0) || gives < 0.5 || receives < 0.5 {
            break;
        }
        surplus.insert(giver, gives - 1.0);
        shortage.insert(receiver, receives - 1.0);
        *giving.entry(giver).or_default() += 1;
        *receiving.entry(receiver).or_default() += 1;
    }
    (giving, receiving)
}

/// Hints endpoints of the `giving` zones for the `receiving` ones and returns by how much
/// that changes each zone's count.
pub(super) fn redistribute<'a>(
    endpoints: impl Iterator<Item = &'a mut Endpoint>,
    mut giving: BTreeMap<&str, i64>,
    mut receiving: BTreeMap<&str, i64>,
) -> ZoneCounts {
    let mut changes = ZoneCounts::new();
    for endpoint in endpoints.filter(|e| is_ready(e)) {
        let Some(mut receiver) = receiving.first_entry() else {
            break;
        };
        let Some(zone) = endpoint.zone.as_deref() else {
            continue;
        };
        let Some(left) = giving.get_mut(zone).filter(|left| **left > 0) else {
            continue;
        };
        *left -= 1;
        *changes.entry(zone.to_owned()).or_default() -= 1;
        *changes.entry((*receiver.key()).to_owned()).or_default() += 1;
        endpoint.hints = Some(for_zone(receiver.key()));
        *receiver.get_mut() -= 1;
        if *receiver.get() <= 0 {
            receiver.remove();
        }
    }
    changes
}

/// Whether a zone has fewer endpoints than carry its part of the traffic within the
/// threshold.
pub(super) fn is_overloaded(hinted: &ZoneCounts, ratios: Option<&CpuRatios>) -> bool {
    if hinted.is_empty() {
        return false;
    }
    let Some(ratios) = ratios else {
        return true;
    };
    let endpoints: i64 = hinted.values().sum();
    ratios.iter().any(|(zone, ratio)| {
        hinted
            .get(zone)
            .is_none_or(|count| *count < minimum(endpoints, *ratio))
    })
}

#[derive(Default)]
struct State {
    /// `None` while the nodes do not allow for hints.
    ratios: Option<CpuRatios>,
    /// The hints of each Service that has some, by address type.
    hinted: BTreeMap<ObjectKey, BTreeMap<AddressType, ZoneCounts>>,
    /// The Services that were told that they have hints.
    enabled: BTreeSet<ObjectKey>,
}

/// How the nodes' CPUs and the hinted endpoints are spread over the zones. Holds one entry
/// per Service with the annotation.
#[derive(Default)]
pub(in crate::endpointslice) struct TopologyCache {
    state: Mutex<State>,
    nodes_changed: AtomicBool,
    /// Held while the ratios are computed, so that no sync goes on with outdated ones.
    computing: Mutex<()>,
}

impl TopologyCache {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes note that the nodes have to be looked at again. Returns a Service whose sync
    /// should do that; without one that has hints it can wait for the next sync of any.
    pub(in crate::endpointslice) fn nodes_changed(&self) -> Option<ObjectKey> {
        self.nodes_changed.store(true, Ordering::SeqCst);
        self.state().hinted.keys().next().cloned()
    }

    /// Whether the nodes changed since the hints of `service` were worked out.
    pub(in crate::endpointslice) fn is_behind(&self, service: &ObjectKey) -> bool {
        self.state().hinted.contains_key(service) && self.nodes_changed.load(Ordering::SeqCst)
    }

    /// Takes in the nodes if they changed. Returns the Services whose hints now overload a
    /// zone.
    pub(in crate::endpointslice) fn follow(&self, nodes: &Informer) -> Vec<ObjectKey> {
        let _computing = self
            .computing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !self.nodes_changed.swap(false, Ordering::SeqCst) {
            return Vec::new();
        }
        let ratios = cpu_ratios(&nodes.list());
        let mut state = self.state();
        state.ratios = ratios;
        state
            .hinted
            .iter()
            .filter(|(_, by_type)| {
                by_type
                    .values()
                    .any(|hinted| is_overloaded(hinted, state.ratios.as_ref()))
            })
            .map(|(service, _)| service.clone())
            .collect()
    }

    /// Drops what is known of the hints of one address type. Returns whether the Service had
    /// been told that it has hints.
    pub(in crate::endpointslice) fn remove(
        &self,
        service: &ObjectKey,
        address_type: AddressType,
    ) -> bool {
        let mut state = self.state();
        if let Some(by_type) = state.hinted.get_mut(service) {
            by_type.remove(&address_type);
            if by_type.is_empty() {
                state.hinted.remove(service);
            }
        }
        state.enabled.remove(service)
    }

    pub(in crate::endpointslice) fn forget(&self, service: &ObjectKey) {
        let mut state = self.state();
        state.hinted.remove(service);
        state.enabled.remove(service);
    }

    /// Hints every ready endpoint for a zone, or takes away all hints where that is not
    /// possible. Returns what there is to tell about it.
    pub(super) fn add_hints(
        &self,
        service: &ObjectKey,
        address_type: AddressType,
        slices: &mut Slices<'_>,
    ) -> Option<HintEvent> {
        let ratios = self.state().ratios.clone();
        match hint_all(ratios.as_ref(), slices) {
            Ok(hinted) => {
                let mut state = self.state();
                state
                    .hinted
                    .entry(service.clone())
                    .or_default()
                    .insert(address_type, hinted);
                state
                    .enabled
                    .insert(service.clone())
                    .then(|| HintEvent::enabled(address_type))
            }
            Err(why) => {
                slices.remove_hints();
                self.remove(service, address_type);
                Some(HintEvent::disabled(&why, address_type))
            }
        }
    }

    #[cfg(test)]
    pub(super) fn with(ratios: Option<CpuRatios>, hinted: &[(ObjectKey, ZoneCounts)]) -> Self {
        let cache = Self::default();
        let mut state = cache.state();
        state.ratios = ratios;
        for (service, counts) in hinted {
            let by_type = BTreeMap::from([(AddressType::IPv4, counts.clone())]);
            state.hinted.insert(service.clone(), by_type);
            state.enabled.insert(service.clone());
        }
        drop(state);
        cache
    }

    #[cfg(test)]
    pub(super) fn hinted(&self, service: &ObjectKey) -> BTreeMap<AddressType, ZoneCounts> {
        self.state()
            .hinted
            .get(service)
            .cloned()
            .unwrap_or_default()
    }
}

/// Fails with the reason, and with some hints possibly set, when not every zone can get its
/// share.
fn hint_all(ratios: Option<&CpuRatios>, slices: &mut Slices<'_>) -> Result<ZoneCounts, String> {
    let endpoints = i64::try_from(slices.ready_endpoints()).unwrap_or(i64::MAX);
    let allocations = allocations(ratios, endpoints)?;

    let mut hinted = ZoneCounts::new();
    slices.update_unless(|slice| {
        let Some(counts) = valid_hints(slice, &hinted, &allocations) else {
            return false;
        };
        for (zone, count) in counts {
            *hinted.entry(zone).or_default() += count;
        }
        true
    });

    for endpoint in slices.written() {
        endpoint.hints = None;
        if !is_ready(endpoint) {
            continue;
        }
        let Some(zone) = endpoint.zone.as_deref().filter(|zone| !zone.is_empty()) else {
            return Err("One or more endpoints do not have a zone specified".to_owned());
        };
        *hinted.entry(zone.to_owned()).or_default() += 1;
        endpoint.hints = Some(for_zone(zone));
    }

    let (giving, receiving) = exchange(&allocations, &hinted);
    for (zone, change) in redistribute(slices.written(), giving, receiving) {
        *hinted.entry(zone).or_default() += change;
    }
    Ok(hinted)
}
