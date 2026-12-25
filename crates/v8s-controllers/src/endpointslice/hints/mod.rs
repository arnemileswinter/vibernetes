//! Zone and node hints on endpoints, by which proxies keep traffic close: from the Service's
//! `trafficDistribution`, or from its topology annotation, which goes before the field.

mod topology;
mod traffic;

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::discovery::v1::{Endpoint, EndpointHints, EndpointSlice, ForZone};
use v8s_api::client::cache::ObjectKey;

pub(super) use self::topology::{TopologyCache, node_differs};
use self::traffic::Preference;
use super::{AddressType, Plan, ServiceView, endpoints_of, name_of};
use crate::framework::EventType;

const TOPOLOGY_MODE: &str = "service.kubernetes.io/topology-mode";
/// Counts instead of [`TOPOLOGY_MODE`] where both are set.
const TOPOLOGY_AWARE_HINTS: &str = "service.kubernetes.io/topology-aware-hints";

/// Something to tell the Service's owner about its hints.
#[derive(Debug, PartialEq)]
pub(super) struct HintEvent {
    pub(super) event_type: EventType,
    pub(super) reason: &'static str,
    pub(super) message: String,
}

impl HintEvent {
    fn enabled(address_type: AddressType) -> Self {
        Self {
            event_type: EventType::Normal,
            reason: "TopologyAwareHintsEnabled",
            message: format!(
                "Topology Aware Hints has been enabled, addressType: {}",
                address_type.as_str()
            ),
        }
    }

    fn disabled(why: &str, address_type: AddressType) -> Self {
        Self {
            event_type: EventType::Warning,
            reason: "TopologyAwareHintsDisabled",
            message: format!("{why}, addressType: {}", address_type.as_str()),
        }
    }
}

/// The slices of one address type while hints are put on them. An unchanged slice whose
/// hints have to change becomes one to update.
struct Slices<'a> {
    create: &'a mut Vec<EndpointSlice>,
    update: &'a mut Vec<EndpointSlice>,
    unchanged: Vec<&'a EndpointSlice>,
}

impl Slices<'_> {
    fn ready_endpoints(&self) -> usize {
        self.create
            .iter()
            .chain(&*self.update)
            .chain(self.unchanged.iter().copied())
            .flat_map(endpoints_of)
            .filter(|endpoint| is_ready(endpoint))
            .count()
    }

    /// Moves the unchanged slices that `is_right` refuses to those to update.
    fn update_unless(&mut self, mut is_right: impl FnMut(&EndpointSlice) -> bool) {
        let update = &mut *self.update;
        self.unchanged.retain(|slice| {
            let right = is_right(slice);
            if !right {
                update.push((*slice).clone());
            }
            right
        });
    }

    /// The endpoints of the slices that are written, those of new slices first.
    fn written(&mut self) -> impl Iterator<Item = &mut Endpoint> {
        self.create
            .iter_mut()
            .chain(self.update.iter_mut())
            .filter_map(|slice| slice.endpoints.as_mut())
            .flatten()
    }

    fn remove_hints(&mut self) {
        self.update_unless(|slice| endpoints_of(slice).iter().all(|e| e.hints.is_none()));
        for endpoint in self.written() {
            endpoint.hints = None;
        }
    }
}

fn is_ready(endpoint: &Endpoint) -> bool {
    endpoint.conditions.as_ref().and_then(|c| c.ready) == Some(true)
}

fn zone_hints(endpoint: &Endpoint) -> &[ForZone] {
    endpoint
        .hints
        .as_ref()
        .and_then(|hints| hints.for_zones.as_deref())
        .unwrap_or_default()
}

fn for_zone(zone: &str) -> EndpointHints {
    EndpointHints {
        for_zones: Some(vec![ForZone {
            name: zone.to_owned(),
        }]),
        ..EndpointHints::default()
    }
}

/// Whether the annotations ask for hints in proportion to the zones' CPUs.
fn is_topology_aware(annotations: Option<&BTreeMap<String, String>>) -> bool {
    annotations
        .and_then(|a| a.get(TOPOLOGY_AWARE_HINTS).or_else(|| a.get(TOPOLOGY_MODE)))
        .is_some_and(|mode| mode == "Auto" || mode == "auto")
}

fn traffic_distribution(service: &ServiceView) -> Option<&str> {
    let spec = service.service.spec.as_ref()?;
    spec.traffic_distribution.as_deref()
}

/// The values of the `topology` and `traffic_distribution` labels for the Service.
pub(super) fn metric_labels(service: &ServiceView) -> [&str; 2] {
    if is_topology_aware(service.service.metadata.annotations.as_ref()) {
        return ["Auto", ""];
    }
    let distribution = traffic_distribution(service).filter(|d| Preference::of(d).is_some());
    ["Disabled", distribution.unwrap_or_default()]
}

/// Puts the hints the Service asks for on the slices of one address type in `plan`, made for
/// the `existing` ones, and takes away those it does not ask for.
pub(super) fn assign(
    topology: &TopologyCache,
    service: &ServiceView,
    address_type: AddressType,
    existing: &[&EndpointSlice],
    plan: &mut Plan,
) {
    let changing: BTreeSet<&str> = plan
        .update
        .iter()
        .chain(&plan.delete)
        .map(name_of)
        .collect();
    let unchanged = existing
        .iter()
        .copied()
        .filter(|slice| !changing.contains(name_of(slice)))
        .collect();
    let mut slices = Slices {
        create: &mut plan.create,
        update: &mut plan.update,
        unchanged,
    };
    let key = service.key();
    if is_topology_aware(service.service.metadata.annotations.as_ref()) {
        let event = topology.add_hints(&key, address_type, &mut slices);
        plan.events.extend(event);
        return;
    }
    if topology.remove(&key, address_type) {
        plan.events.push(HintEvent::disabled(
            "Topology Aware Hints has been disabled",
            address_type,
        ));
    }
    match traffic_distribution(service).and_then(Preference::of) {
        Some(preference) => preference.add_hints(&mut slices),
        None => slices.remove_hints(),
    }
}

#[cfg(test)]
mod tests;
