//! Node resources that devices take: a device can say that using it costs CPU, memory
//! or other resources of its node, as a share of the device itself (`mapping`) or as
//! overhead for each pod and container that uses it. [`entries`] turns the devices
//! allocated for a pod's claims into what the pod's status then says the pod and its
//! containers use beyond their spec, [`PodShape::demand`] is what the pod asks of its
//! node with them, [`PodShape::covered`] and [`lacking`] are the checks a node passes.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use v8s_api::quantity::{Format, Quantity};

use super::api;
use crate::model::NodeInfo;
use crate::resources::{
    Lifetime, Resources, add_list, is_supported_pod_level_resource, peak, pod_level_overrides,
};
use crate::view::{self, ResourceList};

/// The feature a node declares when it applies what a pod's status says it uses
/// beyond its spec.
pub const NODE_FEATURE: &str = "DRAExtraNodeAllocatableResources";
const NODE_FEATURE_GATE: &str = "DRANodeAllocatableResources";

/// Why a node that does not declare [`NODE_FEATURE`] cannot take the pod.
#[must_use]
pub fn undeclared() -> String {
    format!(
        "node does not declare the {NODE_FEATURE} feature (requires a kubelet with the \
         {NODE_FEATURE_GATE} feature gate enabled)"
    )
}

/// What the pod, or one of its containers, uses of the node beyond its spec.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    /// Empty for the pod's entry.
    pub container: Box<str>,
    pub requests: ResourceList,
    pub limits: ResourceList,
}

impl Entry {
    /// As an item of `pod.status.extraNodeAllocatableResources`.
    #[must_use]
    pub fn json(&self) -> Value {
        let mut entry = json!({"containerName": &*self.container});
        for (field, list) in [("requests", &self.requests), ("limits", &self.limits)] {
            if !list.is_empty() {
                entry[field] = json!(list);
            }
        }
        entry
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Container {
    name: Box<str>,
    lifetime: Lifetime,
    requests: ResourceList,
    limits: ResourceList,
    /// The pod's name for a claim the container uses and the request of it, empty for
    /// all of the claim.
    claims: Vec<(Box<str>, Box<str>)>,
}

/// What of a pod the resources its devices take depend on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodShape {
    /// Init containers first, each kind in the pod's order.
    containers: Vec<Container>,
    /// Requests and limits the pod sets for all its containers together.
    pod_level: Option<(ResourceList, ResourceList)>,
    /// The entries the pod's status has.
    recorded: Vec<Entry>,
}

impl PodShape {
    pub(crate) fn of(pod: &view::Pod) -> Self {
        let container = |container: &view::Container, init: bool| Container {
            name: container.name.as_str().into(),
            lifetime: Lifetime::of(container, init),
            requests: container.resources.requests.clone(),
            limits: container.resources.limits.clone(),
            claims: container
                .resources
                .claims
                .iter()
                .map(|claim| (claim.name.as_str().into(), claim.request.as_str().into()))
                .collect(),
        };
        let spec = &pod.spec;
        let init = spec.init_containers.iter().map(|c| container(c, true));
        let regular = spec.containers.iter().map(|c| container(c, false));
        Self {
            containers: init.chain(regular).collect(),
            pod_level: spec
                .resources
                .as_ref()
                .map(|resources| (resources.requests.clone(), resources.limits.clone())),
            recorded: pod
                .status
                .extra_node_allocatable_resources
                .iter()
                .map(|entry| Entry {
                    container: entry.container_name.as_str().into(),
                    requests: entry.requests.clone(),
                    limits: entry.limits.clone(),
                })
                .collect(),
        }
    }

    /// Whether the pod's status has entries, which a pod without a node has from an
    /// attempt that failed.
    #[must_use]
    pub fn has_recorded(&self) -> bool {
        !self.recorded.is_empty()
    }

    // What of the pod entry's requests the pod's requests count: all but the resources
    // the pod sets for its containers together, which then include them.
    fn counted(&self, entries: &[Entry]) -> Resources {
        let Some(pod_entry) = entries.iter().find(|entry| entry.container.is_empty()) else {
            return Resources::default();
        };
        let mut counted = pod_entry.requests.clone();
        if let Some((requests, _)) = &self.pod_level {
            counted.retain(|name, _| !pod_level_overrides(requests, name));
        }
        Resources::from_list(&counted)
    }

    /// What the pod asks of its node with `entries` in place of those its status has;
    /// `requests` is what it asks as it is.
    #[must_use]
    pub fn demand(&self, requests: &Resources, entries: &[Entry]) -> Resources {
        let mut demand = requests.clone();
        demand.sub(&self.counted(&self.recorded));
        demand.add(&self.counted(entries));
        demand
    }

    fn peak_of(&self, of: impl Fn(&Container) -> ResourceList) -> ResourceList {
        peak(self.containers.iter().map(|c| (c.lifetime, of(c))))
    }

    // How much the container entries' requests raise the peak of what the spec says.
    fn peak_increase(
        &self,
        spec: impl Fn(&Container) -> &ResourceList,
        extra: &BTreeMap<&str, ResourceList>,
    ) -> ResourceList {
        let spec_peak = self.peak_of(|container| spec(container).clone());
        let total_peak = self.peak_of(|container| {
            let mut total = spec(container).clone();
            if let Some(extra) = extra.get(&*container.name) {
                add_list(&mut total, extra);
            }
            total
        });
        let mut increase = ResourceList::new();
        for name in extra.values().flat_map(BTreeMap::keys) {
            let mut raised = total_peak.get(name).cloned().unwrap_or_default();
            if let Some(before) = spec_peak.get(name) {
                raised.sub(before);
            }
            increase.insert(name.clone(), raised);
        }
        increase
    }

    /// Whether what the pod sets for all its containers together still covers them
    /// with `entries`: the API server checked it against the spec alone.
    ///
    /// # Errors
    /// With upstream's words for the first resource that is not covered.
    pub fn covered(&self, entries: &[Entry]) -> Result<(), String> {
        let Some((pod_requests, pod_limits)) = &self.pod_level else {
            return Ok(());
        };
        let entry = |container: &str| entries.iter().find(|entry| &*entry.container == container);
        let Some(pod_entry) = entry("") else {
            return Ok(());
        };
        let mut requests = self.peak_of(|container| container.requests.clone());
        add_list(&mut requests, &pod_entry.requests);
        for (name, pod_request) in pod_requests {
            let exceeds = requests.get(name).is_some_and(|sum| sum > pod_request);
            if is_supported_pod_level_resource(name) && exceeds {
                return Err(format!(
                    "pod level request for {name} is insufficient to cover the aggregated \
                     container and node-allocatable DRA requests"
                ));
            }
        }
        if pod_limits.is_empty() {
            return Ok(());
        }
        let mut limits = self.peak_of(|container| container.limits.clone());
        add_list(&mut limits, &pod_entry.limits);
        for (name, sum) in &limits {
            let exceeds = pod_limits.get(name).is_some_and(|limit| sum > limit);
            if name.starts_with("hugepages-") && exceeds {
                return Err(format!(
                    "pod level limit for {name} is insufficient to cover the aggregated \
                     container and node-allocatable DRA limits"
                ));
            }
        }
        for container in &self.containers {
            let extra = entry(&container.name).map(|entry| &entry.limits);
            for (name, limit) in &container.limits {
                let Some(pod_limit) = pod_limits.get(name) else {
                    continue;
                };
                if name.starts_with("hugepages-") {
                    continue;
                }
                let mut effective = limit.clone();
                if let Some(extra) = extra.and_then(|extra| extra.get(name)) {
                    effective.add(extra);
                }
                if effective > *pod_limit {
                    return Err(format!(
                        "pod level limit for {name} is insufficient to cover the limit and \
                         DRA overhead for container {}",
                        container.name
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Which containers use the devices of a claim.
#[derive(Debug, Clone, Copy)]
pub enum Users<'a> {
    /// Those that name the claim, by one of the names the pod has for it.
    Naming(&'a [&'a str]),
    /// For the claim made for the pod's extended resources: request and container.
    Mapped(&'a [(&'a str, &'a str)]),
}

/// A claim of the pod with the devices it has, or gets with the placement.
#[derive(Debug, Clone, Copy)]
pub struct Use<'a> {
    pub uid: &'a str,
    /// `<namespace>/<name>`, for errors.
    pub claim: &'a str,
    pub results: &'a [api::DeviceRequestAllocationResult],
    pub users: Users<'a>,
}

// The value under a qualified name, the spelling with the domain first.
fn lookup<'a>(
    consumed: &'a BTreeMap<String, Quantity>,
    key: &str,
    driver: &str,
) -> Option<&'a Quantity> {
    match key.split_once('/') {
        Some((domain, id)) => consumed
            .get(key)
            .or_else(|| consumed.get(id).filter(|_| domain == driver)),
        None => consumed
            .get(&format!("{driver}/{key}"))
            .or_else(|| consumed.get(key)),
    }
}

fn add(list: &mut ResourceList, name: &str, quantity: &Quantity) {
    match list.get_mut(name) {
        Some(sum) => sum.add(quantity),
        None => {
            list.insert(name.to_owned(), quantity.clone());
        }
    }
}

// What one allocated device takes through a mapping.
fn mapped(
    resource: &str,
    mapping: &api::NodeAllocatableMapping,
    result: &api::DeviceRequestAllocationResult,
    claim: &str,
) -> Result<Option<Quantity>, String> {
    let device = &result.device;
    let Some(key) = mapping.capacity_key.as_deref().filter(|key| !key.is_empty()) else {
        return Ok(mapping.device_multiplier.clone());
    };
    let Some(consumed) = &result.consumed_capacity else {
        return Err(format!(
            "claim {claim}, device {device}: ConsumedCapacity is nil, but Capacity key \
             '{key}' is set in NodeAllocatableResources for resource {resource}"
        ));
    };
    // A capacity the allocation does not consume: the mapping is not about it.
    let Some(consumed) = lookup(consumed, key, &result.driver) else {
        return Ok(None);
    };
    if consumed.sign() < 0 {
        return Err(format!(
            "claim {claim}, device {device}: ConsumedCapacity for capacity key '{key}' must \
             not be negative, got {consumed}"
        ));
    }
    let mut taken = consumed.clone();
    let one = Quantity::new(1, Format::DecimalSI);
    if let Some(multiplier) = mapping.capacity_multiplier.as_ref().filter(|m| **m != one) {
        taken.mul(multiplier);
    }
    if taken.sign() < 0 {
        return Err(format!(
            "claim {claim}, device {device}: computed node-allocatable footprint for \
             resource {resource} must not be negative, got {taken}"
        ));
    }
    Ok(Some(taken))
}

// The devices of a claim that the same containers use.
#[derive(Default)]
struct Group {
    /// Mappings and overhead per pod: taken once.
    pod: ResourceList,
    /// Overhead per container: taken by each container of the group.
    container: ResourceList,
}

fn users<'a>(
    pod: &'a PodShape,
    used: &Use<'_>,
    result: &api::DeviceRequestAllocationResult,
) -> Vec<&'a str> {
    let mut names: Vec<&str> = match used.users {
        Users::Mapped(mappings) => {
            let serving = mappings.iter().filter(|(request, _)| *request == result.request);
            let named = |name: &str| pod.containers.iter().find(|c| &*c.name == name);
            serving
                .filter_map(|(_, container)| named(container))
                .map(|container| &*container.name)
                .collect()
        }
        Users::Naming(pod_names) => {
            // Containers name main requests: a device of "gpu/large" belongs to "gpu".
            let request = result.request.split('/').next().unwrap_or_default();
            let uses = |(name, wanted): &(Box<str>, Box<str>)| {
                pod_names.contains(&&**name) && (wanted.is_empty() || &**wanted == request)
            };
            let using = pod.containers.iter().filter(|c| c.claims.iter().any(uses));
            using.map(|container| &*container.name).collect()
        }
    };
    names.sort_unstable();
    names.dedup();
    names
}

/// What the pod's status is to say for these claims: the pod's entry first, then one
/// for each container with devices that take node resources, in the pod's order;
/// nothing when no device takes any. `device` tells what a device takes; devices
/// allocated for administrative access take nothing.
///
/// # Errors
/// When an allocation lacks what a device's mapping refers to.
pub fn entries<'d>(
    pod: &PodShape,
    uses: &[Use<'_>],
    device: impl Fn(&api::DeviceRequestAllocationResult) -> Option<&'d NodeAllocatable>,
) -> Result<Vec<Entry>, String> {
    let mut groups: BTreeMap<(&str, Vec<&str>), Group> = BTreeMap::new();
    for used in uses {
        for result in used.results {
            if result.admin_access == Some(true) {
                continue;
            }
            let Some(takes) = device(result) else {
                continue;
            };
            let group = groups.entry((used.uid, users(pod, used, result))).or_default();
            for (resource, taken) in takes {
                if let Some(mapping) = &taken.mapping
                    && let Some(quantity) = mapped(resource, mapping, result, used.claim)?
                {
                    add(&mut group.pod, resource, &quantity);
                }
                let overhead = taken.overhead.as_ref();
                if let Some(per_pod) = overhead.and_then(|o| o.per_pod.as_ref()) {
                    add(&mut group.pod, resource, per_pod);
                }
                if let Some(per_container) = overhead.and_then(|o| o.per_container.as_ref()) {
                    add(&mut group.container, resource, per_container);
                }
            }
        }
    }

    let mut shared = ResourceList::new();
    let mut requests: BTreeMap<&str, ResourceList> = BTreeMap::new();
    let mut limits: BTreeMap<&str, ResourceList> = BTreeMap::new();
    for ((_, containers), group) in &groups {
        add_list(&mut shared, &group.pod);
        for name in containers {
            add_list(requests.entry(*name).or_default(), &group.container);
            let limit = limits.entry(*name).or_default();
            add_list(limit, &group.container);
            // The container can use what the pod takes once. It is no request of the
            // container: each container of the group would count it again.
            add_list(limit, &group.pod);
        }
    }

    let mut lasting = ResourceList::new();
    let mut container_entries = Vec::new();
    for container in &pod.containers {
        let asked = requests.get(&*container.name);
        if container.lifetime != Lifetime::Init
            && let Some(asked) = asked
        {
            add_list(&mut lasting, asked);
        }
        if let Some(limits) = limits.get(&*container.name).filter(|l| !l.is_empty()) {
            container_entries.push(Entry {
                container: container.name.clone(),
                requests: asked.cloned().unwrap_or_default(),
                limits: limits.clone(),
            });
        }
    }
    // Whoever reads the entries adds the pod's to the peak of the spec. Part of what
    // an init container takes the spec of the containers after it may cover already,
    // so the pod's entry holds what the containers' entries add to that peak.
    let mut pod_requests = pod.peak_increase(|container| &container.requests, &requests);
    let mut pod_limits = pod.peak_increase(|container| &container.limits, &requests);
    for (name, request) in &mut pod_requests {
        if let Some(lasting) = lasting.get(name).filter(|lasting| **lasting > *request) {
            *request = lasting.clone();
        }
        let below = pod_limits.get(name).is_none_or(|limit| *request > *limit);
        if below {
            pod_limits.insert(name.clone(), request.clone());
        }
    }
    add_list(&mut pod_requests, &shared);
    add_list(&mut pod_limits, &shared);
    if pod_limits.is_empty() {
        return Ok(Vec::new());
    }
    let mut entries = vec![Entry {
        container: Box::default(),
        requests: pod_requests,
        limits: pod_limits,
    }];
    entries.extend(container_entries);
    Ok(entries)
}

/// What a device takes of its node, by resource and sorted by it.
pub type NodeAllocatable = [(Box<str>, api::NodeAllocatableResource)];

/// The resources of which the node has less left than `demand`, each with whether the
/// node has too little of it even when empty. Of the resources that are counted in
/// whole units only huge pages are looked at: the others are not the node's to give
/// to devices.
#[must_use]
pub fn lacking(demand: &Resources, node: &NodeInfo) -> Vec<(String, bool)> {
    let mut lacking = Vec::new();
    let mut check = |name: &str, wanted: i64, allocatable: i64, used: i64| {
        if wanted > allocatable - used {
            lacking.push((format!("Insufficient {name}"), wanted > allocatable));
        }
    };
    let (has, used) = (&node.allocatable, &node.requested);
    if demand.milli_cpu > 0 {
        check("cpu", demand.milli_cpu, has.milli_cpu, used.milli_cpu);
    }
    if demand.memory > 0 {
        check("memory", demand.memory, has.memory, used.memory);
    }
    if demand.ephemeral_storage > 0 {
        check(
            "ephemeral-storage",
            demand.ephemeral_storage,
            has.ephemeral_storage,
            used.ephemeral_storage,
        );
    }
    for (name, wanted) in &demand.scalar {
        if name.starts_with("hugepages-") {
            check(name, *wanted, has.scalar(name), used.scalar(name));
        }
    }
    lacking
}
