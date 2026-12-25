//! Resource vectors and the effective requests of a pod.

use std::collections::BTreeMap;

use v8s_api::quantity::{Format, Quantity};

use crate::view::{self, ResourceList};

pub const CPU: &str = "cpu";
pub const MEMORY: &str = "memory";
pub const EPHEMERAL_STORAGE: &str = "ephemeral-storage";
pub const PODS: &str = "pods";

/// What a container without a request counts as when nodes are scored.
pub const DEFAULT_MILLI_CPU_REQUEST: i64 = 100;
pub const DEFAULT_MEMORY_REQUEST: i64 = 200 * 1024 * 1024;

/// CPU in millicores, everything else in whole units.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resources {
    pub milli_cpu: i64,
    pub memory: i64,
    pub ephemeral_storage: i64,
    /// Extended, huge-page, attachable-volume and prefixed native resources.
    pub scalar: BTreeMap<Box<str>, i64>,
}

impl Resources {
    #[must_use]
    pub fn from_list(list: &ResourceList) -> Self {
        let mut resources = Self::default();
        for (name, quantity) in list {
            match name.as_str() {
                CPU => resources.milli_cpu = quantity.milli_value(),
                MEMORY => resources.memory = quantity.value(),
                EPHEMERAL_STORAGE => resources.ephemeral_storage = quantity.value(),
                name if is_scalar_resource_name(name) => {
                    resources.scalar.insert(name.into(), quantity.value());
                }
                _ => {}
            }
        }
        resources
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.milli_cpu == 0
            && self.memory == 0
            && self.ephemeral_storage == 0
            && self.scalar.is_empty()
    }

    #[must_use]
    pub fn scalar(&self, name: &str) -> i64 {
        self.scalar.get(name).copied().unwrap_or(0)
    }

    pub fn add(&mut self, other: &Self) {
        self.milli_cpu = self.milli_cpu.saturating_add(other.milli_cpu);
        self.memory = self.memory.saturating_add(other.memory);
        self.ephemeral_storage = self
            .ephemeral_storage
            .saturating_add(other.ephemeral_storage);
        for (name, value) in &other.scalar {
            let total = self.scalar.entry(name.clone()).or_default();
            *total = total.saturating_add(*value);
        }
    }

    pub fn sub(&mut self, other: &Self) {
        self.milli_cpu = self.milli_cpu.saturating_sub(other.milli_cpu);
        self.memory = self.memory.saturating_sub(other.memory);
        self.ephemeral_storage = self
            .ephemeral_storage
            .saturating_sub(other.ephemeral_storage);
        for (name, value) in &other.scalar {
            if let Some(total) = self.scalar.get_mut(&**name) {
                *total = total.saturating_sub(*value);
                if *total == 0 {
                    self.scalar.remove(&**name);
                }
            }
        }
    }
}

fn is_native_resource(name: &str) -> bool {
    !name.contains('/') || name.contains("kubernetes.io/")
}

#[must_use]
pub fn is_extended_resource_name(name: &str) -> bool {
    !is_native_resource(name) && !name.starts_with("requests.")
}

#[must_use]
pub fn is_scalar_resource_name(name: &str) -> bool {
    is_extended_resource_name(name)
        || name.starts_with("hugepages-")
        || name.contains("kubernetes.io/")
        || name.starts_with("attachable-volumes-")
}

pub(crate) fn is_supported_pod_level_resource(name: &str) -> bool {
    name == CPU || name == MEMORY || name.starts_with("hugepages-")
}

/// Whether what a pod sets for all its containers together stands for what they ask
/// of the resource.
pub(crate) fn pod_level_overrides(pod_level_requests: &ResourceList, name: &str) -> bool {
    is_supported_pod_level_resource(name) && pod_level_requests.contains_key(name)
}

pub(crate) fn add_list(total: &mut ResourceList, list: &ResourceList) {
    for (name, quantity) in list {
        match total.get_mut(name) {
            Some(sum) => sum.add(quantity),
            None => {
                total.insert(name.clone(), quantity.clone());
            }
        }
    }
}

fn max_list(total: &mut ResourceList, list: &ResourceList) {
    for (name, quantity) in list {
        match total.get_mut(name) {
            Some(max) if *quantity > *max => *max = quantity.clone(),
            Some(_) => {}
            None => {
                total.insert(name.clone(), quantity.clone());
            }
        }
    }
}

fn with_defaults(requests: &ResourceList, defaults: &ResourceList) -> ResourceList {
    let mut filled = requests.clone();
    for (name, quantity) in defaults {
        if !requests.contains_key(name) {
            filled.insert(name.clone(), quantity.clone());
        }
    }
    filled
}

/// How long a container holds what it asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// An init container that ends before the next one starts.
    Init,
    /// An init container that runs on beside the containers.
    Sidecar,
    Regular,
}

impl Lifetime {
    pub(crate) fn of(container: &view::Container, init: bool) -> Self {
        match (init, container.restart_policy.as_deref()) {
            (false, _) => Self::Regular,
            (true, Some("Always")) => Self::Sidecar,
            (true, _) => Self::Init,
        }
    }
}

/// What a pod needs at its peak of what its containers need, init containers given
/// in their order. Containers run together and add up. Init containers run one at a
/// time, on top of the sidecars started before them, so the pod needs the larger of
/// the two phases.
pub(crate) fn peak(containers: impl Iterator<Item = (Lifetime, ResourceList)>) -> ResourceList {
    let mut result = ResourceList::new();
    let mut restartable = ResourceList::new();
    let mut init_peak = ResourceList::new();
    for (lifetime, requests) in containers {
        match lifetime {
            Lifetime::Regular => add_list(&mut result, &requests),
            Lifetime::Sidecar => {
                add_list(&mut result, &requests);
                add_list(&mut restartable, &requests);
                max_list(&mut init_peak, &restartable);
            }
            Lifetime::Init => {
                let mut combined = requests;
                add_list(&mut combined, &restartable);
                max_list(&mut init_peak, &combined);
            }
        }
    }
    max_list(&mut result, &init_peak);
    result
}

// What `list`, which includes the pod's overhead, says without it.
fn without_overhead(list: &ResourceList, overhead: &ResourceList) -> ResourceList {
    let mut rest = list.clone();
    for (name, quantity) in overhead {
        if let Some(value) = rest.get_mut(name) {
            value.sub(quantity);
            if value.sign() < 0 {
                *value = Quantity::default();
            }
        }
    }
    rest
}

/// Which of a container's request sources counts.
#[derive(Clone, Copy)]
enum Source {
    Spec,
    Allocated,
    Actuated,
}

/// One way of counting what a pod asks of its node.
struct Count<'a> {
    pod: &'a view::Pod,
    /// Stands in for what a container of the spec does not request.
    defaults: Option<&'a ResourceList>,
    /// Counts what the node has allocated to the pod in place of what the spec asks for.
    as_allocated: bool,
    /// The node cannot give the pod what its spec asks for.
    infeasible: bool,
}

impl<'a> Count<'a> {
    fn new(pod: &'a view::Pod, defaults: Option<&'a ResourceList>, as_allocated: bool) -> Self {
        Self {
            pod,
            defaults,
            as_allocated,
            infeasible: resize_pending(pod) == Some("Infeasible"),
        }
    }

    fn of_spec(
        &self,
        container: Option<&'a view::Container>,
        status: Option<&'a view::ContainerStatus>,
    ) -> Option<&'a ResourceList> {
        let container = container?;
        if self.as_allocated
            && let Some(status) = status
            && (status.allocated_resources.is_some() || status.state.running.is_some())
        {
            return status.allocated_resources.as_ref();
        }
        Some(&container.resources.requests)
    }

    fn of_container(
        &self,
        container: Option<&'a view::Container>,
        status: Option<&'a view::ContainerStatus>,
        source: Source,
    ) -> Option<&'a ResourceList> {
        let allocated = status.and_then(|s| s.allocated_resources.as_ref());
        let actuated = status
            .and_then(|s| s.resources.as_ref())
            .and_then(|r| r.requests.as_ref());
        let from_status = match source {
            Source::Spec => return self.of_spec(container, status),
            Source::Allocated => allocated,
            Source::Actuated => actuated.or(allocated),
        };
        match from_status {
            None if !self.infeasible => self.of_spec(container, status),
            known => known,
        }
    }

    // The containers of the spec, then those that were taken out of it but still run.
    fn phase(
        &self,
        containers: &'a [view::Container],
        statuses: &'a [view::ContainerStatus],
        init: bool,
        source: Source,
    ) -> Vec<(Lifetime, ResourceList)> {
        let mut counted = Vec::with_capacity(containers.len());
        for container in containers {
            let status = statuses.iter().find(|s| s.name == container.name);
            let requests = self
                .of_container(Some(container), status, source)
                .cloned()
                .unwrap_or_default();
            let requests = match self.defaults {
                Some(defaults) => with_defaults(&requests, defaults),
                None => requests,
            };
            counted.push((Lifetime::of(container, init), requests));
        }
        let removed = statuses.iter().filter(|status| {
            status.state.running.is_some() && containers.iter().all(|c| c.name != status.name)
        });
        for status in removed {
            let lifetime = if init {
                Lifetime::Init
            } else {
                Lifetime::Regular
            };
            let requests = self.of_container(None, Some(status), source);
            counted.push((lifetime, requests.cloned().unwrap_or_default()));
        }
        counted
    }

    fn aggregate(&self, source: Source) -> ResourceList {
        let (spec, status) = (&self.pod.spec, &self.pod.status);
        let regular = self.phase(&spec.containers, &status.container_statuses, false, source);
        let init = self.phase(
            &spec.init_containers,
            &status.init_container_statuses,
            true,
            source,
        );
        peak(regular.into_iter().chain(init))
    }

    // What the pod asks for all its containers together, as far as it does.
    fn pod_level(&self) -> ResourceList {
        let (spec, status) = (&self.pod.spec, &self.pod.status);
        let Some(level) = &spec.resources else {
            return ResourceList::new();
        };
        let mut requests = level.requests.clone();
        let allocated = status
            .allocated_resources
            .as_ref()
            .map(|list| without_overhead(list, &spec.overhead));
        if self.as_allocated
            && let Some(allocated) = &allocated
        {
            requests = allocated.clone();
            requests.retain(|name, _| level.requests.contains_key(name));
        }
        if !requests.keys().any(|n| is_supported_pod_level_resource(n)) {
            return ResourceList::new();
        }
        if status.resources.is_some() || allocated.is_some() {
            if self.infeasible {
                requests.clear();
            }
            let actuated = status
                .resources
                .as_ref()
                .and_then(|r| r.requests.as_ref())
                .map(|list| without_overhead(list, &spec.overhead));
            for list in actuated.iter().chain(&allocated) {
                max_list(&mut requests, list);
            }
        }
        requests.retain(|name, _| is_supported_pod_level_resource(name));
        requests
    }

    fn total(&self) -> ResourceList {
        let (spec, status) = (&self.pod.spec, &self.pod.status);
        let with_extra = |list| with_extra_resources(self.pod, list);
        let actuated = status.resources.as_ref().and_then(|r| r.requests.as_ref());
        // The node's own totals already count what the pod uses beyond its spec.
        let (mut total, actuated) = match (&status.allocated_resources, actuated) {
            (Some(allocated), Some(actuated)) => (
                without_overhead(allocated, &spec.overhead),
                without_overhead(actuated, &spec.overhead),
            ),
            _ => (
                with_extra(self.aggregate(Source::Allocated)),
                self.aggregate(Source::Actuated),
            ),
        };
        max_list(&mut total, &actuated);
        if !self.infeasible {
            max_list(&mut total, &with_extra(self.aggregate(Source::Spec)));
        }
        total.extend(self.pod_level());
        add_list(&mut total, &spec.overhead);
        total
    }
}

// Adds what the pod's status says it uses of the node beyond its spec.
fn with_extra_resources(pod: &view::Pod, mut list: ResourceList) -> ResourceList {
    let extra = &pod.status.extra_node_allocatable_resources;
    if let Some(extra) = extra.iter().find(|entry| entry.container_name.is_empty()) {
        add_list(&mut list, &extra.requests);
    }
    list
}

/// Why the node has not carried out a resize of the pod, if there is one it has not.
pub(crate) fn resize_pending(pod: &view::Pod) -> Option<&str> {
    pod.status
        .conditions
        .iter()
        .find(|c| c.kind == "PodResizePending")
        .map(|c| c.reason.as_str())
}

/// What the pod's spec asks for, whatever the node has given it.
pub(crate) fn desired_requests(pod: &view::Pod) -> Resources {
    let spec = Count::new(pod, None, false).aggregate(Source::Spec);
    let mut total = with_extra_resources(pod, spec);
    for (name, quantity) in pod.spec.resources.iter().flat_map(|r| &r.requests) {
        if is_supported_pod_level_resource(name) {
            total.insert(name.clone(), quantity.clone());
        }
    }
    add_list(&mut total, &pod.spec.overhead);
    Resources::from_list(&total)
}

/// What the pod takes of its node when a resize the node has yet to carry out is left
/// out.
pub(crate) fn allocated_requests(pod: &view::Pod) -> Resources {
    Resources::from_list(&Count::new(pod, None, true).total())
}

/// What a pod asks of its node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodRequests {
    pub requests: Resources,
    /// CPU and memory with the scoring defaults for containers that request none.
    pub non_zero_milli_cpu: i64,
    pub non_zero_memory: i64,
}

impl PodRequests {
    /// With `requests` in place of what the pod asks for: the defaults stay.
    #[must_use]
    pub(crate) fn with(&self, requests: Resources) -> Self {
        let more_cpu = requests.milli_cpu - self.requests.milli_cpu;
        let more_memory = requests.memory - self.requests.memory;
        Self {
            non_zero_milli_cpu: self.non_zero_milli_cpu + more_cpu,
            non_zero_memory: self.non_zero_memory + more_memory,
            requests,
        }
    }
}

#[must_use]
pub fn pod_requests(pod: &view::Pod) -> PodRequests {
    let defaults = ResourceList::from([
        (
            CPU.to_owned(),
            Quantity::new_milli(DEFAULT_MILLI_CPU_REQUEST, Format::DecimalSI),
        ),
        (
            MEMORY.to_owned(),
            Quantity::new(DEFAULT_MEMORY_REQUEST, Format::DecimalSI),
        ),
    ]);
    let non_zero = Count::new(pod, Some(&defaults), false).total();
    PodRequests {
        requests: Resources::from_list(&Count::new(pod, None, false).total()),
        non_zero_milli_cpu: non_zero.get(CPU).map_or(0, Quantity::milli_value),
        non_zero_memory: non_zero.get(MEMORY).map_or(0, Quantity::value),
    }
}
