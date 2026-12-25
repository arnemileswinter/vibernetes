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

/// Which of a container's request sources counts.
#[derive(Clone, Copy)]
enum Source {
    Spec,
    Allocated,
    Actuated,
}

fn container_requests<'a>(
    container: &'a view::Container,
    status: Option<&'a view::ContainerStatus>,
    source: Source,
    resize_infeasible: bool,
) -> Option<&'a ResourceList> {
    let allocated = status.and_then(|s| s.allocated_resources.as_ref());
    let actuated = status
        .and_then(|s| s.resources.as_ref())
        .and_then(|r| r.requests.as_ref());
    let from_status = match source {
        Source::Spec => return Some(&container.resources.requests),
        Source::Allocated => allocated,
        Source::Actuated => actuated.or(allocated),
    };
    from_status.or((!resize_infeasible).then_some(&container.resources.requests))
}

fn aggregate(
    pod: &view::Pod,
    defaults: Option<&ResourceList>,
    source: Source,
    resize_infeasible: bool,
) -> ResourceList {
    let requests_of = |container: &view::Container, statuses: &[view::ContainerStatus]| {
        let status = statuses.iter().find(|s| s.name == container.name);
        let requests = container_requests(container, status, source, resize_infeasible);
        match (requests, defaults) {
            (Some(requests), Some(defaults)) => with_defaults(requests, defaults),
            (Some(requests), None) => requests.clone(),
            (None, Some(defaults)) => defaults.clone(),
            (None, None) => ResourceList::new(),
        }
    };
    let regular = pod.spec.containers.iter().map(|container| {
        let statuses = &pod.status.container_statuses;
        (Lifetime::Regular, requests_of(container, statuses))
    });
    let init = pod.spec.init_containers.iter().map(|container| {
        let statuses = &pod.status.init_container_statuses;
        (
            Lifetime::of(container, true),
            requests_of(container, statuses),
        )
    });
    peak(regular.chain(init))
}

fn resize_infeasible(pod: &view::Pod) -> bool {
    pod.status
        .conditions
        .iter()
        .find(|c| c.kind == "PodResizePending")
        .is_some_and(|c| c.reason == "Infeasible")
}

fn requests(pod: &view::Pod, defaults: Option<&ResourceList>) -> ResourceList {
    let infeasible = resize_infeasible(pod);
    // What the pod's status says it uses of the node beyond its spec. The node counts
    // it into what it actuates, and into nothing else.
    let extra = pod
        .status
        .extra_node_allocatable_resources
        .iter()
        .find(|entry| entry.container_name.is_empty());
    let with_extra = |mut list: ResourceList| {
        if let Some(extra) = extra {
            add_list(&mut list, &extra.requests);
        }
        list
    };
    let mut total = with_extra(aggregate(pod, defaults, Source::Allocated, infeasible));
    max_list(
        &mut total,
        &aggregate(pod, defaults, Source::Actuated, infeasible),
    );
    if !infeasible {
        let spec = with_extra(aggregate(pod, defaults, Source::Spec, false));
        max_list(&mut total, &spec);
    }
    if let Some(pod_level) = &pod.spec.resources {
        for (name, quantity) in &pod_level.requests {
            if is_supported_pod_level_resource(name) {
                total.insert(name.clone(), quantity.clone());
            }
        }
    }
    add_list(&mut total, &pod.spec.overhead);
    total
}

/// What a pod asks of its node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodRequests {
    pub requests: Resources,
    /// CPU and memory with the scoring defaults for containers that request none.
    pub non_zero_milli_cpu: i64,
    pub non_zero_memory: i64,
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
    let non_zero = requests(pod, Some(&defaults));
    PodRequests {
        requests: Resources::from_list(&requests(pod, None)),
        non_zero_milli_cpu: non_zero.get(CPU).map_or(0, Quantity::milli_value),
        non_zero_memory: non_zero.get(MEMORY).map_or(0, Quantity::value),
    }
}
