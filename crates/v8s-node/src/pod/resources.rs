//! QoS class, cgroup v2 values and cgroup placement of a pod and its containers.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use k8s_openapi::api::core::v1::{Container, Pod, PodSpec, ResourceRequirements};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as QuantityText;
use v8s_api::quantity::Quantity;

use super::extra_resources;
use crate::cri::v1;
use crate::slices::{self, Limits, UNLIMITED};

const CPU: &str = "cpu";
const MEMORY: &str = "memory";
const HUGEPAGES_PREFIX: &str = "hugepages-";

const MIN_SHARES: i64 = 2;
const MAX_SHARES: i64 = 262_144;
const SHARES_PER_CPU: i64 = 1024;
const MILLI_CPU_PER_CPU: i64 = 1000;
const QUOTA_PERIOD_US: i64 = 100_000;
const MIN_QUOTA_US: i64 = 1000;

const GUARANTEED_OOM_SCORE_ADJ: i64 = -997;
const BEST_EFFORT_OOM_SCORE_ADJ: i64 = 1000;

const CRITICAL_PRIORITY: i32 = 2_000_000_000;
const NODE_CRITICAL_PRIORITY_CLASS: &str = "system-node-critical";
const CONFIG_SOURCE_ANNOTATION: &str = "kubernetes.io/config.source";
const CONFIG_MIRROR_ANNOTATION: &str = "kubernetes.io/config.mirror";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QosClass {
    Guaranteed,
    Burstable,
    BestEffort,
}

impl QosClass {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Guaranteed => "Guaranteed",
            Self::Burstable => "Burstable",
            Self::BestEffort => "BestEffort",
        }
    }

    fn from_status(pod: &Pod) -> Option<Self> {
        match pod.status.as_ref()?.qos_class.as_deref()? {
            "Guaranteed" => Some(Self::Guaranteed),
            "Burstable" => Some(Self::Burstable),
            "BestEffort" => Some(Self::BestEffort),
            _ => None,
        }
    }
}

/// The class recorded in the status wins: it is immutable for the life of the pod.
pub(crate) fn qos_class(pod: &Pod) -> QosClass {
    QosClass::from_status(pod).unwrap_or_else(|| computed_qos_class(pod))
}

/// With memory protection not configured, `unified` carries `memory.oom.group`,
/// `memory.swap.max`, `memory.min` and `memory.low`. `shared_swap_bytes` is the swap the
/// node shares among its pods, of which the container may use its part.
/// `huge_page_sizes` are those of the node in bytes: each gets a limit, zero unless the
/// container or its pod sets one.
pub(crate) fn container_resources(
    pod: &Pod,
    container: &Container,
    node_memory_capacity_bytes: i64,
    shared_swap_bytes: u64,
    huge_page_sizes: &[u64],
) -> v1::LinuxContainerResources {
    let spec_container = container;
    let container = &*extra_resources::applied(pod, container);
    let own = container.resources.as_ref();
    let pod_level = pod.spec.as_ref().and_then(|s| s.resources.as_ref());
    let limit = |name: &str, value: fn(&Quantity) -> i64| {
        let own_limit = amount(limits(own), name).map_or(0, |q| value(&q));
        if own_limit == 0 && pod_level.is_some() {
            amount(limits(pod_level), name).map_or(0, |q| value(&q))
        } else {
            own_limit
        }
    };
    let cpu_limit = limit(CPU, Quantity::milli_value);
    let memory_limit = limit(MEMORY, Quantity::value);
    let cpu_request = amount(requests(own), CPU).map_or(cpu_limit, |q| q.milli_value());

    let mut resources = linux_resources(Some(cpu_request), cpu_limit, memory_limit);
    resources.oom_score_adj = oom_score_adjust(pod, container, node_memory_capacity_bytes);
    resources.hugepage_limits = hugepage_limits(huge_page_sizes, limits(pod_level), limits(own));
    let swap = swap_max(
        pod,
        spec_container,
        node_memory_capacity_bytes,
        shared_swap_bytes,
    );
    for (key, value) in [
        ("memory.swap.max", swap),
        ("memory.min", "0".to_owned()),
        ("memory.low", "0".to_owned()),
    ] {
        resources.unified.insert(key.to_owned(), value);
    }
    resources
}

/// The memory the container's own spec requests and is limited to.
fn memory_range(container: &Container) -> (i64, i64) {
    let limit = amount(container_limits(container), MEMORY).map_or(0, |q| q.value());
    (memory_request(container), limit)
}

/// Whether the pod itself, not only its containers, says what it takes.
pub(crate) fn is_sized_as_a_whole(pod: &Pod) -> bool {
    let own = pod.spec.as_ref().and_then(|s| s.resources.as_ref());
    let lists = requests(own).into_iter().chain(limits(own));
    lists
        .flat_map(BTreeMap::keys)
        .any(|name| is_pod_level(name))
}

/// The memory request that makes the pod as a whole one that may swap, on a node that
/// shares `shared_swap_bytes`.
pub(crate) fn swappable_request(pod: &Pod, shared_swap_bytes: u64) -> Option<i64> {
    let request = pod_requests(pod, false).memory.unwrap_or(0);
    let limit = pod_limits(pod, false).memory.unwrap_or(0);
    let swappable = request > 0 && request != limit;
    (swappable && crate::swap::allowed(pod, shared_swap_bytes)).then_some(request)
}

/// Whether the container may swap on a node that shares `shared_swap_bytes`.
pub(crate) fn swaps(pod: &Pod, container: &Container, shared_swap_bytes: u64) -> bool {
    if !crate::swap::allowed(pod, shared_swap_bytes) {
        return false;
    }
    let pod_requests_memory = pod
        .spec
        .as_ref()
        .and_then(|s| amount(requests(s.resources.as_ref()), MEMORY))
        .is_some_and(|request| !request.is_zero());
    if pod_requests_memory && swappable_request(pod, shared_swap_bytes).is_none() {
        return false;
    }
    match memory_range(container) {
        (0, 0) => pod_requests_memory,
        (request, limit) => request > 0 && request != limit,
    }
}

/// What `memory.swap.max` of the container is to hold. Swap goes by what the
/// container's own spec requests of memory. In a pod that requests memory as a whole,
/// the pod decides whether its containers swap: only when its request, with what its
/// devices add and without its overhead, is not also its limit. A container of such a
/// pod that names no memory of its own is then held by the pod's cgroup alone.
fn swap_max(
    pod: &Pod,
    container: &Container,
    node_memory_capacity_bytes: i64,
    shared_swap_bytes: u64,
) -> String {
    if !swaps(pod, container, shared_swap_bytes) {
        return "0".to_owned();
    }
    let (request, limit) = memory_range(container);
    if request == 0 && limit == 0 {
        return "max".to_owned();
    }
    crate::swap::limit_bytes(
        pod,
        request,
        limit,
        node_memory_capacity_bytes,
        shared_swap_bytes,
    )
    .to_string()
}

/// `(overhead, resources)` of the sandbox.
pub(crate) fn sandbox_resources(
    pod: &Pod,
) -> (
    Option<v1::LinuxContainerResources>,
    Option<v1::LinuxContainerResources>,
) {
    let requested = pod_requests(pod, false);
    let limited = pod_limits(pod, false);
    let resources = linux_resources(
        requested.cpu,
        limited.cpu.unwrap_or(0),
        limited.memory.unwrap_or(0),
    );
    let overhead = match pod.spec.as_ref().and_then(|s| s.overhead.as_ref()) {
        Some(overhead) => {
            let cpu = amount(Some(overhead), CPU).map_or(0, |q| q.milli_value());
            let memory = amount(Some(overhead), MEMORY).map_or(0, |q| q.value());
            linux_resources(Some(cpu), cpu, memory)
        }
        None => v1::LinuxContainerResources::default(),
    };
    (Some(overhead), Some(resources))
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct PodCgroup {
    pub cpu_weight: Option<u64>,
    /// `(quota_us, period_us)`; `None` is `max`.
    pub cpu_max: Option<(i64, u64)>,
    pub memory_max: Option<i64>,
    /// `None` leaves the pod's swap to the limits of its containers.
    pub swap_max: Option<u64>,
    pub pids_max: Option<i64>,
    /// The bytes of huge pages the pod asks for by their size in bytes. It may use none
    /// of the sizes of the node that are not here.
    #[serde(default)]
    pub huge_pages: BTreeMap<u64, u64>,
}

impl PodCgroup {
    /// Whether `other` gives the same CPU and memory, all that a resize can change.
    pub(crate) fn has_the_size_of(&self, other: &Self) -> bool {
        self.cpu_weight == other.cpu_weight
            && self.cpu_max == other.cpu_max
            && self.memory_max == other.memory_max
    }

    /// The limits of the pod's slice on a node with these huge page sizes.
    pub(crate) fn slice_limits(&self, huge_page_sizes: &[u64]) -> Limits {
        let or_unlimited =
            |limit: Option<i64>| Some(limit.map_or(UNLIMITED, |limit| limit.max(0).unsigned_abs()));
        let (quota, period) = self.cpu_max.map_or(
            (UNLIMITED, QUOTA_PERIOD_US.unsigned_abs()),
            |(quota, period)| (quota.max(0).unsigned_abs(), period),
        );
        let huge_pages = huge_page_sizes.iter().map(|size| {
            let bytes = self.huge_pages.get(size).copied().unwrap_or(0);
            (*size, bytes)
        });
        Limits {
            cpu_weight: self.cpu_weight,
            memory_max: or_unlimited(self.memory_max),
            swap_max: self.swap_max,
            pids_max: or_unlimited(self.pids_max),
            huge_pages: huge_pages.collect(),
            ..Limits::default()
        }
        .with_cpu_max(quota, period)
    }

    /// The CPU request in millicores the weight stands for, unless it is the weight of
    /// `allocated_milli`: the weight is coarser than the request it was made from.
    pub(crate) fn cpu_request_milli(&self, allocated_milli: i64) -> Option<i64> {
        let weight = self.cpu_weight?;
        if cpu_weight(milli_cpu_to_shares(allocated_milli)) == weight {
            return Some(allocated_milli);
        }
        let shares = 2 + ((weight.saturating_sub(1)) * 262_142) / 9999;
        Some(shares_to_milli_cpu(
            i64::try_from(shares).unwrap_or(MAX_SHARES),
        ))
    }

    /// The CPU limit in millicores; `None` without one.
    pub(crate) fn cpu_limit_milli(&self) -> Option<i64> {
        let (quota, period) = self.cpu_max?;
        let period = i64::try_from(period).ok().filter(|p| *p > 0)?;
        Some(quota.saturating_mul(MILLI_CPU_PER_CPU) / period).filter(|milli| *milli > 0)
    }
}

/// The CPU request in millicores that `shares` stand for.
pub(crate) fn shares_to_milli_cpu(shares: i64) -> i64 {
    if shares < MIN_SHARES {
        return 0;
    }
    let scaled = shares.saturating_mul(MILLI_CPU_PER_CPU);
    scaled / SHARES_PER_CPU + i64::from(scaled % SHARES_PER_CPU != 0)
}

/// The CPU limit in millicores that a quota per period stands for; zero without a quota.
pub(crate) fn quota_to_milli_cpu(quota: i64, period: i64) -> i64 {
    if quota <= 0 || period <= 0 {
        return 0;
    }
    quota.saturating_mul(MILLI_CPU_PER_CPU) / period
}

/// CPU requests at or below this many millicores all run with the least shares.
pub(crate) const MIN_SHARES_MILLI: i64 = MIN_SHARES;
/// CPU limits at or below this many millicores all run with the least quota.
pub(crate) const MIN_LIMIT_MILLI: i64 = 10;

/// How much swap all containers of the pod may use together: its share by what it requests
/// of memory without its overhead, for a pod that asks for resources as a whole. Any other
/// pod is not bounded.
pub(crate) fn pod_swap_max(
    pod: &Pod,
    node_memory_capacity_bytes: i64,
    shared_swap_bytes: u64,
) -> Option<u64> {
    let pod_level = pod.spec.as_ref()?.resources.as_ref();
    let asked = [requests(pod_level), limits(pod_level)];
    let mut names = asked.into_iter().flatten().flat_map(BTreeMap::keys);
    names.any(|name| is_pod_level(name)).then(|| {
        crate::swap::limit_bytes(
            pod,
            pod_requests(pod, false).memory.unwrap_or(0),
            pod_limits(pod, false).memory.unwrap_or(0),
            node_memory_capacity_bytes,
            shared_swap_bytes,
        )
    })
}

/// The limits of the pod's cgroup, but for the swap.
pub(crate) fn pod_cgroup(pod: &Pod, pod_pids_limit: Option<i64>) -> PodCgroup {
    let requested = pod_requests(pod, true);
    let limited = pod_limits(pod, true);
    let cpu_limit = limited.cpu.unwrap_or(0);
    let memory_limit = limited.memory.unwrap_or(0);
    let shares = match qos_class(pod) {
        QosClass::BestEffort => MIN_SHARES,
        QosClass::Guaranteed | QosClass::Burstable => {
            milli_cpu_to_shares(requested.cpu.unwrap_or(0))
        }
    };
    let bounded = qos_class(pod) != QosClass::BestEffort;
    PodCgroup {
        cpu_weight: Some(cpu_weight(shares)),
        cpu_max: (bounded && cpu_limit != 0).then(|| {
            (
                milli_cpu_to_quota(cpu_limit),
                QUOTA_PERIOD_US.unsigned_abs(),
            )
        }),
        memory_max: (bounded && memory_limit != 0).then_some(memory_limit),
        swap_max: None,
        pids_max: pod_pids_limit.filter(|limit| *limit > 0),
        huge_pages: huge_page_amounts(effective_pod_resources(pod).requests.as_ref()).collect(),
    }
}

pub(crate) fn pod_cgroup_parent(pod: &Pod) -> String {
    systemd_slice_path(&pod_cgroup_name(pod))
}

pub(crate) fn pod_cgroup_path(pod: &Pod) -> PathBuf {
    PathBuf::from(pod_cgroup_parent(pod).trim_start_matches('/'))
}

type ResourceList = BTreeMap<String, QuantityText>;

fn requests(resources: Option<&ResourceRequirements>) -> Option<&ResourceList> {
    resources?.requests.as_ref()
}

fn limits(resources: Option<&ResourceRequirements>) -> Option<&ResourceList> {
    resources?.limits.as_ref()
}

/// A listed resource; text that is no quantity counts as zero, as validation never lets it in.
fn amount(list: Option<&ResourceList>, name: &str) -> Option<Quantity> {
    list?
        .get(name)
        .map(|text| text.0.parse().unwrap_or_default())
}

fn computed_qos_class(pod: &Pod) -> QosClass {
    let Some(spec) = pod.spec.as_ref() else {
        return QosClass::BestEffort;
    };
    if let Some(pod_level) = spec.resources.as_ref()
        && [CPU, MEMORY].into_iter().any(|name| {
            amount(requests(Some(pod_level)), name).is_some()
                || amount(limits(Some(pod_level)), name).is_some()
        })
    {
        return requirements_qos(Some(pod_level));
    }
    let mut class = None;
    for container in spec
        .init_containers
        .iter()
        .flatten()
        .chain(&spec.containers)
    {
        let own = requirements_qos(container.resources.as_ref());
        if own == QosClass::Burstable || class.is_some_and(|c| c != own) {
            return QosClass::Burstable;
        }
        class = Some(own);
    }
    class.unwrap_or(QosClass::BestEffort)
}

fn requirements_qos(resources: Option<&ResourceRequirements>) -> QosClass {
    let empty = |list: Option<&ResourceList>| list.is_none_or(BTreeMap::is_empty);
    if empty(requests(resources)) && empty(limits(resources)) {
        return QosClass::BestEffort;
    }
    let of = |name| {
        let request = amount(requests(resources), name).unwrap_or_default();
        let limit = amount(limits(resources), name).unwrap_or_default();
        if request != limit {
            QosClass::Burstable
        } else if request.is_zero() {
            QosClass::BestEffort
        } else {
            QosClass::Guaranteed
        }
    };
    match (of(CPU), of(MEMORY)) {
        (cpu, memory) if cpu == memory => cpu,
        _ => QosClass::Burstable,
    }
}

/// CPU in millicores and memory in bytes; `None` where nothing names the resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Compute {
    cpu: Option<i64>,
    memory: Option<i64>,
}

impl Compute {
    fn of(list: Option<&ResourceList>) -> Self {
        Self {
            cpu: amount(list, CPU).map(|q| q.milli_value()),
            memory: amount(list, MEMORY).map(|q| q.value()),
        }
    }

    fn add(&mut self, other: Self) {
        let sum = |a: Option<i64>, b: Option<i64>| match b {
            Some(b) => Some(a.unwrap_or(0).saturating_add(b)),
            None => a,
        };
        self.cpu = sum(self.cpu, other.cpu);
        self.memory = sum(self.memory, other.memory);
    }

    fn raise_to(&mut self, other: Self) {
        self.cpu = self.cpu.max(other.cpu);
        self.memory = self.memory.max(other.memory);
    }

    fn replace_with(&mut self, other: Self) {
        self.cpu = other.cpu.or(self.cpu);
        self.memory = other.memory.or(self.memory);
    }
}

fn is_sidecar(container: &Container) -> bool {
    container.restart_policy.as_deref() == Some("Always")
}

/// What the pod's containers need at their peak: all regular containers and sidecars
/// together, or one init container next to the sidecars started before it.
fn aggregate(spec: &PodSpec, list: fn(&Container) -> Option<&ResourceList>) -> Compute {
    let mut total = Compute::default();
    for container in &spec.containers {
        total.add(Compute::of(list(container)));
    }
    let mut sidecars = Compute::default();
    let mut init_peak = Compute::default();
    for container in spec.init_containers.iter().flatten() {
        let mut own = Compute::of(list(container));
        if is_sidecar(container) {
            total.add(own);
            sidecars.add(own);
            own = sidecars;
        } else {
            own.add(sidecars);
        }
        init_peak.raise_to(own);
    }
    total.raise_to(init_peak);
    total
}

fn container_requests(container: &Container) -> Option<&ResourceList> {
    requests(container.resources.as_ref())
}

fn container_limits(container: &Container) -> Option<&ResourceList> {
    limits(container.resources.as_ref())
}

fn pod_requests(pod: &Pod, with_overhead: bool) -> Compute {
    let Some(spec) = pod.spec.as_ref() else {
        return Compute::default();
    };
    let mut total = aggregate(spec, container_requests);
    if let Some(extra) = extra_resources::of_pod(pod) {
        total.add(Compute::of(Some(&extra.requests)));
    }
    total.replace_with(Compute::of(requests(spec.resources.as_ref())));
    if with_overhead {
        total.add(Compute::of(spec.overhead.as_ref()));
    }
    total
}

/// A limit grows by `by` only where there is one.
fn raise_limit(limit: Option<i64>, by: Option<i64>) -> Option<i64> {
    match (limit, by) {
        (Some(limit), Some(by)) if limit != 0 => Some(limit.saturating_add(by)),
        _ => limit,
    }
}

/// A limit holds for the pod only when every container has one, or the pod itself does.
fn pod_limits(pod: &Pod, with_overhead: bool) -> Compute {
    let Some(spec) = pod.spec.as_ref() else {
        return Compute::default();
    };
    let mut total = aggregate(spec, container_limits);
    let unlimited = |name: &str| {
        spec.init_containers
            .iter()
            .flatten()
            .chain(&spec.containers)
            .any(|c| amount(container_limits(c), name).is_none_or(|q| q.is_zero()))
    };
    if unlimited(CPU) {
        total.cpu = None;
    }
    if unlimited(MEMORY) {
        total.memory = None;
    }
    if let Some(extra) = extra_resources::of_pod(pod) {
        let extra = Compute::of(Some(&extra.limits));
        total.cpu = raise_limit(total.cpu, extra.cpu);
        total.memory = raise_limit(total.memory, extra.memory);
    }
    total.replace_with(Compute::of(limits(spec.resources.as_ref())));
    if with_overhead {
        let overhead = Compute::of(spec.overhead.as_ref());
        total.cpu = raise_limit(total.cpu, overhead.cpu);
        total.memory = raise_limit(total.memory, overhead.memory);
    }
    total
}

fn is_pod_level(name: &str) -> bool {
    name == CPU || name == MEMORY || name.starts_with(HUGEPAGES_PREFIX)
}

fn is_limit_only(name: &str) -> bool {
    name == "swap" || name == "pid"
}

fn quantity(text: &QuantityText) -> Quantity {
    text.0.parse().unwrap_or_default()
}

fn add_list(total: &mut BTreeMap<String, Quantity>, list: &BTreeMap<String, Quantity>) {
    for (name, amount) in list {
        if is_limit_only(name) {
            continue;
        }
        match total.get_mut(name) {
            Some(sum) => sum.add(amount),
            None => {
                total.insert(name.clone(), amount.clone());
            }
        }
    }
}

fn raise_list(total: &mut BTreeMap<String, Quantity>, list: &BTreeMap<String, Quantity>) {
    for (name, amount) in list {
        if is_limit_only(name) {
            continue;
        }
        if total.get(name).is_none_or(|have| amount > have) {
            total.insert(name.clone(), amount.clone());
        }
    }
}

/// Every resource the pod's containers name, at their peak: all regular containers and
/// sidecars together, or one init container next to the sidecars started before it.
fn aggregate_all(
    spec: &PodSpec,
    list: fn(&Container) -> Option<&ResourceList>,
) -> BTreeMap<String, Quantity> {
    let parsed = |container: &Container| -> BTreeMap<String, Quantity> {
        list(container)
            .into_iter()
            .flatten()
            .map(|(name, text)| (name.clone(), quantity(text)))
            .collect()
    };
    let mut total = BTreeMap::new();
    for container in &spec.containers {
        add_list(&mut total, &parsed(container));
    }
    let mut sidecars = BTreeMap::new();
    let mut init_peak = BTreeMap::new();
    for container in spec.init_containers.iter().flatten() {
        let own = parsed(container);
        if is_sidecar(container) {
            add_list(&mut total, &own);
            add_list(&mut sidecars, &own);
            raise_list(&mut init_peak, &sidecars);
        } else {
            let mut combined = BTreeMap::new();
            add_list(&mut combined, &own);
            add_list(&mut combined, &sidecars);
            raise_list(&mut init_peak, &combined);
        }
    }
    raise_list(&mut total, &init_peak);
    total
}

/// What the pod as a whole requests and is limited to, overhead included: the sums over
/// its containers, replaced by what the pod itself declares.
pub(crate) fn effective_pod_resources(pod: &Pod) -> ResourceRequirements {
    let default_spec = PodSpec::default();
    let spec = pod.spec.as_ref().unwrap_or(&default_spec);
    let pod_level = spec.resources.as_ref();
    let declared = |list: Option<&ResourceList>| {
        list.into_iter()
            .flatten()
            .filter(|(name, _)| is_pod_level(name))
            .map(|(name, text)| (name.clone(), quantity(text)))
            .collect::<Vec<_>>()
    };

    let extra = extra_resources::of_pod(pod).unwrap_or_default();
    let amounts = |list: &ResourceList| -> BTreeMap<String, Quantity> {
        list.iter()
            .map(|(name, text)| (name.clone(), quantity(text)))
            .collect()
    };
    let mut requested = aggregate_all(spec, container_requests);
    add_list(&mut requested, &amounts(&extra.requests));
    requested.extend(declared(requests(pod_level)));
    for (name, text) in spec.overhead.iter().flatten() {
        add_list(
            &mut requested,
            &BTreeMap::from([(name.clone(), quantity(text))]),
        );
    }

    let mut limited = aggregate_all(spec, container_limits);
    for name in [CPU, MEMORY] {
        let partly = spec
            .init_containers
            .iter()
            .flatten()
            .chain(&spec.containers)
            .any(|c| amount(container_limits(c), name).is_none_or(|q| q.is_zero()));
        if partly {
            limited.remove(name);
        }
    }
    for (name, amount) in amounts(&extra.limits) {
        if let Some(limit) = limited.get_mut(&name).filter(|limit| !limit.is_zero()) {
            limit.add(&amount);
        }
    }
    let any_declared =
        !declared(requests(pod_level)).is_empty() || !declared(limits(pod_level)).is_empty();
    if any_declared {
        limited.extend(declared(limits(pod_level)));
    }
    for (name, text) in spec.overhead.iter().flatten() {
        if let Some(limit) = limited.get_mut(name).filter(|limit| !limit.is_zero()) {
            limit.add(&quantity(text));
        }
    }

    let text = |list: BTreeMap<String, Quantity>| -> ResourceList {
        list.into_iter()
            .map(|(name, amount)| (name, QuantityText(amount.to_string())))
            .collect()
    };
    ResourceRequirements {
        requests: Some(text(requested)),
        limits: Some(text(limited)),
        claims: None,
    }
}

fn milli_cpu_to_shares(milli_cpu: i64) -> i64 {
    (milli_cpu.saturating_mul(SHARES_PER_CPU) / MILLI_CPU_PER_CPU).clamp(MIN_SHARES, MAX_SHARES)
}

fn milli_cpu_to_quota(milli_cpu: i64) -> i64 {
    if milli_cpu == 0 {
        return 0;
    }
    (milli_cpu.saturating_mul(QUOTA_PERIOD_US) / MILLI_CPU_PER_CPU).max(MIN_QUOTA_US)
}

/// What the pod requests of the CPU, overhead included.
pub(crate) fn cpu_request_millis(pod: &Pod) -> i64 {
    pod_requests(pod, true).cpu.unwrap_or(0)
}

/// The `cpu.weight` of a cgroup whose members are entitled to `milli_cpu` together.
pub(crate) fn cpu_weight_of(milli_cpu: i64) -> u64 {
    cpu_weight(milli_cpu_to_shares(milli_cpu))
}

/// Maps shares in [2, 262144] linearly onto cpu.weight's [1, 10000].
fn cpu_weight(shares: i64) -> u64 {
    let shares = shares.clamp(MIN_SHARES, MAX_SHARES).unsigned_abs();
    1 + ((shares - 2) * 9999) / 262_142
}

/// Without a request the limit stands in for it.
fn linux_resources(
    cpu_request_milli: Option<i64>,
    cpu_limit_milli: i64,
    memory_limit: i64,
) -> v1::LinuxContainerResources {
    v1::LinuxContainerResources {
        cpu_shares: milli_cpu_to_shares(cpu_request_milli.unwrap_or(cpu_limit_milli)),
        cpu_quota: milli_cpu_to_quota(cpu_limit_milli),
        cpu_period: QUOTA_PERIOD_US,
        memory_limit_in_bytes: memory_limit,
        unified: HashMap::from([("memory.oom.group".to_owned(), "1".to_owned())]),
        ..Default::default()
    }
}

/// `2MB`, `1GB`: the size as the runtime names its hugetlb controllers.
pub(crate) fn hugepage_size_name(mut size: u64) -> Option<String> {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut unit = 0;
    while size.is_multiple_of(1024) && unit < UNITS.len() - 1 {
        size /= 1024;
        unit += 1;
    }
    if size > 1024 && unit < UNITS.len() - 1 {
        return None;
    }
    Some(format!("{size}{}", UNITS[unit]))
}

/// The huge pages of a list: size and amount, both in bytes.
fn huge_page_amounts(list: Option<&ResourceList>) -> impl Iterator<Item = (u64, u64)> {
    list.into_iter().flatten().filter_map(|(name, amount)| {
        let size = name.strip_prefix(HUGEPAGES_PREFIX)?;
        let size = size.parse::<Quantity>().ok()?.value();
        let amount = u64::try_from(quantity(amount).value()).unwrap_or(0);
        Some((u64::try_from(size).ok()?, amount))
    })
}

fn hugepage_limits(
    sizes: &[u64],
    pod_level: Option<&ResourceList>,
    own: Option<&ResourceList>,
) -> Vec<v1::HugepageLimit> {
    let declared: BTreeMap<u64, u64> = huge_page_amounts(pod_level)
        .chain(huge_page_amounts(own))
        .collect();
    sizes
        .iter()
        .filter_map(|size| {
            Some(v1::HugepageLimit {
                page_size: hugepage_size_name(*size)?,
                limit: declared.get(size).copied().unwrap_or(0),
            })
        })
        .collect()
}

fn is_node_critical(pod: &Pod) -> bool {
    let Some(spec) = pod.spec.as_ref() else {
        return false;
    };
    let annotations = pod.metadata.annotations.as_ref();
    let is_static = annotations
        .and_then(|a| a.get(CONFIG_SOURCE_ANNOTATION))
        .is_some_and(|source| source != "api");
    let is_mirror = annotations.is_some_and(|a| a.contains_key(CONFIG_MIRROR_ANNOTATION));
    let critical = is_static || is_mirror || spec.priority.is_some_and(|p| p >= CRITICAL_PRIORITY);
    critical && spec.priority_class_name.as_deref() == Some(NODE_CRITICAL_PRIORITY_CLASS)
}

fn memory_request(container: &Container) -> i64 {
    amount(container_requests(container), MEMORY).map_or(0, |q| q.value())
}

/// The pod-level memory request its containers do not claim, split evenly among them.
fn unclaimed_memory_per_container(spec: &PodSpec) -> i64 {
    let pod_request = amount(requests(spec.resources.as_ref()), MEMORY).map_or(0, |q| q.value());
    let containers = spec.containers.len() + spec.init_containers.as_ref().map_or(0, Vec::len);
    let Ok(containers @ 1..) = i64::try_from(containers) else {
        return 0;
    };
    let claimed = aggregate(spec, container_requests).memory.unwrap_or(0);
    pod_request.saturating_sub(claimed).max(0) / containers
}

/// Guaranteed and node-critical pods are killed last, best-effort pods first; in between
/// a container is the safer the larger the share of node memory it requests. A sidecar
/// is never a likelier victim than the regular containers it serves.
fn oom_score_adjust(pod: &Pod, container: &Container, memory_capacity: i64) -> i64 {
    if is_node_critical(pod) {
        return GUARANTEED_OOM_SCORE_ADJ;
    }
    match qos_class(pod) {
        QosClass::Guaranteed => return GUARANTEED_OOM_SCORE_ADJ,
        QosClass::BestEffort => return BEST_EFFORT_OOM_SCORE_ADJ,
        QosClass::Burstable => {}
    }
    let Some(spec) = pod.spec.as_ref() else {
        return BEST_EFFORT_OOM_SCORE_ADJ;
    };
    let capacity = memory_capacity.max(1);
    let score = |request: i64| 1000 - 1000_i64.saturating_mul(request) / capacity;
    let unclaimed = if spec.resources.is_some() {
        unclaimed_memory_per_container(spec)
    } else {
        0
    };
    let shared = extra_resources::shared_memory(pod, &container.name);
    let mut adjust = score(
        memory_request(container)
            .saturating_add(unclaimed)
            .saturating_add(shared),
    );

    let named_among_init = spec
        .init_containers
        .iter()
        .flatten()
        .any(|c| c.name == container.name);
    if is_sidecar(container)
        && named_among_init
        && let Some(smallest) = spec.containers.iter().map(memory_request).min()
    {
        adjust = adjust.min(score(smallest.saturating_add(unclaimed)));
    }

    if adjust < 1000 + GUARANTEED_OOM_SCORE_ADJ {
        1000 + GUARANTEED_OOM_SCORE_ADJ
    } else if adjust == BEST_EFFORT_OOM_SCORE_ADJ {
        adjust - 1
    } else {
        adjust
    }
}

fn pod_cgroup_name(pod: &Pod) -> Vec<String> {
    let mut name = vec!["kubepods".to_owned()];
    match qos_class(pod) {
        QosClass::Guaranteed => {}
        QosClass::Burstable => name.push("burstable".to_owned()),
        QosClass::BestEffort => name.push("besteffort".to_owned()),
    }
    name.push(format!(
        "pod{}",
        pod.metadata.uid.as_deref().unwrap_or_default()
    ));
    name
}

/// systemd spells the hierarchy into each slice name with `-`, so a `-` inside a
/// component becomes `_`: `a/b-c` is `/a.slice/a-b_c.slice`.
fn systemd_slice_path(name: &[String]) -> String {
    if name.is_empty() {
        return "/".to_owned();
    }
    let mut path = String::new();
    let mut prefix = String::new();
    for component in name {
        prefix.push_str(&slices::spelled(component));
        path.push('/');
        path.push_str(&prefix);
        path.push_str(".slice");
        prefix.push('-');
    }
    path
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::PodStatus;

    use super::*;

    const MI: i64 = 1024 * 1024;

    fn list(entries: &[(&str, &str)]) -> ResourceList {
        entries
            .iter()
            .map(|(name, value)| ((*name).to_owned(), QuantityText((*value).to_owned())))
            .collect()
    }

    /// CPU and memory, each left out when empty.
    fn cpu_mem(cpu: &str, memory: &str) -> ResourceList {
        let mut entries = Vec::new();
        if !cpu.is_empty() {
            entries.push((CPU, cpu));
        }
        if !memory.is_empty() {
            entries.push((MEMORY, memory));
        }
        list(&entries)
    }

    fn requirements(requests: ResourceList, limits: ResourceList) -> ResourceRequirements {
        ResourceRequirements {
            requests: (!requests.is_empty()).then_some(requests),
            limits: (!limits.is_empty()).then_some(limits),
            ..Default::default()
        }
    }

    fn container(name: &str, resources: ResourceRequirements) -> Container {
        Container {
            name: name.to_owned(),
            resources: Some(resources),
            ..Default::default()
        }
    }

    fn sidecar(name: &str, resources: ResourceRequirements) -> Container {
        Container {
            restart_policy: Some("Always".to_owned()),
            ..container(name, resources)
        }
    }

    fn pod(spec: PodSpec) -> Pod {
        let mut pod = Pod {
            spec: Some(spec),
            ..Default::default()
        };
        pod.metadata.uid = Some("12345678".to_owned());
        pod
    }

    fn pod_of(containers: Vec<Container>) -> Pod {
        pod(PodSpec {
            containers,
            ..Default::default()
        })
    }

    fn spec(pod: &Pod) -> &PodSpec {
        pod.spec.as_ref().unwrap()
    }

    fn unified(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn oom_group() -> HashMap<String, String> {
        unified(&[("memory.oom.group", "1")])
    }

    #[test]
    fn a_container_without_memory_of_its_own_swaps_as_its_pod_lets_it() {
        const GI: i64 = 1 << 30;
        let pod = |pod_level: serde_json::Value| -> Pod {
            serde_json::from_value(serde_json::json!({
                "metadata": {"name": "p", "uid": "swap-pod-level"},
                "spec": {"resources": pod_level, "containers": [
                    {"name": "bare"},
                    {"name": "sized", "resources": {"requests": {"memory": "1Gi"}}},
                ]},
                "status": {"qosClass": "Burstable"},
            }))
            .unwrap()
        };
        let swap = |pod: &Pod, index: usize, shared: u64| {
            let container = &pod.spec.as_ref().unwrap().containers[index];
            swap_max(pod, container, 4 * GI, shared)
        };
        let burstable =
            pod(serde_json::json!({"requests": {"memory": "2Gi"}, "limits": {"memory": "3Gi"}}));
        assert_eq!(swap(&burstable, 0, 4 << 30), "max");
        assert_eq!(swap(&burstable, 1, 4 << 30), GI.to_string());
        // A node that shares no swap gives none.
        assert_eq!(swap(&burstable, 0, 0), "0");
        // A pod whose request is its limit does not swap, nor do its containers.
        let fixed =
            pod(serde_json::json!({"requests": {"memory": "2Gi"}, "limits": {"memory": "2Gi"}}));
        assert_eq!(swap(&fixed, 0, 4 << 30), "0");
        assert_eq!(swap(&fixed, 1, 4 << 30), "0");
        // Without a request of the pod, a container that requests nothing gets nothing.
        let plain = pod(serde_json::json!({}));
        assert_eq!(swap(&plain, 0, 4 << 30), "0");
        assert_eq!(swap(&plain, 1, 4 << 30), GI.to_string());
    }

    #[test]
    fn a_pod_that_asks_as_a_whole_swaps_within_its_share() {
        const GI: i64 = 1 << 30;
        let swap = |pod_level: serde_json::Value, containers: serde_json::Value, shared: u64| {
            let pod: Pod = serde_json::from_value(serde_json::json!({
                "metadata": {"name": "p", "uid": "pod-swap"},
                "spec": {"resources": pod_level, "containers": containers,
                    "overhead": {"memory": "1Gi"}},
            }))
            .unwrap();
            pod_swap_max(&pod, 8 * GI, shared)
        };
        let shared = 4u64 << 30;
        let cpu = || serde_json::json!({"requests": {"cpu": "500m"}, "limits": {"cpu": "1"}});
        let memory = |request: &str, limit: &str| {
            let of = |bytes: &str| serde_json::json!({"memory": bytes});
            serde_json::json!({"requests": of(request), "limits": of(limit)})
        };
        let bare = || serde_json::json!([{"name": "a"}]);
        let sized = || serde_json::json!([{"name": "a", "resources": memory("2Gi", "2Gi")}]);
        let half = || {
            let sized = memory("2Gi", "2Gi");
            serde_json::json!([{"name": "a", "resources": sized}, {"name": "b"}])
        };

        let empty = || serde_json::json!({});
        assert_eq!(swap(empty(), half(), shared), None);
        assert_eq!(swap(memory("2Gi", "4Gi"), bare(), shared), Some(1 << 30));
        assert_eq!(swap(memory("4Gi", "6Gi"), half(), shared), Some(2 << 30));
        // The containers' memory counts where the pod names none.
        assert_eq!(swap(cpu(), half(), shared), Some(1 << 30));
        assert_eq!(swap(cpu(), sized(), shared), Some(0));
        assert_eq!(swap(cpu(), bare(), shared), Some(0));
        // As much as the limit, more than the node has, and no swap to share.
        assert_eq!(swap(memory("4Gi", "4Gi"), bare(), shared), Some(0));
        assert_eq!(swap(memory("9Gi", "10Gi"), bare(), shared), Some(0));
        assert_eq!(swap(memory("2Gi", "4Gi"), bare(), 0), Some(0));
    }

    fn container_unified() -> HashMap<String, String> {
        unified(&[
            ("memory.oom.group", "1"),
            ("memory.swap.max", "0"),
            ("memory.min", "0"),
            ("memory.low", "0"),
        ])
    }

    fn guaranteed() -> ResourceRequirements {
        requirements(
            list(&[
                (CPU, "100m"),
                (MEMORY, "100Mi"),
                ("ephemeral-storage", "10Gi"),
            ]),
            cpu_mem("100m", "100Mi"),
        )
    }

    fn best_effort() -> Vec<ResourceRequirements> {
        vec![
            ResourceRequirements::default(),
            requirements(cpu_mem("0", "0"), ResourceList::new()),
            requirements(cpu_mem("0", "0"), cpu_mem("0", "0")),
            requirements(list(&[("ephemeral-storage", "10Gi")]), ResourceList::new()),
            requirements(
                list(&[("ephemeral-storage", "10Gi")]),
                list(&[("ephemeral-storage", "10Gi")]),
            ),
        ]
    }

    fn burstable() -> Vec<ResourceRequirements> {
        vec![
            requirements(cpu_mem("100m", "100Mi"), cpu_mem("200m", "200Mi")),
            requirements(cpu_mem("100m", "100Mi"), cpu_mem("100m", "200Mi")),
            requirements(cpu_mem("100m", "100Mi"), cpu_mem("200m", "100Mi")),
            requirements(cpu_mem("100m", "100Mi"), ResourceList::new()),
            requirements(cpu_mem("100m", "100Mi"), cpu_mem("100m", "")),
        ]
    }

    fn single_container_cases() -> Vec<(ResourceRequirements, QosClass)> {
        let mut cases = vec![(guaranteed(), QosClass::Guaranteed)];
        cases.extend(best_effort().into_iter().map(|r| (r, QosClass::BestEffort)));
        cases.extend(burstable().into_iter().map(|r| (r, QosClass::Burstable)));
        cases
    }

    #[test]
    fn qos_of_single_containers() {
        for (resources, expected) in single_container_cases() {
            let pod = pod_of(vec![container("c", resources.clone())]);
            assert_eq!(qos_class(&pod), expected, "{resources:?}");
        }
    }

    #[test]
    fn qos_of_two_containers_also_when_one_is_an_init_container() {
        let mut cases = vec![
            (guaranteed(), guaranteed(), QosClass::Guaranteed),
            (
                best_effort()[0].clone(),
                best_effort()[1].clone(),
                QosClass::BestEffort,
            ),
            (
                burstable()[0].clone(),
                burstable()[1].clone(),
                QosClass::Burstable,
            ),
        ];
        let first = [
            guaranteed(),
            best_effort()[0].clone(),
            burstable()[0].clone(),
        ];
        let second = [
            guaranteed(),
            best_effort()[1].clone(),
            burstable()[1].clone(),
        ];
        for (i, a) in first.iter().enumerate() {
            for (j, b) in second.iter().enumerate() {
                if i != j {
                    cases.push((a.clone(), b.clone(), QosClass::Burstable));
                }
            }
        }
        for (a, b, expected) in cases {
            let both = pod_of(vec![container("a", a.clone()), container("b", b.clone())]);
            assert_eq!(qos_class(&both), expected, "{a:?} {b:?}");
            let with_init = pod(PodSpec {
                containers: vec![container("a", a.clone())],
                init_containers: Some(vec![container("b", b.clone())]),
                ..Default::default()
            });
            assert_eq!(qos_class(&with_init), expected, "init {a:?} {b:?}");
        }
    }

    #[test]
    fn qos_from_pod_level_resources() {
        for (resources, expected) in single_container_cases() {
            let names_compute = [CPU, MEMORY].into_iter().any(|name| {
                amount(requests(Some(&resources)), name).is_some()
                    || amount(limits(Some(&resources)), name).is_some()
            });
            let pod = pod(PodSpec {
                containers: vec![container("c", guaranteed())],
                resources: Some(resources.clone()),
                ..Default::default()
            });
            let expected = if names_compute {
                expected
            } else {
                QosClass::Guaranteed
            };
            assert_eq!(qos_class(&pod), expected, "{resources:?}");
        }
        let with_pod_level = |resources| {
            qos_class(&pod(PodSpec {
                containers: vec![container("guaranteed", guaranteed())],
                resources: Some(resources),
                ..Default::default()
            }))
        };
        assert_eq!(
            with_pod_level(ResourceRequirements {
                requests: Some(ResourceList::new()),
                limits: Some(ResourceList::new()),
                ..Default::default()
            }),
            QosClass::Guaranteed
        );
        assert_eq!(
            with_pod_level(ResourceRequirements::default()),
            QosClass::Guaranteed
        );
        assert_eq!(
            with_pod_level(requirements(cpu_mem("0", "0"), cpu_mem("0", "0"))),
            QosClass::BestEffort
        );
    }

    #[test]
    fn qos_prefers_the_recorded_class() {
        let mut pod = pod_of(vec![container("c", guaranteed())]);
        assert_eq!(qos_class(&pod), QosClass::Guaranteed);
        pod.status = Some(PodStatus {
            qos_class: Some("Burstable".to_owned()),
            ..Default::default()
        });
        assert_eq!(qos_class(&pod), QosClass::Burstable);
        assert_eq!(qos_class(&Pod::default()), QosClass::BestEffort);
        assert_eq!(QosClass::BestEffort.as_str(), "BestEffort");
        assert_eq!(QosClass::Guaranteed.as_str(), "Guaranteed");
        assert_eq!(QosClass::Burstable.as_str(), "Burstable");
    }

    #[test]
    fn milli_cpu_to_quota_table() {
        for (milli, quota) in [
            (0, 0),
            (5, 1000),
            (9, 1000),
            (10, 1000),
            (200, 20_000),
            (500, 50_000),
            (1000, 100_000),
            (1500, 150_000),
        ] {
            assert_eq!(milli_cpu_to_quota(milli), quota, "{milli}");
        }
    }

    #[test]
    fn milli_cpu_to_shares_is_clamped() {
        for (milli, shares) in [
            (0, 2),
            (1, 2),
            (2, 2),
            (100, 102),
            (250, 256),
            (1000, 1024),
            (1500, 1536),
            (256_000, 262_144),
            (1_000_000, 262_144),
        ] {
            assert_eq!(milli_cpu_to_shares(milli), shares, "{milli}");
        }
    }

    #[test]
    fn cpu_weight_from_shares() {
        for (shares, weight) in [
            (2, 1),
            (28, 1),
            (29, 2),
            (1024, 39),
            (2048, 79),
            (262_144, 10_000),
            (1_000_000_000, 10_000),
        ] {
            assert_eq!(cpu_weight(shares), weight, "{shares}");
        }
    }

    #[test]
    fn linux_resources_table() {
        let expect = |shares, quota, memory| v1::LinuxContainerResources {
            cpu_period: 100_000,
            cpu_quota: quota,
            cpu_shares: shares,
            memory_limit_in_bytes: memory,
            unified: oom_group(),
            ..Default::default()
        };
        assert_eq!(
            linux_resources(Some(1000), 2000, 128 * MI),
            expect(1024, 200_000, 134_217_728)
        );
        assert_eq!(
            linux_resources(Some(2000), 8000, 0),
            expect(2048, 800_000, 0)
        );
        assert_eq!(linux_resources(None, 2000, 0), expect(2048, 200_000, 0));
        assert_eq!(linux_resources(Some(0), 2000, 0), expect(2, 200_000, 0));
    }

    #[test]
    fn container_resources_by_qos() {
        const CAPACITY: i64 = 17_179_860_387;
        let cases = [
            (
                "guaranteed",
                cpu_mem("250m", "500Mi"),
                cpu_mem("250m", "500Mi"),
                (256, 25_000, 524_288_000, -997),
            ),
            (
                "burstable",
                cpu_mem("500m", "750Mi"),
                cpu_mem("250m", "500Mi"),
                (256, 50_000, 786_432_000, 970),
            ),
            (
                "best effort",
                ResourceList::new(),
                ResourceList::new(),
                (2, 0, 0, 1000),
            ),
        ];
        for (desc, limits, requests, (shares, quota, memory, oom)) in cases {
            let pod = pod_of(vec![container("c1", requirements(requests, limits))]);
            assert_eq!(
                container_resources(&pod, &spec(&pod).containers[0], CAPACITY, 0, &[]),
                v1::LinuxContainerResources {
                    cpu_shares: shares,
                    cpu_quota: quota,
                    cpu_period: 100_000,
                    memory_limit_in_bytes: memory,
                    oom_score_adj: oom,
                    unified: container_unified(),
                    ..Default::default()
                },
                "{desc}"
            );
        }
    }

    #[test]
    fn container_resources_requests_and_limits() {
        let resources = |own: ResourceRequirements, pod_level: Option<ResourceRequirements>| {
            let pod = pod(PodSpec {
                containers: vec![container("c1", own)],
                resources: pod_level,
                ..Default::default()
            });
            let r = container_resources(&pod, &spec(&pod).containers[0], 16 * 1024 * MI, 0, &[]);
            (
                r.cpu_shares,
                r.cpu_quota,
                r.cpu_period,
                r.memory_limit_in_bytes,
            )
        };
        assert_eq!(
            resources(
                requirements(cpu_mem("1", "128Mi"), cpu_mem("3", "256Mi")),
                None
            ),
            (1024, 300_000, 100_000, 256 * MI)
        );
        assert_eq!(
            resources(
                requirements(cpu_mem("2", "128Mi"), ResourceList::new()),
                None
            ),
            (2048, 0, 100_000, 0)
        );
        assert_eq!(
            resources(
                requirements(cpu_mem("1", "128Mi"), ResourceList::new()),
                Some(requirements(ResourceList::new(), cpu_mem("3", "256Mi")))
            ),
            (1024, 300_000, 100_000, 256 * MI)
        );
        assert_eq!(
            resources(requirements(cpu_mem("1", ""), cpu_mem("1", "")), None),
            (1024, 100_000, 100_000, 0)
        );
        assert_eq!(
            resources(requirements(ResourceList::new(), cpu_mem("2", "")), None),
            (2048, 200_000, 100_000, 0)
        );
    }

    #[test]
    fn every_huge_page_size_of_the_node_is_limited() {
        const KIB: u64 = 1024;
        let sizes = [64 * KIB, 2 * KIB * KIB, KIB * KIB * KIB];
        let limits = |pod_level: &[(&str, &str)], own: &[(&str, &str)]| -> Vec<(String, u64)> {
            hugepage_limits(&sizes, Some(&list(pod_level)), Some(&list(own)))
                .into_iter()
                .map(|limit| (limit.page_size, limit.limit))
                .collect()
        };
        let expected = |small: u64, medium: u64, large: u64| {
            [("64KB", small), ("2MB", medium), ("1GB", large)]
                .map(|(size, limit)| (size.to_owned(), limit))
        };
        assert_eq!(limits(&[], &[(CPU, "1")]), expected(0, 0, 0));
        assert_eq!(
            limits(&[], &[("hugepages-2Mi", "2Mi"), ("hugepages-1Gi", "2Gi")]),
            expected(0, 2 * KIB * KIB, 2 * KIB * KIB * KIB)
        );
        // The container's own limit goes before the pod's.
        assert_eq!(
            limits(
                &[("hugepages-2Mi", "6Mi"), ("hugepages-64Ki", "128Ki")],
                &[("hugepages-2Mi", "4Mi")]
            ),
            expected(128 * KIB, 4 * KIB * KIB, 0)
        );
        // The same size in other words, one the node does not have, and none at all.
        assert_eq!(
            limits(
                &[],
                &[
                    ("hugepages-2048Ki", "2Mi"),
                    ("hugepages-32Mi", "32Mi"),
                    ("hugepages-bogus", "2Mi"),
                ]
            ),
            expected(0, 2 * KIB * KIB, 0)
        );
        assert_eq!(
            hugepage_size_name(KIB * KIB * KIB * KIB),
            Some("1024GB".to_owned())
        );
        assert_eq!(hugepage_size_name(3000), None);
    }

    #[test]
    fn the_pods_cgroup_has_the_huge_pages_of_the_whole_pod() {
        let pages = |amount: &str| {
            let amounts = list(&[("hugepages-2Mi", amount)]);
            requirements(amounts.clone(), amounts)
        };
        let huge_pages = |spec: PodSpec| pod_cgroup(&pod(spec), None).huge_pages;
        let two = vec![container("a", pages("4Mi")), container("b", pages("2Mi"))];
        let mib = MI.unsigned_abs();
        assert_eq!(
            huge_pages(PodSpec {
                containers: two.clone(),
                init_containers: Some(vec![container("i", pages("8Mi"))]),
                ..Default::default()
            }),
            BTreeMap::from([(2 * mib, 8 * mib)])
        );
        assert_eq!(
            huge_pages(PodSpec {
                containers: two,
                resources: Some(pages("10Mi")),
                ..Default::default()
            }),
            BTreeMap::from([(2 * mib, 10 * mib)])
        );
        let none = requirements(cpu_mem("1", ""), ResourceList::new());
        assert!(
            huge_pages(PodSpec {
                containers: vec![container("a", none)],
                ..Default::default()
            })
            .is_empty()
        );
        // The slice has a limit for each size of the node, and for no other.
        let pod = pod(PodSpec {
            containers: vec![container("a", pages("4Mi"))],
            ..Default::default()
        });
        let limits = |sizes: &[u64]| pod_cgroup(&pod, None).slice_limits(sizes).huge_pages;
        let sizes = [2 * mib, 1024 * mib];
        let expected = BTreeMap::from([(2 * mib, 4 * mib), (1024 * mib, 0)]);
        assert_eq!(limits(&sizes), expected);
        assert_eq!(limits(&sizes[1..]), BTreeMap::from([(1024 * mib, 0)]));
    }

    #[test]
    fn sandbox_resources_with_and_without_overhead() {
        let expect = |shares, quota, memory| {
            Some(v1::LinuxContainerResources {
                cpu_period: 100_000,
                cpu_quota: quota,
                cpu_shares: shares,
                memory_limit_in_bytes: memory,
                unified: oom_group(),
                ..Default::default()
            })
        };
        let with_overhead = pod(PodSpec {
            containers: vec![container(
                "c",
                requirements(cpu_mem("2", "128Mi"), cpu_mem("4", "256Mi")),
            )],
            overhead: Some(cpu_mem("1", "128Mi")),
            ..Default::default()
        });
        assert_eq!(
            sandbox_resources(&with_overhead),
            (
                expect(1024, 100_000, 134_217_728),
                expect(2048, 400_000, 268_435_456)
            )
        );

        let without_overhead = pod_of(vec![container(
            "c",
            requirements(cpu_mem("", "128Mi"), cpu_mem("", "256Mi")),
        )]);
        assert_eq!(
            sandbox_resources(&without_overhead),
            (
                Some(v1::LinuxContainerResources::default()),
                expect(2, 0, 268_435_456)
            )
        );

        let pod_level = pod(PodSpec {
            resources: Some(requirements(cpu_mem("4", "512Mi"), cpu_mem("8", "1Gi"))),
            containers: vec![container(
                "c1",
                requirements(cpu_mem("1", "128Mi"), cpu_mem("2", "256Mi")),
            )],
            ..Default::default()
        });
        assert_eq!(
            sandbox_resources(&pod_level).1,
            expect(4096, 800_000, 1_073_741_824)
        );

        let partly_limited = pod_of(vec![
            container(
                "c1",
                requirements(cpu_mem("1", "128Mi"), cpu_mem("2", "256Mi")),
            ),
            container(
                "c2",
                requirements(cpu_mem("500m", "64Mi"), ResourceList::new()),
            ),
        ]);
        assert_eq!(sandbox_resources(&partly_limited).1, expect(1536, 0, 0));
    }

    fn cgroup(shares: i64, quota: Option<i64>, memory: Option<i64>) -> PodCgroup {
        PodCgroup {
            cpu_weight: Some(cpu_weight(shares)),
            cpu_max: quota.map(|q| (q, 100_000)),
            memory_max: memory,
            swap_max: None,
            pids_max: None,
            huge_pages: BTreeMap::new(),
        }
    }

    #[test]
    fn pod_cgroup_from_containers() {
        let none = ResourceList::new;
        let case = |containers: Vec<ResourceRequirements>| {
            pod_cgroup(
                &pod_of(containers.into_iter().map(|r| container("c", r)).collect()),
                None,
            )
        };
        assert_eq!(
            case(vec![requirements(none(), none())]),
            cgroup(2, None, None)
        );
        assert_eq!(
            case(vec![requirements(cpu_mem("100m", "100Mi"), none())]),
            cgroup(102, None, None)
        );
        assert_eq!(
            case(vec![requirements(
                cpu_mem("100m", "100Mi"),
                cpu_mem("200m", "200Mi")
            )]),
            cgroup(102, Some(20_000), Some(200 * MI))
        );
        assert_eq!(
            case(vec![
                requirements(cpu_mem("100m", "100Mi"), cpu_mem("200m", "200Mi")),
                requirements(cpu_mem("100m", "100Mi"), none()),
            ]),
            cgroup(204, None, None)
        );
        assert_eq!(
            case(vec![requirements(
                cpu_mem("100m", "100Mi"),
                cpu_mem("100m", "100Mi")
            )]),
            cgroup(102, Some(10_000), Some(100 * MI))
        );

        let with_init = pod(PodSpec {
            containers: vec![
                container(
                    "a",
                    requirements(cpu_mem("100m", "100m"), cpu_mem("100m", "100Mi")),
                ),
                container("b", requirements(cpu_mem("100m", "100m"), none())),
            ],
            init_containers: Some(vec![
                container(
                    "c",
                    requirements(cpu_mem("100m", "100m"), cpu_mem("100m", "100Mi")),
                ),
                container("d", requirements(cpu_mem("100m", "100m"), none())),
            ]),
            ..Default::default()
        });
        assert_eq!(pod_cgroup(&with_init, None), cgroup(204, None, None));
    }

    #[test]
    fn pod_cgroup_from_pod_level_resources() {
        let none = ResourceList::new;
        let case = |pod_level: ResourceRequirements, containers: Vec<ResourceRequirements>| {
            pod_cgroup(
                &pod(PodSpec {
                    resources: Some(pod_level),
                    containers: containers.into_iter().map(|r| container("c", r)).collect(),
                    ..Default::default()
                }),
                None,
            )
        };
        let empty = || requirements(none(), none());
        assert_eq!(
            case(
                ResourceRequirements {
                    requests: Some(none()),
                    limits: Some(none()),
                    ..Default::default()
                },
                vec![empty()]
            ),
            cgroup(2, None, None)
        );
        assert_eq!(
            case(
                requirements(cpu_mem("100m", "100Mi"), none()),
                vec![empty()]
            ),
            cgroup(102, None, None)
        );
        assert_eq!(
            case(
                requirements(cpu_mem("100m", "100Mi"), none()),
                vec![requirements(cpu_mem("10m", "50Mi"), none())]
            ),
            cgroup(102, None, None)
        );
        assert_eq!(
            case(
                requirements(cpu_mem("100m", "100Mi"), cpu_mem("200m", "200Mi")),
                vec![empty()]
            ),
            cgroup(102, Some(20_000), Some(200 * MI))
        );
        assert_eq!(
            case(
                requirements(cpu_mem("100m", "100Mi"), cpu_mem("200m", "200Mi")),
                vec![requirements(
                    cpu_mem("10m", "50Mi"),
                    cpu_mem("50m", "100Mi")
                )]
            ),
            cgroup(102, Some(20_000), Some(200 * MI))
        );
        assert_eq!(
            case(
                requirements(cpu_mem("200m", "300Mi"), none()),
                vec![requirements(
                    cpu_mem("200m", "200Mi"),
                    cpu_mem("200m", "200Mi")
                )]
            ),
            cgroup(204, Some(20_000), Some(200 * MI))
        );
        assert_eq!(
            case(
                requirements(cpu_mem("100m", "100Mi"), cpu_mem("100m", "100Mi")),
                vec![empty()]
            ),
            cgroup(102, Some(10_000), Some(100 * MI))
        );
        assert_eq!(
            case(
                requirements(cpu_mem("100m", "100Mi"), cpu_mem("100m", "100Mi")),
                vec![requirements(
                    cpu_mem("10m", "50Mi"),
                    cpu_mem("50m", "100Mi")
                )]
            ),
            cgroup(102, Some(10_000), Some(100 * MI))
        );

        let with_init = pod(PodSpec {
            resources: Some(requirements(
                cpu_mem("100m", "100Mi"),
                cpu_mem("100m", "100Mi"),
            )),
            containers: vec![container(
                "c",
                requirements(cpu_mem("10m", "50Mi"), cpu_mem("50m", "50Mi")),
            )],
            init_containers: Some(vec![container(
                "i",
                requirements(cpu_mem("10m", "50Mi"), cpu_mem("50m", "50Mi")),
            )]),
            ..Default::default()
        });
        assert_eq!(
            pod_cgroup(&with_init, None),
            cgroup(102, Some(10_000), Some(100 * MI))
        );
    }

    #[test]
    fn pod_cgroup_counts_overhead_and_sidecars() {
        let limited = || requirements(cpu_mem("100m", "100Mi"), cpu_mem("200m", "200Mi"));
        let with_overhead = pod(PodSpec {
            containers: vec![container("c", limited())],
            overhead: Some(cpu_mem("100m", "50Mi")),
            ..Default::default()
        });
        assert_eq!(
            pod_cgroup(&with_overhead, None),
            cgroup(204, Some(30_000), Some(250 * MI))
        );

        let unlimited_with_overhead = pod(PodSpec {
            containers: vec![container(
                "c",
                requirements(cpu_mem("100m", "100Mi"), ResourceList::new()),
            )],
            overhead: Some(cpu_mem("100m", "50Mi")),
            ..Default::default()
        });
        assert_eq!(
            pod_cgroup(&unlimited_with_overhead, None),
            cgroup(204, None, None)
        );

        let with_sidecar = pod(PodSpec {
            containers: vec![container("c", limited())],
            init_containers: Some(vec![
                container(
                    "big-init",
                    requirements(cpu_mem("500m", "100Mi"), cpu_mem("500m", "200Mi")),
                ),
                sidecar("s", limited()),
                container("init", limited()),
            ]),
            ..Default::default()
        });
        assert_eq!(
            pod_cgroup(&with_sidecar, None),
            cgroup(512, Some(50_000), Some(400 * MI))
        );
    }

    #[test]
    fn pod_cgroup_pids() {
        let pod = pod_of(vec![]);
        assert_eq!(pod_cgroup(&pod, Some(4096)).pids_max, Some(4096));
        assert_eq!(pod_cgroup(&pod, Some(0)).pids_max, None);
        assert_eq!(pod_cgroup(&pod, Some(-1)).pids_max, None);
        assert_eq!(pod_cgroup(&pod, None).pids_max, None);
    }

    const STANDARD_MEMORY: i64 = 8_000_000_000;

    fn memory(request: i64, limit: i64) -> ResourceRequirements {
        requirements(
            list(&[(MEMORY, &request.to_string())]),
            list(&[(MEMORY, &limit.to_string())]),
        )
    }

    fn sample() -> ResourceRequirements {
        memory(STANDARD_MEMORY / 8, 1000 + STANDARD_MEMORY / 8)
    }

    fn assert_oom(pod: &Pod, capacity: i64, expected: &[(&str, i64, i64)]) {
        let spec = spec(pod);
        for (name, low, high) in expected {
            let container = spec
                .containers
                .iter()
                .chain(spec.init_containers.iter().flatten())
                .find(|c| c.name == *name)
                .unwrap();
            let adjust = oom_score_adjust(pod, container, capacity);
            assert!((*low..=*high).contains(&adjust), "{name}: {adjust}");
        }
    }

    #[test]
    fn oom_score_adjust_by_qos() {
        let none = ResourceList::new;
        let one = |name: &str, resources| pod_of(vec![container(name, resources)]);
        assert_oom(
            &one("cpu-limit", requirements(none(), cpu_mem("10", ""))),
            4_000_000_000,
            &[("cpu-limit", 999, 999)],
        );
        assert_oom(
            &one(
                "memory-limit-cpu-request",
                requirements(cpu_mem("0", ""), cpu_mem("", "10G")),
            ),
            8_000_000_000,
            &[("memory-limit-cpu-request", 999, 999)],
        );
        assert_oom(
            &one("zero-memory-limit", requirements(none(), cpu_mem("", "0"))),
            7_230_457_451,
            &[("zero-memory-limit", 1000, 1000)],
        );
        assert_oom(
            &one("no-request-limit", ResourceRequirements::default()),
            4_000_000_000,
            &[("no-request-limit", 1000, 1000)],
        );
        assert_oom(
            &one(
                "equal-request-limit-cpu-memory",
                requirements(cpu_mem("5m", "10G"), cpu_mem("5m", "10G")),
            ),
            123_456_789,
            &[("equal-request-limit-cpu-memory", -997, -997)],
        );
        assert_oom(
            &one(
                "cpu-unlimited-memory-limited-with-requests",
                requirements(cpu_mem("5m", "4000000000"), cpu_mem("", "10G")),
            ),
            STANDARD_MEMORY,
            &[("cpu-unlimited-memory-limited-with-requests", 495, 505)],
        );
        assert_oom(
            &one(
                "request-no-limit",
                requirements(cpu_mem("5m", "7999999999"), none()),
            ),
            STANDARD_MEMORY,
            &[("request-no-limit", 3, 3)],
        );
        assert_oom(
            &one("burstable-unique-container", sample()),
            STANDARD_MEMORY,
            &[("burstable-unique-container", 875, 880)],
        );
    }

    #[test]
    fn oom_score_adjust_of_critical_pods() {
        let critical = |class: &str, priority| {
            pod(PodSpec {
                priority_class_name: Some(class.to_owned()),
                priority: Some(priority),
                containers: vec![container("c", ResourceRequirements::default())],
                ..Default::default()
            })
        };
        assert_oom(
            &critical("system-cluster-critical", 2_000_000_000),
            4_000_000_000,
            &[("c", 1000, 1000)],
        );
        assert_oom(
            &critical("system-node-critical", 2_000_001_000),
            4_000_000_000,
            &[("c", -997, -997)],
        );
        let mut static_pod = critical("system-node-critical", 0);
        assert_oom(&static_pod, 4_000_000_000, &[("c", 1000, 1000)]);
        static_pod.metadata.annotations =
            Some([(CONFIG_SOURCE_ANNOTATION.to_owned(), "file".to_owned())].into());
        assert_oom(&static_pod, 4_000_000_000, &[("c", -997, -997)]);
    }

    #[test]
    fn oom_score_adjust_with_sidecars() {
        let mixed = |init: Vec<Container>| {
            pod(PodSpec {
                init_containers: Some(init),
                containers: vec![container("main-1", sample())],
                ..Default::default()
            })
        };
        let init = || container("init-container", sample());
        let limit = 1000 + STANDARD_MEMORY / 8;
        assert_oom(
            &mixed(vec![init()]),
            STANDARD_MEMORY,
            &[("init-container", 875, 880), ("main-1", 875, 880)],
        );
        assert_oom(
            &mixed(vec![
                init(),
                sidecar(
                    "sidecar-small-container",
                    memory(STANDARD_MEMORY / 20, limit),
                ),
            ]),
            STANDARD_MEMORY,
            &[
                ("init-container", 875, 880),
                ("sidecar-small-container", 875, 875),
                ("main-1", 875, 875),
            ],
        );
        assert_oom(
            &mixed(vec![init(), sidecar("sidecar-container", sample())]),
            STANDARD_MEMORY,
            &[
                ("init-container", 875, 880),
                ("sidecar-container", 875, 875),
                ("main-1", 875, 875),
            ],
        );
        assert_oom(
            &mixed(vec![
                init(),
                sidecar("sidecar-big-container", memory(STANDARD_MEMORY / 2, limit)),
            ]),
            STANDARD_MEMORY,
            &[
                ("init-container", 875, 880),
                ("sidecar-big-container", 500, 500),
                ("main-1", 875, 875),
            ],
        );
    }

    #[test]
    fn oom_score_adjust_with_pod_level_resources() {
        const CAPACITY: i64 = 4_000_000_000;
        let pod_request = (STANDARD_MEMORY / 4).to_string();
        let pod_limit = (1000 + STANDARD_MEMORY / 4).to_string();
        let request = (STANDARD_MEMORY / 8).to_string();
        let limit = (1000 + STANDARD_MEMORY / 8).to_string();
        let empty = ResourceRequirements::default;
        let guaranteed_pod =
            || requirements(cpu_mem("5m", &pod_request), cpu_mem("5m", &pod_request));
        let burstable_pod = || requirements(cpu_mem("5m", &pod_request), cpu_mem("5m", &pod_limit));
        let equal = || requirements(cpu_mem("5m", &request), cpu_mem("5m", &request));
        let case = |pod_level, containers: Vec<Container>, init: Vec<Container>| {
            pod(PodSpec {
                resources: Some(pod_level),
                containers,
                init_containers: Some(init),
                ..Default::default()
            })
        };

        assert_oom(
            &case(
                guaranteed_pod(),
                vec![container("a", empty()), container("b", empty())],
                vec![],
            ),
            CAPACITY,
            &[("a", -997, -997), ("b", -997, -997)],
        );
        assert_oom(
            &case(
                guaranteed_pod(),
                vec![container("a", equal()), container("b", equal())],
                vec![],
            ),
            CAPACITY,
            &[("a", -997, -997), ("b", -997, -997)],
        );
        assert_oom(
            &case(
                guaranteed_pod(),
                vec![
                    container(
                        "a",
                        requirements(cpu_mem("3m", &request), cpu_mem("5m", &limit)),
                    ),
                    container("b", empty()),
                ],
                vec![],
            ),
            CAPACITY,
            &[("a", -997, -997), ("b", -997, -997)],
        );
        assert_oom(
            &case(
                burstable_pod(),
                vec![container("a", empty()), container("b", empty())],
                vec![],
            ),
            CAPACITY,
            &[("a", 750, 750), ("b", 750, 750)],
        );
        assert_oom(
            &case(
                burstable_pod(),
                vec![container("a", equal()), container("b", equal())],
                vec![],
            ),
            CAPACITY,
            &[("a", 750, 750), ("b", 750, 750)],
        );
        assert_oom(
            &case(
                burstable_pod(),
                vec![
                    container(
                        "a",
                        requirements(cpu_mem("3m", &request), cpu_mem("5m", &request)),
                    ),
                    container("b", empty()),
                ],
                vec![],
            ),
            CAPACITY,
            &[("a", 625, 625), ("b", 875, 875)],
        );
        assert_oom(
            &case(
                burstable_pod(),
                vec![container("a", empty())],
                vec![sidecar("s", empty())],
            ),
            CAPACITY,
            &[("a", 750, 750), ("s", 750, 750)],
        );
        let own = || requirements(cpu_mem("5m", &request), cpu_mem("5m", &limit));
        assert_oom(
            &case(
                burstable_pod(),
                vec![container("a", own())],
                vec![sidecar("s", own())],
            ),
            CAPACITY,
            &[("a", 750, 750), ("s", 750, 750)],
        );
        let sized = |request: &str| requirements(cpu_mem("5m", request), cpu_mem("5m", &pod_limit));
        assert_oom(
            &case(
                requirements(cpu_mem("5m", "2000000000"), cpu_mem("5m", &pod_limit)),
                vec![
                    container("a", sized("1000000000")),
                    container("b", sized("500000000")),
                ],
                vec![sidecar("s", sized("200000000"))],
            ),
            CAPACITY,
            &[("a", 725, 725), ("b", 850, 850), ("s", 850, 850)],
        );
    }

    fn names(components: &[&str]) -> Vec<String> {
        components.iter().map(|c| (*c).to_owned()).collect()
    }

    #[test]
    fn cgroup_name_to_systemd() {
        for (input, expected) in [
            (vec![], "/"),
            (vec!["Burstable"], "/Burstable.slice"),
            (
                vec!["Burstable", "pod-123"],
                "/Burstable.slice/Burstable-pod_123.slice",
            ),
            (
                vec!["BestEffort", "pod-6c1a4e95-6bb6-11e6-bc26-28d2444e470d"],
                "/BestEffort.slice/BestEffort-pod_6c1a4e95_6bb6_11e6_bc26_28d2444e470d.slice",
            ),
            (vec!["kubepods"], "/kubepods.slice"),
        ] {
            assert_eq!(systemd_slice_path(&names(&input)), expected);
        }
    }

    #[test]
    fn cgroup_name_to_systemd_basename() {
        for (input, expected) in [
            (vec!["system"], "system.slice"),
            (vec!["system", "Burstable"], "system-Burstable.slice"),
            (vec!["Burstable", "pod-123"], "Burstable-pod_123.slice"),
            (vec!["test", "a", "b"], "test-a-b.slice"),
            (
                vec!["test", "a", "b", "Burstable"],
                "test-a-b-Burstable.slice",
            ),
            (vec!["Burstable"], "Burstable.slice"),
            (
                vec!["BestEffort", "pod-6c1a4e95-6bb6-11e6-bc26-28d2444e470d"],
                "BestEffort-pod_6c1a4e95_6bb6_11e6_bc26_28d2444e470d.slice",
            ),
        ] {
            let path = systemd_slice_path(&names(&input));
            assert_eq!(path.rsplit('/').next(), Some(expected));
        }
    }

    #[test]
    fn pod_cgroup_placement_by_qos() {
        let with_uid = |resources| {
            let mut pod = pod_of(vec![container("c", resources)]);
            pod.metadata.uid = Some("6c1a4e95-6bb6-11e6-bc26-28d2444e470d".to_owned());
            pod
        };
        let guaranteed_pod = with_uid(guaranteed());
        assert_eq!(
            pod_cgroup_parent(&guaranteed_pod),
            "/kubepods.slice/kubepods-pod6c1a4e95_6bb6_11e6_bc26_28d2444e470d.slice"
        );
        let burstable_pod = with_uid(burstable()[0].clone());
        assert_eq!(
            pod_cgroup_parent(&burstable_pod),
            "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod6c1a4e95_6bb6_11e6_bc26_28d2444e470d.slice"
        );
        assert_eq!(
            pod_cgroup_path(&burstable_pod),
            PathBuf::from(
                "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod6c1a4e95_6bb6_11e6_bc26_28d2444e470d.slice"
            )
        );
        let best_effort_pod = with_uid(ResourceRequirements::default());
        assert_eq!(
            pod_cgroup_parent(&best_effort_pod),
            "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod6c1a4e95_6bb6_11e6_bc26_28d2444e470d.slice"
        );
    }
}
