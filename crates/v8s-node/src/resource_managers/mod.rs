//! Where on the machine a container's resources come from: the CPU manager, the memory
//! manager and the topology manager that has them and the device plugins agree on NUMA
//! nodes. Every policy is `none` unless configured; a pod whose resources cannot be
//! placed as the policies demand is refused, never run otherwise.
//!
//! [`ResourceManagers::admit`] places a pod, [`ResourceManagers::cpuset`] is what a
//! container's configuration gets, [`ResourceManagers::run`] keeps the containers
//! without CPUs of their own on the shared pool as it changes.

mod cpu;
mod cpu_assignment;
mod memory;
mod metrics;
mod topology;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use k8s_openapi::api::core::v1::{Container, Pod};
use v8s_api::quantity::Quantity;

use self::cpu::CpuManager;
pub use self::cpu::{CpuOptions, CpuPolicy};
pub(crate) use self::memory::Block;
pub use self::memory::MemoryPolicy;
use self::memory::{HUGEPAGES_PREFIX, MEMORY, MemoryManager, Order};
pub(crate) use self::metrics::collect as collect_metrics;
pub(crate) use self::topology::bit as topology_bit;
use self::topology::merge;
pub(crate) use self::topology::{Hint, Hints, Mask, Topology};
pub use self::topology::{TopologyOptions, TopologyPolicy, TopologyScope};
use crate::cri::{Runtime, v1};
use crate::devices::DeviceManager;
use crate::pod::admission::Obstacle;
use crate::pod::directory::PodDirectory;
use crate::pod::resources::{QosClass, qos_class};
use crate::pod::runtime_pod::{CONTAINER_NAME_LABEL, POD_UID_LABEL, uid};

/// How often running containers are put on the CPUs they should be on.
const RECONCILE_PERIOD: Duration = Duration::from_secs(10);

/// The policies of a node, upstream's defaults unless set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policies {
    pub cpu: CpuPolicy,
    pub cpu_options: CpuOptions,
    pub memory: MemoryPolicy,
    pub topology: TopologyPolicy,
    pub topology_options: TopologyOptions,
    pub topology_scope: TopologyScope,
    /// The CPUs of the system, as a list such as `0-1,8`; without it the static CPU
    /// policy takes as many as the node reserves CPU.
    pub reserved_cpus: Option<String>,
    /// NUMA node, `memory` or a huge page resource, and the bytes of it that are the
    /// system's.
    pub reserved_memory: Vec<(u32, String, u64)>,
}

impl Policies {
    /// The flags [`Policies::set`] knows, named as the kubelet names them.
    pub const FLAGS: [&'static str; 8] = [
        "cpu-manager-policy",
        "cpu-manager-policy-options",
        "memory-manager-policy",
        "topology-manager-policy",
        "topology-manager-policy-options",
        "topology-manager-scope",
        "reserved-cpus",
        "reserved-memory",
    ];

    /// Sets what the flag `name` stands for, each value in the kubelet's form.
    /// `reserved-memory` adds to what earlier ones reserved.
    ///
    /// # Errors
    /// When the value is not one the flag can have.
    pub fn set(&mut self, name: &str, value: &str) -> Result<(), String> {
        match name {
            "cpu-manager-policy" => self.cpu = CpuPolicy::parse(value)?,
            "cpu-manager-policy-options" => self.cpu_options = CpuOptions::parse(value)?,
            "memory-manager-policy" => self.memory = MemoryPolicy::parse(value)?,
            "topology-manager-policy" => self.topology = TopologyPolicy::parse(value)?,
            "topology-manager-policy-options" => {
                self.topology_options = TopologyOptions::parse(value)?;
            }
            "topology-manager-scope" => self.topology_scope = TopologyScope::parse(value)?,
            "reserved-cpus" => {
                topology::parse_cpu_list(value)?;
                self.reserved_cpus = Some(value.to_owned());
            }
            "reserved-memory" => self.reserve_memory(value)?,
            other => return Err(format!("{other} is no resource manager flag")),
        }
        Ok(())
    }

    // `<NUMA node>:<type>=<quantity>[,<type>=<quantity>...]`, several separated by `;`.
    fn reserve_memory(&mut self, value: &str) -> Result<(), String> {
        for reservation in value.split(';').filter(|part| !part.is_empty()) {
            let malformed = || {
                format!(
                    "the reserved memory has incorrect format, expected \
                     numaNodeID:type=quantity[,type=quantity...], got {reservation}"
                )
            };
            let (node, limits) = reservation.split_once(':').ok_or_else(malformed)?;
            if limits.contains(':') {
                return Err(malformed());
            }
            let node: u32 = node.parse().map_err(|_| {
                format!("failed to convert the NUMA node ID, expected integer, got {node}")
            })?;
            for limit in limits.split(',') {
                let (resource, quantity) = limit
                    .split_once('=')
                    .filter(|(_, quantity)| !quantity.contains('='))
                    .ok_or_else(|| {
                        format!(
                            "the reserved limit has incorrect value, expected type=quantity, got \
                             {limit}"
                        )
                    })?;
                if resource != MEMORY && !resource.starts_with(HUGEPAGES_PREFIX) {
                    return Err(format!(
                        "memory type conversion error, unknown type: {resource:?}"
                    ));
                }
                let unparsed = || format!("failed to parse the quantity: {quantity}");
                let parsed: Quantity = quantity.parse().map_err(|_| unparsed())?;
                let bytes = u64::try_from(parsed.value()).map_err(|_| unparsed())?;
                self.reserved_memory
                    .push((node, resource.to_owned(), bytes));
            }
        }
        Ok(())
    }
}

/// Why a pod is not placed: upstream's reason and words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub reason: &'static str,
    pub message: String,
}

impl Refusal {
    /// What stands in the way of a running pod that is refused other resources.
    pub(crate) fn obstacle(&self) -> Obstacle {
        match self.reason {
            "UnexpectedAdmissionError" => Obstacle::Transient,
            "SMTAlignmentError" => Obstacle::Infeasible,
            _ => Obstacle::Blocked,
        }
    }

    fn unexpected(error: &str) -> Self {
        Self {
            reason: "UnexpectedAdmissionError",
            message: format!("Allocate failed due to {error}, which is unexpected"),
        }
    }

    fn topology() -> Self {
        Self {
            reason: "TopologyAffinityError",
            message: "Resources cannot be allocated with Topology locality".to_owned(),
        }
    }

    fn out_of_cpu(message: String) -> Self {
        Self {
            reason: "OutOfcpu",
            message,
        }
    }

    fn out_of_memory(message: String) -> Self {
        Self {
            reason: "OutOfmemory",
            message,
        }
    }

    fn smt_alignment(message: String) -> Self {
        Self {
            reason: "SMTAlignmentError",
            message,
        }
    }
}

struct Managers {
    cpu: CpuManager,
    memory: MemoryManager,
}

pub(crate) struct ResourceManagers {
    topology: Topology,
    policy: TopologyPolicy,
    options: TopologyOptions,
    scope: TopologyScope,
    managers: Mutex<Managers>,
    devices: Arc<DeviceManager>,
    /// Why the configured policies cannot be honoured on this machine: no pod is
    /// placed until that is put right.
    broken: Option<String>,
}

/// What of the node is kept from pods, which the managers take the system's share
/// from.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NodeReserved {
    pub cpu_millis: u64,
    pub memory_bytes: u64,
}

// The pod's containers in the order they start, each with whether it has ended before
// the next starts.
fn containers(pod: &Pod) -> Vec<(&Container, bool)> {
    let Some(spec) = &pod.spec else {
        return Vec::new();
    };
    let init = spec.init_containers.iter().flatten().map(|container| {
        (
            container,
            container.restart_policy.as_deref() != Some("Always"),
        )
    });
    init.chain(spec.containers.iter().map(|container| (container, false)))
        .collect()
}

fn request(container: &Container, name: &str) -> Option<Quantity> {
    let resources = container.resources.as_ref()?;
    let lists = resources.requests.as_ref().or(resources.limits.as_ref())?;
    lists.get(name)?.0.parse().ok()
}

/// The CPUs a container gets for itself: whole CPUs asked for in a Guaranteed pod.
fn exclusive_cpus(pod: &Pod, container: &Container) -> usize {
    if qos_class(pod) != QosClass::Guaranteed {
        return 0;
    }
    let millis = request(container, "cpu").map_or(0, |cpu| cpu.milli_value());
    if millis <= 0 || millis % 1000 != 0 {
        return 0;
    }
    usize::try_from(millis / 1000).unwrap_or(0)
}

/// The memory and huge pages set aside for a container: what it asks for in a
/// Guaranteed pod.
fn pinned_memory(pod: &Pod, container: &Container) -> BTreeMap<String, u64> {
    if qos_class(pod) != QosClass::Guaranteed {
        return BTreeMap::new();
    }
    let lists = container
        .resources
        .as_ref()
        .and_then(|resources| resources.requests.as_ref().or(resources.limits.as_ref()));
    lists
        .into_iter()
        .flatten()
        .filter(|(name, _)| *name == MEMORY || name.starts_with(HUGEPAGES_PREFIX))
        .filter_map(|(name, quantity)| {
            let bytes = quantity.0.parse::<Quantity>().ok()?.value();
            let bytes = u64::try_from(bytes).ok().filter(|bytes| *bytes > 0)?;
            Some((name.clone(), bytes))
        })
        .collect()
}

impl ResourceManagers {
    /// The managers of a machine whose `/sys` is `sys`. A configuration this machine
    /// cannot honour is not an error here: it keeps every pod out, with the reason.
    pub(crate) fn new(
        policies: &Policies,
        sys: &Path,
        memory_bytes: u64,
        reserved: NodeReserved,
        root: &Path,
        devices: Arc<DeviceManager>,
    ) -> Self {
        let pinning = policies.cpu != CpuPolicy::None
            || policies.memory != MemoryPolicy::None
            || policies.topology != TopologyPolicy::None;
        let unpinned = |broken: Option<String>, devices| Self {
            managers: Mutex::new(Managers {
                cpu: CpuManager::unpinned(root),
                memory: MemoryManager::unpinned(root),
            }),
            topology: Topology::default(),
            policy: TopologyPolicy::None,
            options: TopologyOptions::default(),
            scope: TopologyScope::Container,
            devices,
            broken,
        };
        if !pinning {
            return unpinned(None, devices);
        }
        let built = Topology::read(sys, memory_bytes).and_then(|topology| {
            let options = policies.topology_options;
            if policies.topology != TopologyPolicy::None {
                if topology.nodes.len() > options.max_allowable_numa_nodes {
                    return Err(format!(
                        "unsupported on machines with more than {} NUMA Nodes",
                        options.max_allowable_numa_nodes
                    ));
                }
                let told = |node: &topology::NumaNode| node.distances.len() >= topology.nodes.len();
                if options.prefer_closest_numa_nodes && !topology.nodes.iter().all(told) {
                    return Err(
                        "the machine does not tell how far its NUMA nodes are from each other, \
                         which prefer-closest-numa-nodes needs"
                            .to_owned(),
                    );
                }
            }
            let cpu = CpuManager::new(
                policies.cpu,
                policies.cpu_options,
                &topology,
                policies.reserved_cpus.as_deref(),
                reserved.cpu_millis,
                root,
            )?;
            let memory = MemoryManager::new(
                policies.memory,
                &topology,
                &policies.reserved_memory,
                reserved.memory_bytes,
                root,
            )?;
            Ok((topology, cpu, memory))
        });
        match built {
            Ok((topology, cpu, memory)) => {
                metrics::start();
                Self {
                    topology,
                    policy: policies.topology,
                    options: policies.topology_options,
                    scope: policies.topology_scope,
                    managers: Mutex::new(Managers { cpu, memory }),
                    devices,
                    broken: None,
                }
            }
            Err(error) => {
                tracing::error!(%error, "the resource manager policies cannot be honoured; no pod is admitted");
                unpinned(Some(error), devices)
            }
        }
    }

    fn managers(&self) -> MutexGuard<'_, Managers> {
        self.managers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn merge(&self, hints: &[Hints]) -> (Hint, bool) {
        merge(self.policy, self.options, &self.topology, hints)
    }

    // What every provider says about where the container's resources can come from.
    fn hints(
        &self,
        managers: &Managers,
        pod: &Pod,
        container: &Container,
        reusable: &BTreeSet<u32>,
    ) -> Vec<Hints> {
        let pod_uid = uid(pod);
        let mut hints = vec![
            managers.cpu.hints(
                &self.topology,
                pod_uid,
                &container.name,
                exclusive_cpus(pod, container),
                reusable,
            ),
            managers.memory.hints(
                &self.topology,
                pod_uid,
                &container.name,
                &pinned_memory(pod, container),
            ),
        ];
        hints.extend(
            self.devices
                .hints(pod_uid, container, &self.topology.masks()),
        );
        hints
    }

    // What every provider says about where the resources of the pod as a whole can
    // come from: the most its init containers need one after the other, or what its
    // other containers need together, whichever is more.
    fn pod_hints(
        &self,
        managers: &Managers,
        pod: &Pod,
        containers: &[(&Container, bool)],
    ) -> Vec<Hints> {
        let pod_uid = uid(pod);
        let (mut cpus_at_once, mut cpus_together) = (0, 0);
        let mut memory_at_once: BTreeMap<String, u64> = BTreeMap::new();
        let mut memory_together: BTreeMap<String, u64> = BTreeMap::new();
        let mut hints = Vec::new();
        let masks = self.topology.masks();
        for (container, ends_first) in containers {
            let cpus = exclusive_cpus(pod, container);
            let memory = pinned_memory(pod, container);
            if *ends_first {
                cpus_at_once = cpus_at_once.max(cpus);
                for (resource, bytes) in memory {
                    let most = memory_at_once.entry(resource).or_default();
                    *most = (*most).max(bytes);
                }
            } else {
                cpus_together += cpus;
                for (resource, bytes) in memory {
                    let sum = memory_together.entry(resource).or_default();
                    *sum = sum.saturating_add(bytes);
                }
            }
            hints.extend(self.devices.hints(pod_uid, container, &masks));
        }
        for (resource, bytes) in memory_at_once {
            let most = memory_together.entry(resource).or_default();
            *most = (*most).max(bytes);
        }
        // No container is called by the empty name: the hints are for free resources.
        hints.push(managers.cpu.hints(
            &self.topology,
            pod_uid,
            "",
            cpus_at_once.max(cpus_together),
            &BTreeSet::new(),
        ));
        hints.push(
            managers
                .memory
                .hints(&self.topology, pod_uid, "", &memory_together),
        );
        hints
    }

    // Counts a pod or container the policy did not let in.
    fn not_aligned(&self, scope: &str) -> Refusal {
        if self.policy == TopologyPolicy::SingleNumaNode {
            metrics::ALIGNMENT_FAILURES
                .with(&[scope, metrics::BOUNDARY_NUMA_NODE])
                .inc();
        }
        Refusal::topology()
    }

    fn aligned(&self, scope: &str) {
        if self.policy == TopologyPolicy::SingleNumaNode {
            metrics::ALIGNED
                .with(&[scope, metrics::BOUNDARY_NUMA_NODE])
                .inc();
        }
    }

    // CPUs and memory for every container; the NUMA nodes each container's devices
    // are then to come from.
    fn place(&self, pod: &Pod, active: &[&str]) -> Result<BTreeMap<String, Mask>, Refusal> {
        let pod_uid = uid(pod);
        let aligning = self.policy != TopologyPolicy::None;
        let anywhere = Hint {
            nodes: None,
            preferred: false,
        };
        let mut affinity = BTreeMap::new();
        let mut managers = self.managers();
        let mut all: Vec<&str> = active.to_vec();
        all.push(pod_uid);
        managers.cpu.release_others(&all);
        managers.memory.release_others(&all);

        let containers = containers(pod);
        // With the pod as the scope all containers come from the nodes that suit the
        // pod as a whole.
        let mut shared: Option<Hint> = None;
        if aligning && self.scope == TopologyScope::Pod {
            let placed = containers.iter().all(|(container, _)| {
                let name = &container.name;
                (exclusive_cpus(pod, container) == 0
                    || managers.cpu.assigned(pod_uid, name).is_some())
                    && (pinned_memory(pod, container).is_empty()
                        || managers.memory.assigned(pod_uid, name).is_some())
            });
            // A pod that is placed stays where it is.
            let hint = if placed {
                anywhere
            } else {
                let hints = self.pod_hints(&managers, pod, &containers);
                let (hint, admit) = self.merge(&hints);
                if !admit {
                    return Err(self.not_aligned(metrics::SCOPE_POD));
                }
                hint
            };
            shared = Some(hint);
        }

        let mut reusable: BTreeSet<u32> = BTreeSet::new();
        let mut ended: Vec<&str> = Vec::new();
        for (container, ends_first) in &containers {
            let hint = match shared {
                Some(hint) => hint,
                None if aligning => {
                    let hints = self.hints(&managers, pod, container, &reusable);
                    let (hint, admit) = self.merge(&hints);
                    if !admit {
                        return Err(self.not_aligned(metrics::SCOPE_CONTAINER));
                    }
                    hint
                }
                None => anywhere,
            };
            let cpus = managers.cpu.allocate(
                pod_uid,
                &container.name,
                exclusive_cpus(pod, container),
                hint.nodes,
                &reusable,
            )?;
            let order = Order {
                ends_first: *ends_first,
                ended: &ended,
            };
            managers.memory.allocate(
                &self.topology,
                pod_uid,
                &container.name,
                order,
                &pinned_memory(pod, container),
                hint,
            )?;
            if let Some(nodes) = hint.nodes {
                affinity.insert(container.name.clone(), nodes);
            }
            if *ends_first {
                reusable.extend(cpus);
                ended.push(&container.name);
            } else {
                reusable.retain(|cpu| !cpus.contains(cpu));
            }
            if shared.is_none() {
                self.aligned(metrics::SCOPE_CONTAINER);
            }
        }
        if shared.is_some() {
            self.aligned(metrics::SCOPE_POD);
        }
        Ok(affinity)
    }

    /// Places the pod: CPUs, memory and devices for every container, on the NUMA nodes
    /// the topology policy lets them come from. `active` are the UIDs of the other
    /// pods that run on the node or are about to; what any further pod held is free.
    /// A container that is placed stays where it is.
    ///
    /// # Errors
    /// With upstream's reasons: `TopologyAffinityError` when the policy does not let
    /// the resources come from where they are, `OutOfcpu`, `OutOfmemory` or
    /// `SMTAlignmentError` when a manager cannot serve the request, and
    /// `UnexpectedAdmissionError` for devices and everything else.
    pub(crate) async fn admit(&self, pod: &Pod, active: &[&str]) -> Result<(), Refusal> {
        if let Some(broken) = &self.broken {
            return Err(Refusal::unexpected(broken));
        }
        metrics::TOPOLOGY_ADMISSION_REQUESTS.get().inc();
        let started = Instant::now();
        let placed = match self.place(pod, active) {
            Ok(affinity) => {
                let devices = self.devices.admit(pod, active, &affinity).await;
                devices.map_err(|error| Refusal::unexpected(&error))
            }
            Err(refusal) => Err(refusal),
        };
        metrics::TOPOLOGY_ADMISSION_DURATION
            .get()
            .observe(started.elapsed().as_secs_f64() * 1000.0);
        if placed.is_err() {
            metrics::TOPOLOGY_ADMISSION_ERRORS.get().inc();
        }
        placed
    }

    /// The `cpuset.cpus` and `cpuset.mems` the container runs with; `None` where
    /// nothing is pinned.
    pub(crate) fn cpuset(
        &self,
        pod: &Pod,
        container: &Container,
    ) -> (Option<String>, Option<String>) {
        let managers = self.managers();
        (
            managers.cpu.cpuset(uid(pod), &container.name),
            managers.memory.cpuset_mems(uid(pod), &container.name),
        )
    }

    /// Whether the policies give containers CPUs, and memory, for themselves.
    pub(crate) fn pins(&self) -> (bool, bool) {
        let managers = self.managers();
        (managers.cpu.is_static(), managers.memory.is_static())
    }

    /// The CPUs that are the container's own.
    pub(crate) fn container_cpus(&self, pod_uid: &str, container: &str) -> Vec<u32> {
        let managers = self.managers();
        let cpus = managers.cpu.assigned(pod_uid, container);
        cpus.into_iter().flatten().copied().collect()
    }

    /// The memory set aside for the container.
    pub(crate) fn container_memory(&self, pod_uid: &str, container: &str) -> Vec<Block> {
        let managers = self.managers();
        let blocks = managers.memory.assigned(pod_uid, container);
        blocks.cloned().unwrap_or_default()
    }

    /// The CPUs containers can get for themselves.
    pub(crate) fn allocatable_cpus(&self) -> Vec<u32> {
        self.managers().cpu.allocatable().into_iter().collect()
    }

    /// The memory that can be set aside for containers: NUMA node, resource, bytes.
    pub(crate) fn allocatable_memory(&self) -> Vec<(u32, String, u64)> {
        self.managers().memory.allocatable()
    }

    /// Keeps the running containers on the CPUs they should be on, for good: those
    /// without CPUs of their own move as the shared pool shrinks and grows.
    pub(crate) async fn run<R: Runtime>(&self, runtime: &R, pods: &PodDirectory) {
        // Container ID to the CPUs it was last put on.
        let mut applied: HashMap<String, String> = HashMap::new();
        let mut tick = tokio::time::interval(RECONCILE_PERIOD);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if self.managers().cpu.cpuset("", "").is_none() {
                continue;
            }
            let containers = match runtime.list_containers(None).await {
                Ok(containers) => containers,
                Err(error) => {
                    tracing::warn!(error = %error.message, "listing containers to reconcile their CPUs");
                    continue;
                }
            };
            let active: BTreeSet<String> = pods
                .active()
                .iter()
                .map(|pod| uid(pod).to_owned())
                .collect();
            let running = i32::from(v1::ContainerState::ContainerRunning);
            applied.retain(|id, _| containers.iter().any(|container| container.id == *id));
            for container in containers.iter().filter(|c| c.state == running) {
                let (Some(pod_uid), Some(name)) = (
                    container.labels.get(POD_UID_LABEL),
                    container.labels.get(CONTAINER_NAME_LABEL),
                ) else {
                    continue;
                };
                if !active.contains(pod_uid) {
                    continue;
                }
                let Some(cpus) = self.managers().cpu.cpuset(pod_uid, name) else {
                    continue;
                };
                if applied.get(&container.id) == Some(&cpus) {
                    continue;
                }
                let resources = v1::LinuxContainerResources {
                    cpuset_cpus: cpus.clone(),
                    ..v1::LinuxContainerResources::default()
                };
                match runtime
                    .update_container_resources(&container.id, resources)
                    .await
                {
                    Ok(()) => {
                        applied.insert(container.id.clone(), cpus);
                    }
                    Err(error) => {
                        tracing::warn!(container = %container.id, error = %error.message, "moving a container to its CPUs");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
