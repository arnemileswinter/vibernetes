//! Where on the machine a container's resources come from: the CPU manager, the memory
//! manager and the topology manager that has them and the device plugins agree on NUMA
//! nodes. Every policy is `none` unless configured; a pod whose resources cannot be
//! placed as the policies demand is refused, never run otherwise.
//!
//! [`ResourceManagers::admit`] places a pod, [`ResourceManagers::cpuset`] is what a
//! container's configuration gets, [`ResourceManagers::run`] keeps the containers
//! without CPUs of their own on the shared pool as it changes.

mod cpu;
mod memory;
mod topology;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Container, Pod};
use v8s_api::quantity::Quantity;

pub use self::cpu::CpuPolicy;
use self::cpu::CpuManager;
pub(crate) use self::memory::Block;
pub use self::memory::MemoryPolicy;
use self::memory::{Ended, HUGEPAGES_PREFIX, MEMORY, MemoryManager};
pub(crate) use self::topology::bit as topology_bit;
pub(crate) use self::topology::{Hint, Hints, Mask, Topology};
pub use self::topology::{TopologyPolicy, TopologyScope};
use self::topology::{MAX_NUMA_NODES, merge};
use crate::cri::{Runtime, v1};
use crate::devices::DeviceManager;
use crate::pod::directory::PodDirectory;
use crate::pod::resources::{QosClass, qos_class};
use crate::pod::runtime_pod::{CONTAINER_NAME_LABEL, POD_UID_LABEL, uid};

/// How often running containers are put on the CPUs they should be on.
const RECONCILE_PERIOD: Duration = Duration::from_secs(10);

/// The policies of a node, upstream's defaults unless set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policies {
    pub cpu: CpuPolicy,
    pub memory: MemoryPolicy,
    pub topology: TopologyPolicy,
    pub topology_scope: TopologyScope,
    /// The CPUs of the system, as a list such as `0-1,8`; without it the static CPU
    /// policy takes as many as the node reserves CPU.
    pub reserved_cpus: Option<String>,
    /// NUMA node and the bytes of its memory that are the system's.
    pub reserved_memory: Vec<(u32, u64)>,
}

impl Policies {
    /// The flags [`Policies::set`] knows, named as the kubelet names them.
    pub const FLAGS: [&'static str; 6] = [
        "cpu-manager-policy",
        "memory-manager-policy",
        "topology-manager-policy",
        "topology-manager-scope",
        "reserved-cpus",
        "reserved-memory",
    ];

    /// Sets what the flag `name` stands for. `reserved-memory` is
    /// `<NUMA node>:memory=<quantity>`, several separated by commas or given one
    /// after the other.
    ///
    /// # Errors
    /// When the value is not one the flag can have.
    pub fn set(&mut self, name: &str, value: &str) -> Result<(), String> {
        match name {
            "cpu-manager-policy" => self.cpu = CpuPolicy::parse(value)?,
            "memory-manager-policy" => self.memory = MemoryPolicy::parse(value)?,
            "topology-manager-policy" => self.topology = TopologyPolicy::parse(value)?,
            "topology-manager-scope" => self.topology_scope = TopologyScope::parse(value)?,
            "reserved-cpus" => {
                topology::parse_cpu_list(value)?;
                self.reserved_cpus = Some(value.to_owned());
            }
            "reserved-memory" => {
                for part in value.split(',') {
                    let invalid = || format!("{part:?} is not <NUMA node>:memory=<quantity>");
                    let (node, amount) = part.split_once(":memory=").ok_or_else(invalid)?;
                    let node: u32 = node.trim().parse().map_err(|_| invalid())?;
                    let amount: Quantity = amount.trim().parse().map_err(|_| invalid())?;
                    let bytes = u64::try_from(amount.value()).map_err(|_| invalid())?;
                    self.reserved_memory.push((node, bytes));
                }
            }
            other => return Err(format!("{other} is no resource manager flag")),
        }
        Ok(())
    }
}

/// Why a pod is not placed, in upstream's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub reason: &'static str,
    pub message: String,
}

impl Refusal {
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
}

struct Managers {
    cpu: CpuManager,
    memory: MemoryManager,
}

pub(crate) struct ResourceManagers {
    topology: Topology,
    policy: TopologyPolicy,
    scope: TopologyScope,
    managers: Mutex<Managers>,
    devices: Arc<DeviceManager>,
    /// Why the configured policies cannot be honoured on this machine: no pod is
    /// placed until that is put right.
    broken: Option<String>,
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
    /// The managers of a machine whose `/sys` is `sys`. `reserved_cpu_millis` is the
    /// CPU the node reserves for the system. A configuration this machine cannot
    /// honour is not an error here: it keeps every pod out, with the reason.
    pub(crate) fn new(
        policies: &Policies,
        sys: &Path,
        memory_bytes: u64,
        reserved_cpu_millis: u64,
        root: &Path,
        devices: Arc<DeviceManager>,
    ) -> Self {
        let pinning = policies.cpu != CpuPolicy::None
            || policies.memory != MemoryPolicy::None
            || policies.topology != TopologyPolicy::None;
        let unpinned = |broken: Option<String>, devices| {
            let topology = Topology::default();
            Self {
                managers: Mutex::new(Managers {
                    cpu: CpuManager::unpinned(root),
                    memory: MemoryManager::unpinned(root),
                }),
                topology,
                policy: TopologyPolicy::None,
                scope: TopologyScope::Container,
                devices,
                broken,
            }
        };
        if !pinning {
            return unpinned(None, devices);
        }
        let built = Topology::read(sys, memory_bytes).and_then(|topology| {
            if policies.topology != TopologyPolicy::None && topology.nodes.len() > MAX_NUMA_NODES {
                return Err(format!(
                    "the machine has {} NUMA nodes, the topology manager aligns at most \
                     {MAX_NUMA_NODES}",
                    topology.nodes.len()
                ));
            }
            let cpu = CpuManager::new(
                policies.cpu,
                &topology,
                policies.reserved_cpus.as_deref(),
                reserved_cpu_millis,
                root,
            )?;
            let memory =
                MemoryManager::new(policies.memory, &topology, &policies.reserved_memory, root)?;
            Ok((topology, cpu, memory))
        });
        match built {
            Ok((topology, cpu, memory)) => Self {
                topology,
                policy: policies.topology,
                scope: policies.topology_scope,
                managers: Mutex::new(Managers { cpu, memory }),
                devices,
                broken: None,
            },
            Err(error) => {
                tracing::error!(%error, "the resource manager policies cannot be honoured; no pod is admitted");
                unpinned(Some(error), devices)
            }
        }
    }

    fn managers(&self) -> MutexGuard<'_, Managers> {
        self.managers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // What every provider says about where the container's resources can come from.
    fn hints(
        &self,
        managers: &Managers,
        pod: &Pod,
        container: &Container,
        reusable: &BTreeSet<u32>,
        ended: Ended<'_>,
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
                ended,
            ),
        ];
        hints.extend(self.devices.hints(pod_uid, container, &self.topology.masks()));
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
            hints.extend(self.devices.hints(pod_uid, container, &self.topology.masks()));
        }
        for (resource, bytes) in memory_at_once {
            let most = memory_together.entry(resource).or_default();
            *most = (*most).max(bytes);
        }
        let nobody = Ended {
            pod_uid,
            containers: &[],
        };
        // No container is called by the empty name: the hints are for free resources.
        hints.push(managers.cpu.hints(
            &self.topology,
            pod_uid,
            "",
            cpus_at_once.max(cpus_together),
            &BTreeSet::new(),
        ));
        hints.push(managers.memory.hints(
            &self.topology,
            pod_uid,
            "",
            &memory_together,
            nobody,
        ));
        hints
    }

    /// Places the pod: CPUs, memory and devices for every container, on the NUMA nodes
    /// the topology policy lets them come from. `active` are the UIDs of the other
    /// pods that run on the node or are about to; what any further pod held is free.
    /// A container that is placed stays where it is.
    ///
    /// # Errors
    /// `TopologyAffinityError` when the policy does not let the resources come from
    /// where they are, `UnexpectedAdmissionError` when there are too few.
    pub(crate) async fn admit(&self, pod: &Pod, active: &[&str]) -> Result<(), Refusal> {
        if let Some(broken) = &self.broken {
            return Err(Refusal::unexpected(broken));
        }
        let pod_uid = uid(pod);
        let mut affinity: BTreeMap<String, Mask> = BTreeMap::new();
        {
            let mut managers = self.managers();
            let mut all: Vec<&str> = active.to_vec();
            all.push(pod_uid);
            managers.cpu.release_others(&all);
            managers.memory.release_others(&all);

            let containers = containers(pod);
            // With the pod as the scope all containers come from the nodes that suit
            // every one of them.
            let mut shared: Option<Hint> = None;
            if self.scope == TopologyScope::Pod && self.policy != TopologyPolicy::None {
                let placed = containers.iter().all(|(container, _)| {
                    let name = &container.name;
                    (exclusive_cpus(pod, container) == 0
                        || managers.cpu.assigned(pod_uid, name).is_some())
                        && (pinned_memory(pod, container).is_empty()
                            || managers.memory.assigned(pod_uid, name).is_some())
                });
                // A pod that is placed stays where it is.
                let hint = if placed {
                    Hint {
                        nodes: None,
                        preferred: true,
                    }
                } else {
                    let hints = self.pod_hints(&managers, pod, &containers);
                    let (hint, admit) = merge(self.policy, self.topology.all_nodes(), &hints);
                    if !admit {
                        return Err(Refusal::topology());
                    }
                    hint
                };
                shared = Some(hint);
            }

            let mut reusable: BTreeSet<u32> = BTreeSet::new();
            let mut ended_names: Vec<&str> = Vec::new();
            for (container, ends_first) in &containers {
                let ended = Ended {
                    pod_uid,
                    containers: &ended_names,
                };
                let hint = match shared {
                    Some(hint) => hint,
                    None => {
                        let hints = self.hints(&managers, pod, container, &reusable, ended);
                        let (hint, admit) = merge(self.policy, self.topology.all_nodes(), &hints);
                        if !admit {
                            return Err(Refusal::topology());
                        }
                        hint
                    }
                };
                let cpus = managers
                    .cpu
                    .allocate(
                        pod_uid,
                        &container.name,
                        exclusive_cpus(pod, container),
                        hint.nodes,
                        &reusable,
                    )
                    .map_err(|error| Refusal::unexpected(&error))?;
                managers
                    .memory
                    .allocate(
                        &self.topology,
                        pod_uid,
                        &container.name,
                        &pinned_memory(pod, container),
                        hint.nodes,
                        ended,
                    )
                    .map_err(|error| Refusal::unexpected(&error))?;
                if let Some(nodes) = hint.nodes {
                    affinity.insert(container.name.clone(), nodes);
                }
                if *ends_first {
                    reusable.extend(cpus);
                    ended_names.push(&container.name);
                } else {
                    reusable.retain(|cpu| !cpus.contains(cpu));
                }
            }
        }
        self.devices
            .admit(pod, active, &affinity)
            .await
            .map_err(|error| Refusal::unexpected(&error))
    }

    /// The `cpuset.cpus` and `cpuset.mems` the container runs with; `None` where
    /// nothing is pinned.
    pub(crate) fn cpuset(&self, pod: &Pod, container: &Container) -> (Option<String>, Option<String>) {
        let managers = self.managers();
        (
            managers.cpu.cpuset(uid(pod), &container.name),
            managers.memory.cpuset_mems(uid(pod), &container.name),
        )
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
