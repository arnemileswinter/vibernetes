//! The CPU manager. With the `static` policy a container of a Guaranteed pod that asks
//! for whole CPUs gets CPUs of its own; every other container runs on the rest, the
//! shared pool. With `none` nothing is pinned.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::topology::{Cpu, Hint, Hints, Mask, Topology, bit, format_cpu_list, parse_cpu_list};
use crate::dra::write_atomically;

/// Upstream's name for the file, in the agent's root.
pub(crate) const STATE_FILE: &str = "cpu_manager_state";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CpuPolicy {
    #[default]
    None,
    Static,
}

impl CpuPolicy {
    /// # Errors
    /// For a name upstream does not have.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "none" => Ok(Self::None),
            "static" => Ok(Self::Static),
            other => Err(format!("unknown CPU manager policy {other:?}")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Static => "static",
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Stored {
    policy_name: String,
    /// Pod UID to container name to its CPUs, as a list.
    entries: BTreeMap<String, BTreeMap<String, String>>,
}

pub(crate) struct CpuManager {
    policy: CpuPolicy,
    cpus: Vec<Cpu>,
    /// CPUs no container gets for itself: the system's share of the machine.
    reserved: BTreeSet<u32>,
    /// Pod UID to container name to the CPUs that are the container's own.
    assigned: BTreeMap<String, BTreeMap<String, BTreeSet<u32>>>,
    path: PathBuf,
}

/// `count` of the `available` CPUs, packed: whole sockets while the request holds
/// one, then whole cores, then single threads of cores already broken into.
fn take(cpus: &[Cpu], available: &BTreeSet<u32>, count: usize) -> BTreeSet<u32> {
    let mut taken = BTreeSet::new();
    let free = |taken: &BTreeSet<u32>, cpu: &Cpu| {
        available.contains(&cpu.id) && !taken.contains(&cpu.id)
    };
    let mut sockets: BTreeMap<u32, Vec<&Cpu>> = BTreeMap::new();
    let mut cores: BTreeMap<(u32, u32), Vec<&Cpu>> = BTreeMap::new();
    for cpu in cpus {
        sockets.entry(cpu.socket).or_default().push(cpu);
        cores.entry((cpu.socket, cpu.core)).or_default().push(cpu);
    }
    for group in sockets.values().chain(cores.values()) {
        let whole = group.iter().all(|cpu| free(&taken, *cpu));
        if whole && taken.len() + group.len() <= count {
            taken.extend(group.iter().map(|cpu| cpu.id));
        }
    }
    // Threads of cores that are partly in use first: whole cores stay whole.
    let mut single: Vec<(bool, u32)> = cores
        .values()
        .flat_map(|core| {
            let whole = core.iter().all(|cpu| free(&taken, *cpu));
            core.iter()
                .filter(|cpu| free(&taken, **cpu))
                .map(move |cpu| (whole, cpu.id))
        })
        .collect();
    single.sort_unstable();
    for (_, id) in single {
        if taken.len() == count {
            break;
        }
        taken.insert(id);
    }
    taken
}

impl CpuManager {
    /// A manager that pins nothing.
    pub(crate) fn unpinned(root: &Path) -> Self {
        Self {
            policy: CpuPolicy::None,
            cpus: Vec::new(),
            reserved: BTreeSet::new(),
            assigned: BTreeMap::new(),
            path: root.join(STATE_FILE),
        }
    }

    /// The manager of a machine with these CPUs. `reserved_cpus` names the system's
    /// CPUs; without it they are as many as `reserved_millis` rounds up to. What an
    /// earlier agent assigned under the same policy is known from the start.
    ///
    /// # Errors
    /// When the static policy has no CPU reserved for the system, or the reserved CPUs
    /// are not the machine's.
    pub(crate) fn new(
        policy: CpuPolicy,
        topology: &Topology,
        reserved_cpus: Option<&str>,
        reserved_millis: u64,
        root: &Path,
    ) -> Result<Self, String> {
        let cpus = topology.cpus.clone();
        let all: BTreeSet<u32> = cpus.iter().map(|cpu| cpu.id).collect();
        let path = root.join(STATE_FILE);
        let mut manager = Self {
            policy,
            cpus,
            reserved: BTreeSet::new(),
            assigned: BTreeMap::new(),
            path,
        };
        if policy == CpuPolicy::None {
            return Ok(manager);
        }
        manager.reserved = match reserved_cpus {
            Some(list) => parse_cpu_list(list)?,
            None => {
                let count = usize::try_from(reserved_millis.div_ceil(1000)).unwrap_or(usize::MAX);
                take(&manager.cpus, &all, count.min(all.len()))
            }
        };
        if manager.reserved.is_empty() {
            return Err(
                "the static CPU manager policy needs CPU reserved for the system: reserve \
                 CPU or name the reserved CPUs"
                    .to_owned(),
            );
        }
        if !manager.reserved.is_subset(&all) {
            return Err(format!(
                "the reserved CPUs {} are not all CPUs of this machine ({})",
                format_cpu_list(&manager.reserved),
                format_cpu_list(&all)
            ));
        }
        manager.restore(&all);
        Ok(manager)
    }

    // Takes over what the file says if it was written under this policy and still
    // fits the machine; otherwise containers are assigned anew as they start.
    fn restore(&mut self, all: &BTreeSet<u32>) {
        let Ok(bytes) = std::fs::read(&self.path) else {
            return;
        };
        let stored: Stored = match serde_json::from_slice(&bytes) {
            Ok(stored) => stored,
            Err(error) => {
                tracing::error!(%error, path = %self.path.display(), "unreadable CPU manager state ignored");
                return;
            }
        };
        if stored.policy_name != self.policy.name() {
            tracing::warn!(
                was = stored.policy_name,
                "the CPU manager policy changed; earlier assignments are dropped"
            );
            return;
        }
        for (pod, containers) in stored.entries {
            for (container, list) in containers {
                let Ok(cpus) = parse_cpu_list(&list) else {
                    continue;
                };
                let fits = cpus.is_subset(all) && cpus.is_disjoint(&self.reserved);
                if fits {
                    self.assigned
                        .entry(pod.clone())
                        .or_default()
                        .insert(container, cpus);
                }
            }
        }
    }

    fn store(&self) -> Result<(), String> {
        let stored = Stored {
            policy_name: self.policy.name().to_owned(),
            entries: self
                .assigned
                .iter()
                .map(|(pod, containers)| {
                    let containers = containers
                        .iter()
                        .map(|(name, cpus)| (name.clone(), format_cpu_list(cpus)))
                        .collect();
                    (pod.clone(), containers)
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&stored).map_err(|error| error.to_string())?;
        write_atomically(&self.path, &bytes)
            .map_err(|error| format!("writing {}: {error}", self.path.display()))
    }

    fn exclusive(&self) -> BTreeSet<u32> {
        self.assigned
            .values()
            .flat_map(BTreeMap::values)
            .flatten()
            .copied()
            .collect()
    }

    /// The CPUs of the containers that have none of their own.
    pub(crate) fn shared_pool(&self) -> BTreeSet<u32> {
        let exclusive = self.exclusive();
        self.cpus
            .iter()
            .map(|cpu| cpu.id)
            .filter(|id| !exclusive.contains(id))
            .collect()
    }

    /// Every CPU a container can get for itself or has got.
    pub(crate) fn allocatable(&self) -> BTreeSet<u32> {
        if self.policy == CpuPolicy::None {
            return BTreeSet::new();
        }
        self.cpus
            .iter()
            .map(|cpu| cpu.id)
            .filter(|id| !self.reserved.contains(id))
            .collect()
    }

    // The CPUs a container of the pod can be given: those nobody holds, and those of
    // the pod's init containers that have ended by then.
    fn available(&self, reusable: &BTreeSet<u32>) -> BTreeSet<u32> {
        let mut available: BTreeSet<u32> = self
            .shared_pool()
            .difference(&self.reserved)
            .copied()
            .collect();
        available.extend(reusable);
        available
    }

    fn in_nodes(&self, cpus: &BTreeSet<u32>, nodes: Mask) -> BTreeSet<u32> {
        self.cpus
            .iter()
            .filter(|cpu| nodes & bit(cpu.numa) != 0 && cpus.contains(&cpu.id))
            .map(|cpu| cpu.id)
            .collect()
    }

    /// The CPUs the container holds for itself.
    pub(crate) fn assigned(&self, pod_uid: &str, container: &str) -> Option<&BTreeSet<u32>> {
        self.assigned.get(pod_uid)?.get(container)
    }

    /// Where `count` CPUs of the container's own can come from; `None` when the
    /// container gets none of its own.
    pub(crate) fn hints(
        &self,
        topology: &Topology,
        pod_uid: &str,
        container: &str,
        count: usize,
        reusable: &BTreeSet<u32>,
    ) -> Hints {
        if self.policy == CpuPolicy::None || count == 0 {
            return None;
        }
        let all: BTreeSet<u32> = self.cpus.iter().map(|cpu| cpu.id).collect();
        // A container that has its CPUs can only stay where they are.
        let (available, wanted) = match self.assigned(pod_uid, container) {
            Some(held) => (held.clone(), held.len()),
            None => (self.available(reusable), count),
        };
        let masks = topology.masks();
        let narrowest = masks
            .iter()
            .filter(|mask| self.in_nodes(&all, **mask).len() >= wanted)
            .map(|mask| mask.count_ones())
            .min();
        let hints = masks
            .iter()
            .filter(|mask| self.in_nodes(&available, **mask).len() >= wanted)
            .map(|mask| Hint {
                nodes: Some(*mask),
                preferred: Some(mask.count_ones()) == narrowest,
            })
            .collect();
        Some(hints)
    }

    /// Gives the container `count` CPUs of its own, from `nodes` as far as they have
    /// them. A container that has its CPUs keeps them.
    ///
    /// # Errors
    /// With upstream's words when fewer CPUs are free.
    pub(crate) fn allocate(
        &mut self,
        pod_uid: &str,
        container: &str,
        count: usize,
        nodes: Option<Mask>,
        reusable: &BTreeSet<u32>,
    ) -> Result<BTreeSet<u32>, String> {
        if self.policy == CpuPolicy::None || count == 0 {
            return Ok(BTreeSet::new());
        }
        if let Some(held) = self.assigned(pod_uid, container) {
            return Ok(held.clone());
        }
        let available = self.available(reusable);
        if available.len() < count {
            return Err(format!(
                "not enough cpus available to satisfy request: requested={count}, available={}",
                available.len()
            ));
        }
        let aligned = match nodes {
            Some(nodes) => self.in_nodes(&available, nodes),
            None => available.clone(),
        };
        let mut cpus = take(&self.cpus, &aligned, count.min(aligned.len()));
        if cpus.len() < count {
            let rest: BTreeSet<u32> = available.difference(&cpus).copied().collect();
            cpus.extend(take(&self.cpus, &rest, count - cpus.len()));
        }
        self.assigned
            .entry(pod_uid.to_owned())
            .or_default()
            .insert(container.to_owned(), cpus.clone());
        self.store()?;
        Ok(cpus)
    }

    /// Frees the CPUs of every pod that is not among `active`.
    pub(crate) fn release_others(&mut self, active: &[&str]) {
        let before = self.assigned.len();
        self.assigned.retain(|pod, _| active.contains(&pod.as_str()));
        if self.assigned.len() != before
            && let Err(error) = self.store()
        {
            tracing::warn!(%error, "CPU manager state not written");
        }
    }

    /// The `cpuset.cpus` a container runs with: its own CPUs, or the shared pool;
    /// `None` when nothing is pinned.
    pub(crate) fn cpuset(&self, pod_uid: &str, container: &str) -> Option<String> {
        if self.policy == CpuPolicy::None {
            return None;
        }
        let cpus = match self.assigned(pod_uid, container) {
            Some(own) => own.clone(),
            None => self.shared_pool(),
        };
        Some(format_cpu_list(&cpus))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two sockets, each its own NUMA node, two cores of two threads each.
    fn machine() -> Topology {
        let cpus = (0..8)
            .map(|id| Cpu {
                id,
                core: (id % 4) / 2,
                socket: id / 4,
                numa: id / 4,
            })
            .collect();
        Topology {
            cpus,
            nodes: (0..2)
                .map(|id| super::super::topology::NumaNode {
                    id,
                    ..Default::default()
                })
                .collect(),
        }
    }

    fn root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("v8s-cpu-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    fn set(list: &str) -> BTreeSet<u32> {
        parse_cpu_list(list).unwrap()
    }

    #[test]
    fn the_static_policy_needs_reserved_cpus_of_the_machine() {
        let root = root("reserved");
        let new = |cpus: Option<&str>, millis| {
            CpuManager::new(CpuPolicy::Static, &machine(), cpus, millis, &root).map(|m| m.reserved)
        };
        assert!(new(None, 0).unwrap_err().contains("reserved"));
        assert!(new(Some("9"), 0).is_err());
        assert_eq!(new(Some("0,4"), 0).unwrap(), set("0,4"));
        // Half a CPU and a bit round up to the two threads of the first core.
        assert_eq!(new(None, 1500).unwrap(), set("0-1"));
        assert!(CpuManager::new(CpuPolicy::None, &machine(), None, 0, &root).is_ok());
    }

    #[test]
    fn cpus_are_packed_and_follow_the_nodes_asked_for() {
        let root = root("packed");
        let none = BTreeSet::new();
        let mut manager =
            CpuManager::new(CpuPolicy::Static, &machine(), Some("0"), 0, &root).unwrap();
        assert_eq!(manager.allocatable(), set("1-7"));
        // A whole core rather than the thread next to the reserved one.
        assert_eq!(manager.allocate("a", "c", 2, None, &none).unwrap(), set("2-3"));
        // A whole socket.
        assert_eq!(manager.allocate("b", "c", 4, None, &none).unwrap(), set("4-7"));
        assert_eq!(manager.shared_pool(), set("0-1"));
        assert_eq!(manager.cpuset("a", "c").unwrap(), "2-3");
        assert_eq!(manager.cpuset("x", "c").unwrap(), "0-1");
        // Asked again, a container has what it had.
        assert_eq!(manager.allocate("a", "c", 2, None, &none).unwrap(), set("2-3"));
        let refused = manager.allocate("c", "c", 2, None, &none).unwrap_err();
        assert_eq!(
            refused,
            "not enough cpus available to satisfy request: requested=2, available=1"
        );
        manager.release_others(&["a"]);
        // From node 1 when asked, although node 0 has a thread free.
        assert_eq!(
            manager.allocate("d", "c", 1, Some(0b10), &none).unwrap(),
            set("4")
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn hints_name_the_nodes_that_can_hold_the_request() {
        let root = root("hints");
        let none = BTreeSet::new();
        let topology = machine();
        let mut manager =
            CpuManager::new(CpuPolicy::Static, &topology, Some("0"), 0, &root).unwrap();
        let hints = |manager: &CpuManager, count| {
            let hints = manager.hints(&topology, "p", "c", count, &none).unwrap();
            hints
                .into_iter()
                .map(|hint| (hint.nodes.unwrap(), hint.preferred))
                .collect::<Vec<_>>()
        };
        assert_eq!(hints(&manager, 2), [(0b01, true), (0b10, true), (0b11, false)]);
        // Node 0 has three CPUs free: four fit node 1 or both.
        assert_eq!(hints(&manager, 4), [(0b10, true), (0b11, false)]);
        // Six fit no single node; both together are as narrow as it gets.
        assert_eq!(hints(&manager, 6), [(0b11, true)]);
        manager.allocate("a", "c", 4, Some(0b10), &none).unwrap();
        assert!(hints(&manager, 6).is_empty());
        // A container that has its CPUs is hinted to where they are.
        let held = manager.hints(&topology, "a", "c", 4, &none).unwrap();
        assert_eq!(held[0].nodes, Some(0b10));
        let unpinned = CpuManager::new(CpuPolicy::None, &topology, None, 0, &root).unwrap();
        assert!(unpinned.hints(&topology, "p", "c", 2, &none).is_none());
        assert!(unpinned.cpuset("p", "c").is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn assignments_outlive_the_agent_under_the_same_policy() {
        let root = root("state");
        let none = BTreeSet::new();
        let new = || CpuManager::new(CpuPolicy::Static, &machine(), Some("0"), 0, &root).unwrap();
        let mut manager = new();
        manager.allocate("a", "c", 2, None, &none).unwrap();
        let again = new();
        assert_eq!(again.assigned("a", "c"), Some(&set("2-3")));
        assert_eq!(again.shared_pool(), set("0-1,4-7"));
        // Reserved differently, the old assignment no longer fits and is dropped.
        let moved = CpuManager::new(CpuPolicy::Static, &machine(), Some("2"), 0, &root).unwrap();
        assert_eq!(moved.assigned("a", "c"), None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn cpus_of_ended_init_containers_are_used_again() {
        let root = root("reuse");
        let mut manager =
            CpuManager::new(CpuPolicy::Static, &machine(), Some("0-3"), 0, &root).unwrap();
        let init = manager.allocate("a", "init", 4, None, &BTreeSet::new()).unwrap();
        assert_eq!(init, set("4-7"));
        let main = manager.allocate("a", "main", 2, None, &init).unwrap();
        assert_eq!(main, set("4-5"));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
