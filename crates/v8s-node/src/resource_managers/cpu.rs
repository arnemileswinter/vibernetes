//! The CPU manager. With the `static` policy a container of a Guaranteed pod that asks
//! for whole CPUs gets CPUs of its own; every other container runs on the rest, the
//! shared pool. With `none` nothing is pinned.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::cpu_assignment::{cpus_per_core, take_distributed, take_packed};
use super::topology::{
    Cpu, Hint, Hints, Mask, Topology, bit, format_cpu_list, option_bool, option_pairs,
    parse_cpu_list,
};
use super::{Refusal, metrics};
use crate::dra::write_atomically;

/// The agent's own file, in its root. The kubelet's `cpu_manager_state` is another
/// format and is neither read nor written.
pub(crate) const STATE_FILE: &str = "cpu-assignments.json";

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

/// The static policy's options, those upstream has on by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuOptions {
    /// Containers get whole cores only: a request that is no whole number of cores
    /// is refused, so that no two containers share a core.
    pub full_pcpus_only: bool,
    /// CPUs that need more than one NUMA node come evenly from the nodes.
    pub distribute_cpus_across_numa: bool,
    /// The reserved CPUs are the system's alone: containers without CPUs of their
    /// own do not run on them either.
    pub strict_cpu_reservation: bool,
    /// CPUs that share a last-level cache are given together where they can be.
    pub prefer_align_cpus_by_uncorecache: bool,
}

impl CpuOptions {
    /// # Errors
    /// For an option upstream does not have or has not enabled, a value that is no
    /// boolean, and options that exclude each other.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut options = Self::default();
        for (name, value) in option_pairs(text)? {
            match name {
                "full-pcpus-only" => options.full_pcpus_only = option_bool(name, value)?,
                "distribute-cpus-across-numa" => {
                    options.distribute_cpus_across_numa = option_bool(name, value)?;
                }
                "strict-cpu-reservation" => {
                    options.strict_cpu_reservation = option_bool(name, value)?;
                }
                "prefer-align-cpus-by-uncorecache" => {
                    options.prefer_align_cpus_by_uncorecache = option_bool(name, value)?;
                }
                "align-by-socket" | "distribute-cpus-across-cores" => {
                    return Err(format!(
                        "CPU Manager Policy Alpha-level Options not enabled, but option {name:?} \
                         provided"
                    ));
                }
                _ => return Err(format!("unknown CPU Manager Policy option: {name:?}")),
            }
        }
        if options.prefer_align_cpus_by_uncorecache && options.distribute_cpus_across_numa {
            return Err(
                "static policy options prefer-align-cpus-by-uncorecache and \
                 distribute-cpus-across-numa can not be used at the same time"
                    .to_owned(),
            );
        }
        Ok(options)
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
    options: CpuOptions,
    cpus: Vec<Cpu>,
    /// CPUs no container gets for itself: the system's share of the machine.
    reserved: BTreeSet<u32>,
    /// The reserved CPUs and the other threads of their cores.
    reserved_cores: BTreeSet<u32>,
    /// Pod UID to container name to the CPUs that are the container's own.
    assigned: BTreeMap<String, BTreeMap<String, BTreeSet<u32>>>,
    path: PathBuf,
}

impl CpuManager {
    pub(super) fn is_static(&self) -> bool {
        self.policy == CpuPolicy::Static
    }

    /// A manager that pins nothing.
    pub(crate) fn unpinned(root: &Path) -> Self {
        Self {
            policy: CpuPolicy::None,
            options: CpuOptions::default(),
            cpus: Vec::new(),
            reserved: BTreeSet::new(),
            reserved_cores: BTreeSet::new(),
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
        options: CpuOptions,
        topology: &Topology,
        reserved_cpus: Option<&str>,
        reserved_millis: u64,
        root: &Path,
    ) -> Result<Self, String> {
        let cpus = topology.cpus.clone();
        let all: BTreeSet<u32> = cpus.iter().map(|cpu| cpu.id).collect();
        let mut manager = Self {
            policy,
            options,
            cpus,
            ..Self::unpinned(root)
        };
        if policy == CpuPolicy::None {
            return Ok(manager);
        }
        manager.reserved = match reserved_cpus {
            Some(list) => parse_cpu_list(list)?,
            None => {
                let count = usize::try_from(reserved_millis.div_ceil(1000)).unwrap_or(usize::MAX);
                manager.take(&all, count.min(all.len()), 0)?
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
        let cores: BTreeSet<u32> = manager
            .cpus
            .iter()
            .filter(|cpu| manager.reserved.contains(&cpu.id))
            .map(|cpu| cpu.core)
            .collect();
        manager.reserved_cores = manager
            .cpus
            .iter()
            .filter(|cpu| cores.contains(&cpu.core))
            .map(|cpu| cpu.id)
            .collect();
        manager.restore(&all);
        metrics::start();
        manager.report();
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
        let strict = self.options.strict_cpu_reservation;
        self.cpus
            .iter()
            .map(|cpu| cpu.id)
            .filter(|id| !exclusive.contains(id) && !(strict && self.reserved.contains(id)))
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

    // The CPUs nobody holds and the system has not reserved.
    fn free(&self) -> BTreeSet<u32> {
        self.shared_pool()
            .difference(&self.reserved)
            .copied()
            .collect()
    }

    fn in_nodes(&self, cpus: &BTreeSet<u32>, nodes: Mask) -> BTreeSet<u32> {
        self.cpus
            .iter()
            .filter(|cpu| nodes & bit(cpu.numa) != 0 && cpus.contains(&cpu.id))
            .map(|cpu| cpu.id)
            .collect()
    }

    fn group(&self) -> usize {
        cpus_per_core(&self.cpus).max(1)
    }

    // `count` of `available`, as the options say CPUs are picked. `least_nodes` is
    // the number of NUMA nodes the request is to span at least, 0 for no such wish.
    fn take(
        &self,
        available: &BTreeSet<u32>,
        count: usize,
        least_nodes: usize,
    ) -> Result<BTreeSet<u32>, String> {
        if self.options.distribute_cpus_across_numa {
            let group = if self.options.full_pcpus_only {
                self.group()
            } else {
                1
            };
            return take_distributed(&self.cpus, available, count, group, least_nodes);
        }
        let by_cache = self.options.prefer_align_cpus_by_uncorecache;
        take_packed(&self.cpus, available, count, by_cache)
    }

    // Writes the gauges that follow the assignments.
    fn report(&self) {
        let exclusive = self.exclusive();
        metrics::CPU_SHARED_POOL_MILLICORES
            .get()
            .set((self.free().len() * 1000) as f64);
        metrics::CPU_EXCLUSIVE_COUNT
            .get()
            .set(exclusive.len() as f64);
        let nodes: BTreeSet<u32> = self.cpus.iter().map(|cpu| cpu.numa).collect();
        for node in nodes {
            let on_node = self
                .cpus
                .iter()
                .filter(|cpu| cpu.numa == node && exclusive.contains(&cpu.id))
                .count();
            metrics::CPU_PER_NUMA
                .with(&[&node.to_string()])
                .set(on_node as f64);
        }
    }

    /// The CPUs the container holds for itself.
    pub(crate) fn assigned(&self, pod_uid: &str, container: &str) -> Option<&BTreeSet<u32>> {
        self.assigned.get(pod_uid)?.get(container)
    }

    /// Where `count` CPUs of the container's own can come from; `None` when the
    /// container gets none of its own. `reusable` are the CPUs of the pod's init
    /// containers that have ended by the time the container starts: sets of nodes
    /// that leave one of them out are not offered.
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
        let none = BTreeSet::new();
        let free = self.free();
        // A container that has its CPUs can only stay where they are.
        let (usable, reusable) = match self.assigned(pod_uid, container) {
            Some(held) if held.len() != count => return Some(Vec::new()),
            Some(held) => (held, &none),
            None => (&free, reusable),
        };
        let all: BTreeSet<u32> = self.cpus.iter().map(|cpu| cpu.id).collect();
        let masks = topology.masks();
        let narrowest = masks
            .iter()
            .filter(|mask| self.in_nodes(&all, **mask).len() >= count)
            .map(|mask| mask.count_ones())
            .min();
        let hints = masks
            .iter()
            .filter(|mask| {
                let kept = self.in_nodes(reusable, **mask);
                if kept.len() != reusable.len() {
                    return false;
                }
                let usable: BTreeSet<u32> = usable.difference(reusable).copied().collect();
                kept.len() + self.in_nodes(&usable, **mask).len() >= count
            })
            .map(|mask| Hint {
                nodes: Some(*mask),
                preferred: Some(mask.count_ones()) == narrowest,
            })
            .collect();
        Some(hints)
    }

    // Whether whole cores can serve the request, when only whole cores are given.
    fn check_whole_cores(&self, count: usize, reusable: &BTreeSet<u32>) -> Result<(), Refusal> {
        if !self.options.full_pcpus_only {
            return Ok(());
        }
        let group = self.group();
        if !count.is_multiple_of(group) {
            return Err(Refusal::smt_alignment(format!(
                "SMT Alignment Error: requested {count} cpus not multiple cpus per core = {group}"
            )));
        }
        let mut free = self.shared_pool();
        free.extend(reusable);
        let free = free.difference(&self.reserved_cores).count();
        if count > free {
            return Err(Refusal::smt_alignment(format!(
                "SMT Alignment Error: not enough free physical CPUs: available physical CPUs = \
                 {free}, requested CPUs = {count}, CPUs per core = {group}"
            )));
        }
        Ok(())
    }

    fn pick(
        &self,
        count: usize,
        nodes: Option<Mask>,
        reusable: &BTreeSet<u32>,
    ) -> Result<BTreeSet<u32>, Refusal> {
        self.check_whole_cores(count, reusable)?;
        let mut available = self.free();
        available.extend(reusable);
        let mut cpus = BTreeSet::new();
        if let Some(nodes) = nodes {
            let aligned = self.in_nodes(&available, nodes);
            let from_nodes = count.min(aligned.len());
            cpus = self
                .take(&aligned, from_nodes, nodes.count_ones() as usize)
                .map_err(Refusal::out_of_cpu)?;
        }
        let rest: BTreeSet<u32> = available.difference(&cpus).copied().collect();
        let more = self
            .take(&rest, count - cpus.len(), 0)
            .map_err(Refusal::out_of_cpu)?;
        cpus.extend(more);
        Ok(cpus)
    }

    /// Gives the container `count` CPUs of its own, from `nodes` as far as they have
    /// them. A container that has its CPUs keeps them.
    ///
    /// # Errors
    /// With upstream's reasons and words: too few CPUs free, or no whole cores for
    /// the request when only whole cores are given.
    pub(crate) fn allocate(
        &mut self,
        pod_uid: &str,
        container: &str,
        count: usize,
        nodes: Option<Mask>,
        reusable: &BTreeSet<u32>,
    ) -> Result<BTreeSet<u32>, Refusal> {
        if self.policy == CpuPolicy::None || count == 0 {
            return Ok(BTreeSet::new());
        }
        metrics::CPU_PINNING_REQUESTS.get().inc();
        let whole_cores = [metrics::SCOPE_CONTAINER, metrics::BOUNDARY_PHYSICAL_CPU];
        let picked = match self.assigned(pod_uid, container) {
            Some(held) => Ok(held.clone()),
            None => self.pick(count, nodes, reusable),
        };
        let cpus = match picked {
            Ok(cpus) => cpus,
            Err(refusal) => {
                metrics::CPU_PINNING_ERRORS.get().inc();
                if self.options.full_pcpus_only {
                    metrics::ALIGNMENT_FAILURES.with(&whole_cores).inc();
                }
                return Err(refusal);
            }
        };
        if self.options.full_pcpus_only {
            metrics::ALIGNED.with(&whole_cores).inc();
        }
        if self.assigned(pod_uid, container).is_some() {
            return Ok(cpus);
        }
        let caches: BTreeSet<u32> = self
            .cpus
            .iter()
            .filter(|cpu| cpus.contains(&cpu.id))
            .map(|cpu| cpu.uncore)
            .collect();
        if caches.len() <= 1 {
            metrics::ALIGNED
                .with(&[metrics::SCOPE_CONTAINER, metrics::BOUNDARY_UNCORE_CACHE])
                .inc();
        }
        self.assigned
            .entry(pod_uid.to_owned())
            .or_default()
            .insert(container.to_owned(), cpus.clone());
        self.report();
        self.store().map_err(|error| Refusal::unexpected(&error))?;
        Ok(cpus)
    }

    /// Frees the CPUs of every pod that is not among `active`.
    pub(crate) fn release_others(&mut self, active: &[&str]) {
        let before = self.assigned.len();
        self.assigned
            .retain(|pod, _| active.contains(&pod.as_str()));
        if self.assigned.len() == before {
            return;
        }
        self.report();
        if let Err(error) = self.store() {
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
                core: id & !1,
                socket: id / 4,
                numa: id / 4,
                uncore: id / 4,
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

    fn manager(options: &str, reserved: &str, root: &Path) -> CpuManager {
        let options = CpuOptions::parse(options).unwrap();
        CpuManager::new(
            CpuPolicy::Static,
            options,
            &machine(),
            Some(reserved),
            0,
            root,
        )
        .unwrap()
    }

    #[test]
    fn the_static_policy_needs_reserved_cpus_of_the_machine() {
        let root = root("reserved");
        let plain = CpuOptions::default();
        let new = |cpus: Option<&str>, millis| {
            CpuManager::new(CpuPolicy::Static, plain, &machine(), cpus, millis, &root)
                .map(|m| m.reserved)
        };
        assert!(new(None, 0).unwrap_err().contains("reserved"));
        assert!(new(Some("9"), 0).is_err());
        assert_eq!(new(Some("0,4"), 0).unwrap(), set("0,4"));
        // Half a CPU and a bit round up to the two threads of the first core.
        assert_eq!(new(None, 1500).unwrap(), set("0-1"));
        assert!(CpuManager::new(CpuPolicy::None, plain, &machine(), None, 0, &root).is_ok());
    }

    #[test]
    fn cpus_are_packed_and_follow_the_nodes_asked_for() {
        let root = root("packed");
        let none = BTreeSet::new();
        let mut manager = manager("", "0", &root);
        assert_eq!(manager.allocatable(), set("1-7"));
        // A whole core rather than the thread next to the reserved one.
        assert_eq!(
            manager.allocate("a", "c", 2, None, &none).unwrap(),
            set("2-3")
        );
        // A whole socket.
        assert_eq!(
            manager.allocate("b", "c", 4, None, &none).unwrap(),
            set("4-7")
        );
        assert_eq!(manager.shared_pool(), set("0-1"));
        assert_eq!(manager.cpuset("a", "c").unwrap(), "2-3");
        assert_eq!(manager.cpuset("x", "c").unwrap(), "0-1");
        // Asked again, a container has what it had.
        assert_eq!(
            manager.allocate("a", "c", 2, None, &none).unwrap(),
            set("2-3")
        );
        let refused = manager.allocate("c", "c", 2, None, &none).unwrap_err();
        assert_eq!(refused.reason, "OutOfcpu");
        assert_eq!(
            refused.message,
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
        let mut manager = manager("", "0", &root);
        let hints = |manager: &CpuManager, count| {
            let hints = manager.hints(&topology, "p", "c", count, &none).unwrap();
            hints
                .into_iter()
                .map(|hint| (hint.nodes.unwrap(), hint.preferred))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            hints(&manager, 2),
            [(0b01, true), (0b10, true), (0b11, false)]
        );
        // Node 0 has three CPUs free: four fit node 1 or both.
        assert_eq!(hints(&manager, 4), [(0b10, true), (0b11, false)]);
        // Six fit no single node; both together are as narrow as it gets.
        assert_eq!(hints(&manager, 6), [(0b11, true)]);
        // CPUs an init container of the pod leaves behind are part of the answer:
        // sets of nodes without them are not.
        let left = manager.hints(&topology, "p", "c", 2, &set("2-3")).unwrap();
        let left: Vec<Mask> = left.iter().filter_map(|hint| hint.nodes).collect();
        assert_eq!(left, [0b01, 0b11]);
        manager.allocate("a", "c", 4, Some(0b10), &none).unwrap();
        assert!(hints(&manager, 6).is_empty());
        // A container that has its CPUs is hinted to where they are.
        let held = manager.hints(&topology, "a", "c", 4, &none).unwrap();
        assert_eq!(held[0].nodes, Some(0b10));
        // One that asks for another number than it has cannot be placed.
        assert!(
            manager
                .hints(&topology, "a", "c", 2, &none)
                .unwrap()
                .is_empty()
        );
        let unpinned = CpuManager::new(
            CpuPolicy::None,
            CpuOptions::default(),
            &topology,
            None,
            0,
            &root,
        )
        .unwrap();
        assert!(unpinned.hints(&topology, "p", "c", 2, &none).is_none());
        assert!(unpinned.cpuset("p", "c").is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn assignments_outlive_the_agent_under_the_same_policy() {
        let root = root("state");
        let none = BTreeSet::new();
        let mut first = manager("", "0", &root);
        first.allocate("a", "c", 2, None, &none).unwrap();
        let again = manager("", "0", &root);
        assert_eq!(again.assigned("a", "c"), Some(&set("2-3")));
        assert_eq!(again.shared_pool(), set("0-1,4-7"));
        // Reserved differently, the old assignment no longer fits and is dropped.
        let moved = manager("", "2", &root);
        assert_eq!(moved.assigned("a", "c"), None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn cpus_of_ended_init_containers_are_used_again() {
        let root = root("reuse");
        let mut manager = manager("", "0-3", &root);
        let init = manager
            .allocate("a", "init", 4, None, &BTreeSet::new())
            .unwrap();
        assert_eq!(init, set("4-7"));
        let main = manager.allocate("a", "main", 2, None, &init).unwrap();
        assert_eq!(main, set("4-5"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn options_are_upstreams_and_exclude_each_other_as_upstream_says() {
        let options =
            CpuOptions::parse("full-pcpus-only=true,strict-cpu-reservation=true").unwrap();
        assert!(options.full_pcpus_only && options.strict_cpu_reservation);
        assert!(!options.distribute_cpus_across_numa);
        assert_eq!(CpuOptions::parse("").unwrap(), CpuOptions::default());
        for refused in [
            "align-by-socket=true",
            "distribute-cpus-across-cores=true",
            "full-pcpus-only=yes",
            "pin-harder=true",
            "prefer-align-cpus-by-uncorecache=true,distribute-cpus-across-numa=true",
        ] {
            assert!(CpuOptions::parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn with_whole_cores_only_no_two_containers_share_a_core() {
        let root = root("pcpus");
        let none = BTreeSet::new();
        let mut manager = manager("full-pcpus-only=true", "0", &root);
        let odd = manager.allocate("a", "c", 1, None, &none).unwrap_err();
        assert_eq!(odd.reason, "SMTAlignmentError");
        assert_eq!(
            odd.message,
            "SMT Alignment Error: requested 1 cpus not multiple cpus per core = 2"
        );
        // The thread next to the reserved one is nobody's.
        assert_eq!(
            manager.allocate("b", "c", 6, None, &none).unwrap(),
            set("2-7")
        );
        let none_left = manager.allocate("c", "c", 2, None, &none).unwrap_err();
        assert_eq!(none_left.reason, "SMTAlignmentError");
        assert_eq!(
            none_left.message,
            "SMT Alignment Error: not enough free physical CPUs: available physical CPUs = 0, \
             requested CPUs = 2, CPUs per core = 2"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn strictly_reserved_cpus_are_out_of_the_shared_pool() {
        let root = root("strict");
        assert_eq!(manager("", "0-1", &root).cpuset("x", "c").unwrap(), "0-7");
        let strict = manager("strict-cpu-reservation=true", "0-1", &root);
        assert_eq!(strict.cpuset("x", "c").unwrap(), "2-7");
        assert_eq!(strict.allocatable(), set("2-7"));
    }

    #[test]
    fn cpus_that_span_nodes_can_come_evenly_from_them() {
        let root = root("distributed");
        let none = BTreeSet::new();
        let mut packed = manager("", "0", &root);
        assert_eq!(
            packed.allocate("a", "c", 6, None, &none).unwrap(),
            set("2-7")
        );
        std::fs::remove_dir_all(&root).unwrap();
        let mut spread = manager("distribute-cpus-across-numa=true", "0", &root);
        assert_eq!(
            spread.allocate("a", "c", 6, None, &none).unwrap(),
            set("1-6")
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
