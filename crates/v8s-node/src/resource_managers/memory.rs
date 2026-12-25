//! The memory manager. With the `Static` policy the memory and huge pages of a
//! container of a Guaranteed pod are set aside on NUMA nodes, as few as hold them, and
//! the container may only take memory from those. A node serves either containers
//! that fit it alone or one group of nodes that containers span together, never
//! both. With `None` nothing is pinned.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::topology::{Hint, Hints, Mask, Topology, bit, format_cpu_list, nodes_of};
use super::{Refusal, metrics};
use crate::dra::write_atomically;

/// The agent's own file, in its root. The kubelet's `memory_manager_state` is another
/// format and is neither read nor written.
pub(crate) const STATE_FILE: &str = "memory-assignments.json";
pub(crate) const MEMORY: &str = "memory";
pub(crate) const HUGEPAGES_PREFIX: &str = "hugepages-";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MemoryPolicy {
    #[default]
    None,
    Static,
}

impl MemoryPolicy {
    /// # Errors
    /// For a name upstream does not have.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "None" => Ok(Self::None),
            "Static" => Ok(Self::Static),
            other => Err(format!("unknown memory manager policy {other:?}")),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Static => "Static",
        }
    }
}

/// The resource name of huge pages of this size, as the API spells it.
pub(crate) fn hugepage_resource(page_bytes: u64) -> String {
    const UNITS: [(u64, &str); 3] = [(1 << 30, "Gi"), (1 << 20, "Mi"), (1 << 10, "Ki")];
    for (unit, suffix) in UNITS {
        if page_bytes >= unit && page_bytes.is_multiple_of(unit) {
            return format!("{HUGEPAGES_PREFIX}{}{suffix}", page_bytes / unit);
        }
    }
    format!("{HUGEPAGES_PREFIX}{page_bytes}")
}

/// Memory of one kind set aside for a container on a set of NUMA nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Block {
    pub nodes: Vec<u32>,
    pub resource: String,
    pub size: u64,
}

fn mask_of(nodes: &[u32]) -> Mask {
    nodes.iter().fold(0, |mask, node| mask | bit(*node))
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Stored {
    policy_name: String,
    entries: BTreeMap<String, BTreeMap<String, Vec<Block>>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Table {
    allocatable: u64,
    reserved: u64,
    free: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeState {
    /// Blocks that name the node.
    assignments: usize,
    /// The nodes the node serves containers together with: itself alone, or the
    /// group of the blocks that span it.
    cells: Vec<u32>,
    memory: BTreeMap<String, Table>,
}

type Machine = BTreeMap<u32, NodeState>;

// Takes `size` of the resource from the nodes of a block, in their order.
fn reserve(
    machine: &mut Machine,
    nodes: &[u32],
    resource: &str,
    mut size: u64,
) -> Result<(), String> {
    for id in nodes {
        let node = machine
            .get_mut(id)
            .ok_or_else(|| format!("NUMA node {id} is not on this machine"))?;
        node.assignments += 1;
        node.cells = nodes.to_vec();
        let table = node
            .memory
            .get_mut(resource)
            .ok_or_else(|| format!("NUMA node {id} has no {resource}"))?;
        let part = size.min(table.free);
        table.reserved += part;
        table.free -= part;
        size -= part;
    }
    Ok(())
}

fn release(machine: &mut Machine, block: &Block) {
    let mut size = block.size;
    for id in &block.nodes {
        let Some(node) = machine.get_mut(id) else {
            continue;
        };
        node.assignments = node.assignments.saturating_sub(1);
        if node.assignments == 0 {
            node.cells = vec![*id];
        }
        let Some(table) = node.memory.get_mut(&block.resource) else {
            continue;
        };
        let part = size.min(table.reserved);
        table.free += part;
        table.reserved -= part;
        size -= part;
    }
}

// The better of two hints: preferred first, then the narrower.
fn best_of(hints: &[(Mask, bool)]) -> Option<(Mask, bool)> {
    let narrower = |a: Mask, b: Mask| (a.count_ones(), a) < (b.count_ones(), b);
    hints.iter().copied().reduce(|best, hint| {
        let better = (hint.1 && !best.1) || (hint.1 == best.1 && narrower(hint.0, best.0));
        if better { hint } else { best }
    })
}

pub(crate) struct MemoryManager {
    policy: MemoryPolicy,
    machine: Machine,
    assigned: BTreeMap<String, BTreeMap<String, Vec<Block>>>,
    /// What the init containers of the pod being placed have set aside and the
    /// containers after them can have: pod UID, then by nodes and resource.
    reusable: (String, BTreeMap<Mask, BTreeMap<String, u64>>),
    path: PathBuf,
}

/// What a container is to the memory its pod's init containers leave behind.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Order<'a> {
    /// Whether the container is an init container that ends before the next starts.
    pub ends_first: bool,
    /// The init containers before it that have ended by the time it starts.
    pub ended: &'a [&'a str],
}

impl MemoryManager {
    pub(super) fn is_static(&self) -> bool {
        self.policy == MemoryPolicy::Static
    }

    /// A manager that pins nothing.
    pub(crate) fn unpinned(root: &Path) -> Self {
        Self {
            policy: MemoryPolicy::None,
            machine: Machine::new(),
            assigned: BTreeMap::new(),
            reusable: (String::new(), BTreeMap::new()),
            path: root.join(STATE_FILE),
        }
    }

    /// The manager of a machine with these NUMA nodes. `reserved` is the memory of
    /// each node that is the system's, by node and resource; `node_reserved` is the
    /// memory the node as a whole keeps from pods. What an earlier agent set aside
    /// under the same policy is known from the start.
    ///
    /// # Errors
    /// As upstream: when the static policy has no memory reserved, memory is reserved
    /// on a node the machine does not have, or what is reserved node by node does not
    /// add up to what the node keeps from pods.
    pub(crate) fn new(
        policy: MemoryPolicy,
        topology: &Topology,
        reserved: &[(u32, String, u64)],
        node_reserved: u64,
        root: &Path,
    ) -> Result<Self, String> {
        let mut manager = Self {
            policy,
            ..Self::unpinned(root)
        };
        if policy == MemoryPolicy::None {
            return Ok(manager);
        }
        let mut totals: BTreeMap<&str, u64> = BTreeMap::from([(MEMORY, 0)]);
        for (node, resource, bytes) in reserved {
            if !topology.nodes.iter().any(|known| known.id == *node) {
                return Err(format!(
                    "the reserved memory configuration references a NUMA node {node} that does \
                     not exist on this machine"
                ));
            }
            *totals.entry(resource.as_str()).or_default() += bytes;
        }
        for (resource, total) in &totals {
            let expected = if *resource == MEMORY {
                node_reserved
            } else {
                0
            };
            if *total != expected {
                return Err(format!(
                    "the total amount \"{total}\" of type \"{resource}\" is not equal to the \
                     value \"{expected}\" determined by Node Allocatable feature"
                ));
            }
        }
        if totals.get(MEMORY).copied().unwrap_or(0) == 0 {
            return Err("[memorymanager] you should specify the system reserved memory".to_owned());
        }
        let system = |node: u32, resource: &str| -> u64 {
            reserved
                .iter()
                .filter(|(id, name, _)| *id == node && name.as_str() == resource)
                .map(|(_, _, bytes)| *bytes)
                .sum()
        };
        let short = |node: u32, resource: &str| {
            format!("more {resource} is reserved on NUMA node {node} than the node has")
        };
        for node in &topology.nodes {
            let mut memory = BTreeMap::new();
            let mut huge: u64 = 0;
            for (page, count) in &node.hugepages {
                let resource = hugepage_resource(*page);
                let total = page.saturating_mul(*count);
                huge = huge.saturating_add(total);
                let allocatable = total
                    .checked_sub(system(node.id, &resource))
                    .ok_or_else(|| short(node.id, &resource))?;
                memory.insert(
                    resource,
                    Table {
                        allocatable,
                        reserved: 0,
                        free: allocatable,
                    },
                );
            }
            let allocatable = node
                .memory_bytes
                .checked_sub(system(node.id, MEMORY))
                .and_then(|rest| rest.checked_sub(huge))
                .ok_or_else(|| short(node.id, MEMORY))?;
            memory.insert(
                MEMORY.to_owned(),
                Table {
                    allocatable,
                    reserved: 0,
                    free: allocatable,
                },
            );
            manager.machine.insert(
                node.id,
                NodeState {
                    assignments: 0,
                    cells: vec![node.id],
                    memory,
                },
            );
        }
        manager.restore();
        Ok(manager)
    }

    // Takes over what the file says if it was written under this policy and still
    // fits the machine; otherwise containers get their memory anew as they start.
    fn restore(&mut self) {
        let Ok(bytes) = std::fs::read(&self.path) else {
            return;
        };
        let stored: Stored = match serde_json::from_slice(&bytes) {
            Ok(stored) => stored,
            Err(error) => {
                tracing::error!(%error, path = %self.path.display(), "unreadable memory manager state ignored");
                return;
            }
        };
        if stored.policy_name != self.policy.name() {
            tracing::warn!(
                was = stored.policy_name,
                "the memory manager policy changed; earlier assignments are dropped"
            );
            return;
        }
        let mut machine = self.machine.clone();
        for blocks in stored.entries.values().flat_map(BTreeMap::values) {
            for block in blocks {
                let fits = reserve(&mut machine, &block.nodes, &block.resource, block.size);
                if let Err(error) = fits {
                    tracing::error!(%error, "the memory manager state is of another machine and is ignored");
                    return;
                }
            }
        }
        self.machine = machine;
        self.assigned = stored.entries;
    }

    fn store(&self) -> Result<(), String> {
        let stored = Stored {
            policy_name: self.policy.name().to_owned(),
            entries: self.assigned.clone(),
        };
        let bytes = serde_json::to_vec(&stored).map_err(|error| error.to_string())?;
        write_atomically(&self.path, &bytes)
            .map_err(|error| format!("writing {}: {error}", self.path.display()))
    }

    /// What the container has set aside.
    pub(crate) fn assigned(&self, pod_uid: &str, container: &str) -> Option<&Vec<Block>> {
        self.assigned.get(pod_uid)?.get(container)
    }

    fn reusable(&self, pod_uid: &str, nodes: Mask, resource: &str) -> u64 {
        if self.reusable.0 != pod_uid {
            return 0;
        }
        let by_resource = self.reusable.1.get(&nodes);
        by_resource
            .and_then(|sizes| sizes.get(resource))
            .copied()
            .unwrap_or(0)
    }

    // Records what a container that has its blocks leaves for, or takes from, the
    // containers of its pod that start after it.
    fn note_reusable(&mut self, pod_uid: &str, ends_first: bool, blocks: &[Block]) {
        if self.reusable.0 != pod_uid {
            self.reusable = (pod_uid.to_owned(), BTreeMap::new());
        }
        for block in blocks {
            let sizes = self.reusable.1.entry(mask_of(&block.nodes)).or_default();
            if ends_first {
                let size = sizes.entry(block.resource.clone()).or_default();
                *size = (*size).max(block.size);
            } else if let Some(size) = sizes.get_mut(&block.resource) {
                *size = size.saturating_sub(block.size);
            }
        }
    }

    fn sum(&self, nodes: Mask, resource: &str, of: impl Fn(&Table) -> u64) -> u64 {
        nodes_of(nodes)
            .iter()
            .filter_map(|node| self.machine.get(node)?.memory.get(resource))
            .map(of)
            .sum()
    }

    // Whether a set of several nodes would break into a node that serves containers
    // alone, or into another group.
    fn breaks_groups(&self, nodes: Mask) -> bool {
        let ids = nodes_of(nodes);
        if ids.len() == 1 {
            return false;
        }
        ids.iter().any(|id| {
            self.machine.get(id).is_some_and(|node| {
                node.assignments > 0 && (node.cells.len() == 1 || mask_of(&node.cells) != nodes)
            })
        })
    }

    // Every set of nodes that can hold the requests, each with whether no smaller
    // set could.
    fn candidates(
        &self,
        topology: &Topology,
        pod_uid: &str,
        requests: &BTreeMap<String, u64>,
    ) -> Vec<(Mask, bool)> {
        let mut narrowest = u32::try_from(self.machine.len()).unwrap_or(u32::MAX);
        let mut fitting = Vec::new();
        for mask in topology.masks() {
            let holds = requests.iter().all(|(resource, wanted)| {
                self.sum(mask, resource, |table| table.allocatable) >= *wanted
            });
            if !holds {
                continue;
            }
            narrowest = narrowest.min(mask.count_ones());
            let ids = nodes_of(mask);
            let single = ids.len() == 1;
            let in_a_group = ids
                .first()
                .and_then(|id| self.machine.get(id))
                .is_some_and(|node| node.cells.len() > 1);
            if (single && in_a_group) || self.breaks_groups(mask) {
                continue;
            }
            let free = requests.iter().all(|(resource, wanted)| {
                let free = self.sum(mask, resource, |table| table.free);
                free.saturating_add(self.reusable(pod_uid, mask, resource)) >= *wanted
            });
            if free {
                fitting.push(mask);
            }
        }
        fitting
            .into_iter()
            .map(|mask| (mask, mask.count_ones() == narrowest))
            .collect()
    }

    /// Where the container's memory can come from; `None` when none is set aside
    /// for it.
    pub(crate) fn hints(
        &self,
        topology: &Topology,
        pod_uid: &str,
        container: &str,
        requests: &BTreeMap<String, u64>,
    ) -> Hints {
        if self.policy == MemoryPolicy::None || requests.is_empty() {
            return None;
        }
        if let Some(blocks) = self.assigned(pod_uid, container) {
            // A container that asks for something else than it has is not told where.
            let same = blocks.len() == requests.len()
                && blocks
                    .iter()
                    .all(|block| requests.get(&block.resource) == Some(&block.size));
            let nodes = blocks.first().map(|block| mask_of(&block.nodes));
            return nodes.filter(|_| same).map(|nodes| {
                vec![Hint {
                    nodes: Some(nodes),
                    preferred: true,
                }]
            });
        }
        let hints = self
            .candidates(topology, pod_uid, requests)
            .into_iter()
            .map(|(nodes, preferred)| Hint {
                nodes: Some(nodes),
                preferred,
            })
            .collect();
        Some(hints)
    }

    // The nodes the container's memory comes from, given where the topology manager
    // wants it.
    fn place(
        &self,
        topology: &Topology,
        pod_uid: &str,
        requests: &BTreeMap<String, u64>,
        hint: Hint,
    ) -> Result<Mask, &'static str> {
        let candidates = self.candidates(topology, pod_uid, requests);
        let (mut nodes, preferred) = match hint.nodes {
            Some(nodes) => (nodes, hint.preferred),
            None => {
                let (nodes, preferred) = best_of(&candidates).ok_or(
                    "[memorymanager] failed to get the default NUMA affinity, no NUMA nodes with \
                     enough memory is available",
                )?;
                if !preferred && hint.preferred {
                    return Err("[memorymanager] failed to find the default preferred hint");
                }
                (nodes, preferred)
            }
        };
        let holds = requests
            .iter()
            .all(|(resource, wanted)| self.sum(nodes, resource, |table| table.free) >= *wanted);
        if !holds {
            let wider: Vec<(Mask, bool)> = candidates
                .into_iter()
                .filter(|(mask, _)| mask & nodes == nodes)
                .collect();
            let (extended, still_preferred) = best_of(&wider).ok_or(
                "[memorymanager] failed to find NUMA nodes to extend the current topology hint",
            )?;
            if !still_preferred && preferred {
                return Err("[memorymanager] failed to find the extended preferred hint");
            }
            nodes = extended;
        }
        if self.breaks_groups(nodes) {
            return Err("[memorymanager] preferred hint violates NUMA node allocation");
        }
        Ok(nodes)
    }

    /// Sets the container's memory aside where `hint` says, on wider nodes when those
    /// do not hold it, or on the best nodes there are when the hint names none. A
    /// container that has its memory keeps it.
    ///
    /// # Errors
    /// `OutOfmemory`, with upstream's words, when no nodes can hold the request.
    pub(crate) fn allocate(
        &mut self,
        topology: &Topology,
        pod_uid: &str,
        container: &str,
        order: Order<'_>,
        requests: &BTreeMap<String, u64>,
        hint: Hint,
    ) -> Result<(), Refusal> {
        if self.policy == MemoryPolicy::None || requests.is_empty() {
            return Ok(());
        }
        metrics::MEMORY_PINNING_REQUESTS.get().inc();
        if let Some(blocks) = self.assigned(pod_uid, container).cloned() {
            self.note_reusable(pod_uid, order.ends_first, &blocks);
            return Ok(());
        }
        let nodes = self
            .place(topology, pod_uid, requests, hint)
            .map_err(|error| {
                metrics::MEMORY_PINNING_ERRORS.get().inc();
                Refusal::out_of_memory(error.to_owned())
            })?;
        let ids = nodes_of(nodes);
        let mut blocks = Vec::new();
        for (resource, size) in requests {
            let fresh = size.saturating_sub(self.reusable(pod_uid, nodes, resource));
            reserve(&mut self.machine, &ids, resource, fresh)
                .map_err(|error| Refusal::unexpected(&error))?;
            blocks.push(Block {
                nodes: ids.clone(),
                resource: resource.clone(),
                size: *size,
            });
        }
        self.note_reusable(pod_uid, order.ends_first, &blocks);
        // What the container took over from ended init containers is theirs no more.
        let containers = self.assigned.entry(pod_uid.to_owned()).or_default();
        for block in &blocks {
            let mut left = block.size;
            for init in order.ended {
                let earlier = containers.get_mut(*init).into_iter().flatten();
                for held in earlier
                    .filter(|held| held.resource == block.resource && mask_of(&held.nodes) == nodes)
                {
                    let part = left.min(held.size);
                    held.size -= part;
                    left -= part;
                }
            }
        }
        containers.insert(container.to_owned(), blocks);
        self.store().map_err(|error| Refusal::unexpected(&error))
    }

    /// Frees the memory of every pod that is not among `active`.
    pub(crate) fn release_others(&mut self, active: &[&str]) {
        let gone: Vec<String> = self
            .assigned
            .keys()
            .filter(|pod| !active.contains(&pod.as_str()))
            .cloned()
            .collect();
        if gone.is_empty() {
            return;
        }
        for pod in gone {
            let containers = self.assigned.remove(&pod).unwrap_or_default();
            for block in containers.values().flatten() {
                release(&mut self.machine, block);
            }
        }
        if let Err(error) = self.store() {
            tracing::warn!(%error, "memory manager state not written");
        }
    }

    /// The `cpuset.mems` a container runs with; `None` when its memory is not pinned.
    pub(crate) fn cpuset_mems(&self, pod_uid: &str, container: &str) -> Option<String> {
        let blocks = self.assigned(pod_uid, container)?;
        let nodes: BTreeSet<u32> = blocks
            .iter()
            .flat_map(|block| block.nodes.iter().copied())
            .collect();
        Some(format_cpu_list(&nodes))
    }

    /// The memory containers can have, node by node and resource by resource.
    pub(crate) fn allocatable(&self) -> Vec<(u32, String, u64)> {
        self.machine
            .iter()
            .flat_map(|(node, state)| {
                state
                    .memory
                    .iter()
                    .filter(|(_, table)| table.allocatable > 0)
                    .map(|(resource, table)| (*node, resource.clone(), table.allocatable))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::topology::NumaNode;
    use super::*;

    const GI: u64 = 1 << 30;
    const FIRST: Order<'static> = Order {
        ends_first: false,
        ended: &[],
    };
    const ANYWHERE: Hint = Hint {
        nodes: None,
        preferred: false,
    };

    // Two nodes of 8 GiB; node 1 has 2 GiB of them as huge pages.
    fn machine() -> Topology {
        Topology {
            cpus: Vec::new(),
            nodes: vec![
                NumaNode {
                    id: 0,
                    memory_bytes: 8 * GI,
                    ..NumaNode::default()
                },
                NumaNode {
                    id: 1,
                    memory_bytes: 8 * GI,
                    hugepages: [(2 << 20, 1024)].into(),
                    ..NumaNode::default()
                },
            ],
        }
    }

    fn root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("v8s-memory-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    fn memory(bytes: u64) -> BTreeMap<String, u64> {
        [(MEMORY.to_owned(), bytes)].into()
    }

    fn reserved(bytes: u64) -> Vec<(u32, String, u64)> {
        vec![(0, MEMORY.to_owned(), bytes)]
    }

    fn manager(root: &Path) -> MemoryManager {
        MemoryManager::new(MemoryPolicy::Static, &machine(), &reserved(GI), GI, root).unwrap()
    }

    fn place(manager: &mut MemoryManager, pod: &str, bytes: u64) -> Result<(), Refusal> {
        manager.allocate(&machine(), pod, "c", FIRST, &memory(bytes), ANYWHERE)
    }

    #[test]
    fn huge_page_resources_are_named_as_the_api_names_them() {
        assert_eq!(hugepage_resource(2 << 20), "hugepages-2Mi");
        assert_eq!(hugepage_resource(1 << 30), "hugepages-1Gi");
        assert_eq!(hugepage_resource(64 << 10), "hugepages-64Ki");
    }

    #[test]
    fn what_is_reserved_node_by_node_adds_up_to_what_the_node_keeps() {
        let root = root("reserved");
        let machine = machine();
        let new = |reserved: &[(u32, String, u64)], node| {
            MemoryManager::new(MemoryPolicy::Static, &machine, reserved, node, &root)
                .map(|manager| manager.allocatable())
        };
        assert_eq!(
            new(&reserved(GI), GI).unwrap(),
            [
                (0, MEMORY.to_owned(), 7 * GI),
                (1, "hugepages-2Mi".to_owned(), 2 * GI),
                (1, MEMORY.to_owned(), 6 * GI),
            ]
        );
        let unequal = new(&reserved(GI), 2 * GI).unwrap_err();
        assert!(unequal.contains("is not equal to the value"), "{unequal}");
        let nothing = new(&[], 0).unwrap_err();
        assert_eq!(
            nothing,
            "[memorymanager] you should specify the system reserved memory"
        );
        let elsewhere = new(&[(2, MEMORY.to_owned(), GI)], GI).unwrap_err();
        assert!(
            elsewhere.contains("NUMA node 2 that does not exist"),
            "{elsewhere}"
        );
        // Huge pages are no part of what the node keeps from pods.
        let mut with_pages = reserved(GI);
        with_pages.push((1, "hugepages-2Mi".to_owned(), GI));
        assert!(new(&with_pages, GI).is_err());
        assert!(new(&reserved(9 * GI), 9 * GI).is_err());
        assert!(
            MemoryManager::new(MemoryPolicy::None, &machine, &[], 0, &root)
                .unwrap()
                .allocatable()
                .is_empty()
        );
    }

    #[test]
    fn memory_is_set_aside_on_as_few_nodes_as_hold_it() {
        let root = root("allocate");
        let topology = machine();
        let mut manager = manager(&root);
        let hints = |manager: &MemoryManager, requests: &BTreeMap<String, u64>| {
            let hints = manager.hints(&topology, "p", "c", requests).unwrap();
            hints
                .into_iter()
                .map(|hint| (hint.nodes.unwrap(), hint.preferred))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            hints(&manager, &memory(4 * GI)),
            [(0b01, true), (0b10, true), (0b11, false)]
        );
        // Ten fit no single node.
        assert_eq!(hints(&manager, &memory(10 * GI)), [(0b11, true)]);
        // Huge pages are on node 1 only.
        let mut both = memory(GI);
        both.insert("hugepages-2Mi".to_owned(), GI);
        assert_eq!(hints(&manager, &both), [(0b10, true), (0b11, false)]);

        place(&mut manager, "a", 4 * GI).unwrap();
        assert_eq!(manager.cpuset_mems("a", "c").unwrap(), "0");
        assert_eq!(manager.cpuset_mems("x", "c"), None);
        assert_eq!(manager.assigned("a", "c").unwrap()[0].size, 4 * GI);
        // Node 0 has three left: four more go to node 1.
        place(&mut manager, "b", 4 * GI).unwrap();
        assert_eq!(manager.cpuset_mems("b", "c").unwrap(), "1");
        // Both nodes serve containers of their own now: none is left to span them.
        assert!(hints(&manager, &memory(4 * GI)).is_empty());
        let refused = place(&mut manager, "c", 4 * GI).unwrap_err();
        assert_eq!(refused.reason, "OutOfmemory");
        assert!(
            refused.message.contains("no NUMA nodes with enough memory"),
            "{}",
            refused.message
        );
        // A container that has its memory is hinted to where it is.
        let held = manager.hints(&topology, "a", "c", &memory(4 * GI)).unwrap();
        assert_eq!(held[0].nodes, Some(0b01));
        manager.release_others(&["a"]);
        assert!(manager.assigned("b", "c").is_none());
        assert_eq!(hints(&manager, &memory(4 * GI)), [(0b10, true)]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn nodes_that_span_a_container_serve_only_that_group() {
        let root = root("groups");
        let topology = machine();
        let mut manager = manager(&root);
        place(&mut manager, "wide", 10 * GI).unwrap();
        assert_eq!(manager.cpuset_mems("wide", "c").unwrap(), "0-1");
        // Three are free, but on nodes that are a group now: only the group offers.
        let hints = manager.hints(&topology, "p", "c", &memory(GI)).unwrap();
        let hints: Vec<Mask> = hints.iter().filter_map(|hint| hint.nodes).collect();
        assert_eq!(hints, [0b11]);
        // A topology manager that wants one node of the group is given the group.
        let on_one = Hint {
            nodes: Some(0b01),
            preferred: false,
        };
        let request = memory(2 * GI);
        manager
            .allocate(&topology, "p", "c", FIRST, &request, on_one)
            .unwrap();
        assert_eq!(manager.cpuset_mems("p", "c").unwrap(), "0-1");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn what_an_init_container_held_goes_to_the_containers_after_it() {
        let root = root("init");
        let topology = machine();
        let mut manager = manager(&root);
        let init = Order {
            ends_first: true,
            ended: &[],
        };
        let after = Order {
            ends_first: false,
            ended: &["init"],
        };
        let on_zero = Hint {
            nodes: Some(0b01),
            preferred: true,
        };
        manager
            .allocate(&topology, "p", "init", init, &memory(6 * GI), on_zero)
            .unwrap();
        // Node 0 has one free; the six of the init container count for the pod.
        manager
            .allocate(&topology, "p", "main", after, &memory(5 * GI), on_zero)
            .unwrap();
        assert_eq!(manager.cpuset_mems("p", "main").unwrap(), "0");
        assert_eq!(manager.assigned("p", "init").unwrap()[0].size, GI);
        // Another pod has only what is really free.
        let other = manager.hints(&topology, "q", "c", &memory(2 * GI)).unwrap();
        let other: Vec<Mask> = other.iter().filter_map(|hint| hint.nodes).collect();
        assert_eq!(other, [0b10]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn assignments_outlive_the_agent_under_the_same_policy() {
        let root = root("state");
        let topology = machine();
        let mut first = manager(&root);
        place(&mut first, "a", GI).unwrap();
        let again = manager(&root);
        assert_eq!(again.cpuset_mems("a", "c").unwrap(), "0");
        let free: Vec<Mask> = again
            .hints(&topology, "p", "c", &memory(7 * GI))
            .unwrap()
            .iter()
            .filter_map(|hint| hint.nodes)
            .collect();
        // Seven no longer fit node 0, and a node that serves a container alone spans
        // none with another.
        assert!(free.is_empty());
        let unpinned = MemoryManager::new(MemoryPolicy::None, &topology, &[], 0, &root).unwrap();
        assert_eq!(unpinned.cpuset_mems("a", "c"), None);
        assert!(unpinned.hints(&topology, "a", "c", &memory(GI)).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
