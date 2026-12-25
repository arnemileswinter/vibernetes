//! The memory manager. With the `Static` policy the memory and huge pages of a
//! container of a Guaranteed pod are set aside on NUMA nodes, as few as hold them, and
//! the container may only take memory from those. With `None` nothing is pinned.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::topology::{Hint, Hints, Mask, Topology, bit, format_cpu_list, nodes_of};
use crate::dra::write_atomically;

/// Upstream's name for the file, in the agent's root.
pub(crate) const STATE_FILE: &str = "memory_manager_state";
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
        if page_bytes >= unit && page_bytes % unit == 0 {
            return format!("{HUGEPAGES_PREFIX}{}{suffix}", page_bytes / unit);
        }
    }
    format!("{HUGEPAGES_PREFIX}{page_bytes}")
}

/// Bytes of one resource set aside for a container, node by node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Block {
    pub resource: String,
    pub nodes: Vec<(u32, u64)>,
}

impl Block {
    pub(crate) fn size(&self) -> u64 {
        self.nodes.iter().map(|(_, bytes)| bytes).sum()
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Stored {
    policy_name: String,
    entries: BTreeMap<String, BTreeMap<String, Vec<Block>>>,
}

pub(crate) struct MemoryManager {
    policy: MemoryPolicy,
    /// NUMA node to resource to the bytes containers can have of it there.
    allocatable: BTreeMap<u32, BTreeMap<String, u64>>,
    assigned: BTreeMap<String, BTreeMap<String, Vec<Block>>>,
    path: PathBuf,
}

/// The containers of a pod whose memory is free again for the one being placed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ended<'a> {
    pub pod_uid: &'a str,
    pub containers: &'a [&'a str],
}

fn held_nodes(blocks: &[Block]) -> Mask {
    blocks
        .iter()
        .flat_map(|block| &block.nodes)
        .fold(0, |mask, (node, _)| mask | bit(*node))
}

impl MemoryManager {
    /// A manager that pins nothing.
    pub(crate) fn unpinned(root: &Path) -> Self {
        Self {
            policy: MemoryPolicy::None,
            allocatable: BTreeMap::new(),
            assigned: BTreeMap::new(),
            path: root.join(STATE_FILE),
        }
    }

    /// The manager of a machine with these NUMA nodes; `reserved` is the memory of
    /// each node that is the system's. What an earlier agent set aside under the same
    /// policy is known from the start.
    ///
    /// # Errors
    /// When memory is reserved on a node the machine does not have, or more than the
    /// node has.
    pub(crate) fn new(
        policy: MemoryPolicy,
        topology: &Topology,
        reserved: &[(u32, u64)],
        root: &Path,
    ) -> Result<Self, String> {
        let mut allocatable = BTreeMap::new();
        for node in &topology.nodes {
            let mut resources = BTreeMap::new();
            let mut huge: u64 = 0;
            for (page, count) in &node.hugepages {
                let bytes = page.saturating_mul(*count);
                huge = huge.saturating_add(bytes);
                resources.insert(hugepage_resource(*page), bytes);
            }
            let system: u64 = reserved
                .iter()
                .filter(|(id, _)| *id == node.id)
                .map(|(_, bytes)| *bytes)
                .sum();
            let plain = node.memory_bytes.saturating_sub(huge);
            if system > plain {
                return Err(format!(
                    "{system} bytes are reserved on NUMA node {}, which has {plain}",
                    node.id
                ));
            }
            resources.insert(MEMORY.to_owned(), plain - system);
            allocatable.insert(node.id, resources);
        }
        if let Some((id, _)) = reserved
            .iter()
            .find(|(id, _)| !allocatable.contains_key(id))
        {
            return Err(format!(
                "memory is reserved on NUMA node {id}, which the machine has not"
            ));
        }
        let mut manager = Self {
            policy,
            allocatable,
            assigned: BTreeMap::new(),
            path: root.join(STATE_FILE),
        };
        if policy == MemoryPolicy::Static {
            manager.restore();
        }
        Ok(manager)
    }

    fn restore(&mut self) {
        let Ok(bytes) = std::fs::read(&self.path) else {
            return;
        };
        match serde_json::from_slice::<Stored>(&bytes) {
            Ok(stored) if stored.policy_name == self.policy.name() => {
                self.assigned = stored.entries;
            }
            Ok(stored) => tracing::warn!(
                was = stored.policy_name,
                "the memory manager policy changed; earlier assignments are dropped"
            ),
            Err(error) => {
                tracing::error!(%error, path = %self.path.display(), "unreadable memory manager state ignored");
            }
        }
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

    fn total(&self, node: u32, resource: &str) -> u64 {
        self.allocatable
            .get(&node)
            .and_then(|resources| resources.get(resource))
            .copied()
            .unwrap_or(0)
    }

    fn free(&self, node: u32, resource: &str, ended: Ended<'_>) -> u64 {
        let mut used: u64 = 0;
        for (pod, containers) in &self.assigned {
            for (name, blocks) in containers {
                if pod == ended.pod_uid && ended.containers.contains(&name.as_str()) {
                    continue;
                }
                for block in blocks.iter().filter(|block| block.resource == resource) {
                    for (id, bytes) in &block.nodes {
                        if *id == node {
                            used = used.saturating_add(*bytes);
                        }
                    }
                }
            }
        }
        self.total(node, resource).saturating_sub(used)
    }

    fn fits(
        nodes: Mask,
        requests: &BTreeMap<String, u64>,
        amount: impl Fn(u32, &str) -> u64,
    ) -> bool {
        requests.iter().all(|(resource, wanted)| {
            let have: u64 = nodes_of(nodes)
                .into_iter()
                .map(|node| amount(node, resource))
                .sum();
            have >= *wanted
        })
    }

    /// What the container has set aside.
    pub(crate) fn assigned(&self, pod_uid: &str, container: &str) -> Option<&Vec<Block>> {
        self.assigned.get(pod_uid)?.get(container)
    }

    /// Where the container's memory can come from; `None` when none is set aside
    /// for it.
    pub(crate) fn hints(
        &self,
        topology: &Topology,
        pod_uid: &str,
        container: &str,
        requests: &BTreeMap<String, u64>,
        ended: Ended<'_>,
    ) -> Hints {
        if self.policy == MemoryPolicy::None || requests.is_empty() {
            return None;
        }
        if let Some(blocks) = self.assigned(pod_uid, container) {
            return Some(vec![Hint {
                nodes: Some(held_nodes(blocks)),
                preferred: true,
            }]);
        }
        let masks = topology.masks();
        let narrowest = masks
            .iter()
            .filter(|mask| Self::fits(**mask, requests, |node, r| self.total(node, r)))
            .map(|mask| mask.count_ones())
            .min();
        let hints = masks
            .iter()
            .filter(|mask| Self::fits(**mask, requests, |node, r| self.free(node, r, ended)))
            .map(|mask| Hint {
                nodes: Some(*mask),
                preferred: Some(mask.count_ones()) == narrowest,
            })
            .collect();
        Some(hints)
    }

    /// Sets the container's memory aside on `nodes`, or on the fewest nodes that hold
    /// it when none are named or the named ones do not. A container that has its
    /// memory keeps it.
    ///
    /// # Errors
    /// When no set of nodes has the memory free.
    pub(crate) fn allocate(
        &mut self,
        topology: &Topology,
        pod_uid: &str,
        container: &str,
        requests: &BTreeMap<String, u64>,
        nodes: Option<Mask>,
        ended: Ended<'_>,
    ) -> Result<(), String> {
        if self.policy == MemoryPolicy::None || requests.is_empty() {
            return Ok(());
        }
        if self.assigned(pod_uid, container).is_some() {
            return Ok(());
        }
        let around = nodes.unwrap_or(0);
        let mut candidates: Vec<Mask> = topology
            .masks()
            .into_iter()
            .filter(|mask| mask & around == around)
            .filter(|mask| Self::fits(*mask, requests, |node, r| self.free(node, r, ended)))
            .collect();
        candidates.sort_by_key(|mask| (mask.count_ones(), *mask));
        let Some(chosen) = candidates.first().copied() else {
            return Err(
                "failed to find NUMA nodes with enough free memory to satisfy the request"
                    .to_owned(),
            );
        };
        let mut blocks = Vec::new();
        for (resource, wanted) in requests {
            let mut left = *wanted;
            let mut parts = Vec::new();
            for node in nodes_of(chosen) {
                let part = left.min(self.free(node, resource, ended));
                if part > 0 {
                    parts.push((node, part));
                    left -= part;
                }
            }
            // Zero bytes still pin the container to the nodes chosen.
            if parts.is_empty() {
                parts = nodes_of(chosen).into_iter().map(|node| (node, 0)).collect();
            }
            blocks.push(Block {
                resource: resource.clone(),
                nodes: parts,
            });
        }
        self.assigned
            .entry(pod_uid.to_owned())
            .or_default()
            .insert(container.to_owned(), blocks);
        self.store()
    }

    /// Frees the memory of every pod that is not among `active`.
    pub(crate) fn release_others(&mut self, active: &[&str]) {
        let before = self.assigned.len();
        self.assigned
            .retain(|pod, _| active.contains(&pod.as_str()));
        if self.assigned.len() != before
            && let Err(error) = self.store()
        {
            tracing::warn!(%error, "memory manager state not written");
        }
    }

    /// The `cpuset.mems` a container runs with; `None` when its memory is not pinned.
    pub(crate) fn cpuset_mems(&self, pod_uid: &str, container: &str) -> Option<String> {
        let blocks = self.assigned(pod_uid, container)?;
        let nodes: BTreeSet<u32> = nodes_of(held_nodes(blocks)).into_iter().collect();
        Some(format_cpu_list(&nodes))
    }

    /// The memory containers can have, node by node and resource by resource.
    pub(crate) fn allocatable(&self) -> Vec<(u32, String, u64)> {
        if self.policy == MemoryPolicy::None {
            return Vec::new();
        }
        self.allocatable
            .iter()
            .flat_map(|(node, resources)| {
                resources
                    .iter()
                    .map(|(resource, bytes)| (*node, resource.clone(), *bytes))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::topology::NumaNode;
    use super::*;

    const GI: u64 = 1 << 30;
    const NOBODY: Ended<'static> = Ended {
        pod_uid: "",
        containers: &[],
    };

    // Two nodes of 8 GiB; node 1 has 2 GiB of them as huge pages.
    fn machine() -> Topology {
        Topology {
            cpus: Vec::new(),
            nodes: vec![
                NumaNode {
                    id: 0,
                    memory_bytes: 8 * GI,
                    hugepages: BTreeMap::new(),
                },
                NumaNode {
                    id: 1,
                    memory_bytes: 8 * GI,
                    hugepages: [(2 << 20, 1024)].into(),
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

    fn manager(root: &Path) -> MemoryManager {
        MemoryManager::new(MemoryPolicy::Static, &machine(), &[(0, GI)], root).unwrap()
    }

    #[test]
    fn huge_page_resources_are_named_as_the_api_names_them() {
        assert_eq!(hugepage_resource(2 << 20), "hugepages-2Mi");
        assert_eq!(hugepage_resource(1 << 30), "hugepages-1Gi");
        assert_eq!(hugepage_resource(64 << 10), "hugepages-64Ki");
    }

    #[test]
    fn what_containers_can_have_leaves_out_the_systems_share_and_huge_pages() {
        let root = root("allocatable");
        let manager = manager(&root);
        assert_eq!(
            manager.allocatable(),
            [
                (0, MEMORY.to_owned(), 7 * GI),
                (1, "hugepages-2Mi".to_owned(), 2 * GI),
                (1, MEMORY.to_owned(), 6 * GI),
            ]
        );
        let machine = machine();
        assert!(MemoryManager::new(MemoryPolicy::Static, &machine, &[(2, GI)], &root).is_err());
        assert!(MemoryManager::new(MemoryPolicy::Static, &machine, &[(0, 9 * GI)], &root).is_err());
    }

    #[test]
    fn memory_is_set_aside_on_as_few_nodes_as_hold_it() {
        let root = root("allocate");
        let topology = machine();
        let mut manager = manager(&root);
        let hints = |manager: &MemoryManager, requests: &BTreeMap<String, u64>| {
            let hints = manager.hints(&topology, "p", "c", requests, NOBODY).unwrap();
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

        manager
            .allocate(&topology, "a", "c", &memory(4 * GI), None, NOBODY)
            .unwrap();
        assert_eq!(manager.cpuset_mems("a", "c").unwrap(), "0");
        assert_eq!(manager.cpuset_mems("x", "c"), None);
        // Node 0 has three left: four more go to node 1.
        manager
            .allocate(&topology, "b", "c", &memory(4 * GI), None, NOBODY)
            .unwrap();
        assert_eq!(manager.cpuset_mems("b", "c").unwrap(), "1");
        // Asked for node 0, which no longer holds four: node 1 helps out.
        manager
            .allocate(&topology, "c", "c", &memory(4 * GI), Some(0b01), NOBODY)
            .unwrap();
        assert_eq!(manager.cpuset_mems("c", "c").unwrap(), "0-1");
        let blocks = manager.assigned("c", "c").unwrap();
        assert_eq!(blocks[0].nodes, [(0, 3 * GI), (1, GI)]);
        assert_eq!(blocks[0].size(), 4 * GI);
        let refused = manager
            .allocate(&topology, "d", "c", &memory(2 * GI), None, NOBODY)
            .unwrap_err();
        assert!(refused.contains("enough free memory"), "{refused}");
        // What an init container held is free for the container that follows it.
        let ended = Ended {
            pod_uid: "c",
            containers: &["c"],
        };
        manager
            .allocate(&topology, "c", "main", &memory(4 * GI), None, ended)
            .unwrap();
        manager.release_others(&["a"]);
        assert!(manager.assigned("b", "c").is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn assignments_outlive_the_agent_under_the_same_policy() {
        let root = root("state");
        let topology = machine();
        let mut first = manager(&root);
        first
            .allocate(&topology, "a", "c", &memory(GI), None, NOBODY)
            .unwrap();
        assert_eq!(manager(&root).cpuset_mems("a", "c").unwrap(), "0");
        let unpinned = MemoryManager::new(MemoryPolicy::None, &topology, &[], &root).unwrap();
        assert_eq!(unpinned.cpuset_mems("a", "c"), None);
        assert!(
            unpinned
                .hints(&topology, "a", "c", &memory(GI), NOBODY)
                .is_none()
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
