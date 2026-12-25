//! The machine's CPUs and NUMA nodes, and the topology manager's part: merging what
//! the providers of a container's resources say about where they can come from into
//! the one set of NUMA nodes all of them are then taken from.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// More NUMA nodes than this make the search for the best set too long.
pub(crate) const MAX_NUMA_NODES: usize = 8;

/// A set of NUMA nodes: bit `n` stands for node `n`.
pub(crate) type Mask = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cpu {
    pub id: u32,
    pub core: u32,
    pub socket: u32,
    pub numa: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct NumaNode {
    pub id: u32,
    pub memory_bytes: u64,
    /// Page size in bytes to the number of such pages.
    pub hugepages: BTreeMap<u64, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Topology {
    pub cpus: Vec<Cpu>,
    pub nodes: Vec<NumaNode>,
}

/// The CPUs a list such as `0-3,8,10-11` names.
///
/// # Errors
/// When the text is not such a list.
pub(crate) fn parse_cpu_list(text: &str) -> Result<BTreeSet<u32>, String> {
    let mut cpus = BTreeSet::new();
    let invalid = || format!("{text:?} is not a list of CPUs");
    for part in text.trim().split(',').filter(|part| !part.is_empty()) {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let first: u32 = first.trim().parse().map_err(|_| invalid())?;
        let last: u32 = last.trim().parse().map_err(|_| invalid())?;
        if first > last {
            return Err(invalid());
        }
        cpus.extend(first..=last);
    }
    Ok(cpus)
}

/// The list form of a set of CPUs, ranges where they are consecutive.
pub(crate) fn format_cpu_list(cpus: &BTreeSet<u32>) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut range: Option<(u32, u32)> = None;
    let mut close = |range: Option<(u32, u32)>| {
        if let Some((first, last)) = range {
            parts.push(if first == last {
                first.to_string()
            } else {
                format!("{first}-{last}")
            });
        }
    };
    for &cpu in cpus {
        range = match range {
            Some((first, last)) if last + 1 == cpu => Some((first, cpu)),
            open => {
                close(open);
                Some((cpu, cpu))
            }
        };
    }
    close(range);
    parts.join(",")
}

fn read_number(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

// The `MemTotal` of a node's `meminfo`, in bytes.
fn node_memory(meminfo: &str) -> u64 {
    meminfo
        .lines()
        .find(|line| line.contains("MemTotal:"))
        .and_then(|line| line.split_whitespace().rev().nth(1))
        .and_then(|kib| kib.parse::<u64>().ok())
        .map_or(0, |kib| kib * 1024)
}

impl Topology {
    /// What `sys` (the machine's `/sys`) tells. A machine that tells of no NUMA nodes
    /// is one node with all of `memory_bytes`.
    ///
    /// # Errors
    /// When the online CPUs cannot be read.
    pub(crate) fn read(sys: &Path, memory_bytes: u64) -> Result<Self, String> {
        let system = sys.join("devices/system");
        let online = system.join("cpu/online");
        let online = std::fs::read_to_string(&online)
            .map_err(|error| format!("reading {}: {error}", online.display()))?;
        let online = parse_cpu_list(&online)?;

        let mut numa_of: BTreeMap<u32, u32> = BTreeMap::new();
        let mut nodes = Vec::new();
        for entry in std::fs::read_dir(system.join("node"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|name| name.strip_prefix("node"))
                .and_then(|id| id.parse::<u32>().ok())
            else {
                continue;
            };
            let dir = entry.path();
            let cpus = std::fs::read_to_string(dir.join("cpulist")).unwrap_or_default();
            for cpu in parse_cpu_list(&cpus).unwrap_or_default() {
                numa_of.insert(cpu, id);
            }
            let mut hugepages = BTreeMap::new();
            for size in std::fs::read_dir(dir.join("hugepages"))
                .into_iter()
                .flatten()
                .flatten()
            {
                let name = size.file_name();
                let kib = name
                    .to_str()
                    .and_then(|name| name.strip_prefix("hugepages-"))
                    .and_then(|name| name.strip_suffix("kB"))
                    .and_then(|kib| kib.parse::<u64>().ok());
                if let (Some(kib), Some(pages)) =
                    (kib, read_number(&size.path().join("nr_hugepages")))
                {
                    hugepages.insert(kib * 1024, pages);
                }
            }
            let meminfo = std::fs::read_to_string(dir.join("meminfo")).unwrap_or_default();
            nodes.push(NumaNode {
                id,
                memory_bytes: node_memory(&meminfo),
                hugepages,
            });
        }
        nodes.sort_by_key(|node| node.id);
        if nodes.is_empty() {
            nodes.push(NumaNode {
                id: 0,
                memory_bytes,
                hugepages: BTreeMap::new(),
            });
        }

        let cpus = online
            .into_iter()
            .map(|id| {
                let topology = system.join(format!("cpu/cpu{id}/topology"));
                let number = |file: &str| {
                    read_number(&topology.join(file)).and_then(|n| u32::try_from(n).ok())
                };
                Cpu {
                    id,
                    core: number("core_id").unwrap_or(id),
                    socket: number("physical_package_id").unwrap_or(0),
                    numa: numa_of.get(&id).copied().unwrap_or(0),
                }
            })
            .collect();
        Ok(Self { cpus, nodes })
    }

    /// Every NUMA node of the machine.
    pub(crate) fn all_nodes(&self) -> Mask {
        self.nodes.iter().fold(0, |mask, node| mask | bit(node.id))
    }

    /// Every set of NUMA nodes that is not empty.
    pub(crate) fn masks(&self) -> Vec<Mask> {
        let ids: Vec<u32> = self.nodes.iter().map(|node| node.id).collect();
        let mut masks = Vec::new();
        for choice in 1_u64..(1_u64 << ids.len().min(MAX_NUMA_NODES)) {
            let mask = ids
                .iter()
                .enumerate()
                .filter(|(index, _)| choice & (1 << index) != 0)
                .fold(0, |mask, (_, id)| mask | bit(*id));
            masks.push(mask);
        }
        masks
    }
}

pub(crate) fn bit(node: u32) -> Mask {
    1_u64.checked_shl(node).unwrap_or(0)
}

/// The NUMA nodes of a mask, ascending.
pub(crate) fn nodes_of(mask: Mask) -> Vec<u32> {
    (0..u64::BITS).filter(|node| mask & bit(*node) != 0).collect()
}

/// Where a resource can come from: `nodes` is `None` when it does not matter.
/// `preferred` says that no smaller set of nodes could ever hold the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Hint {
    pub nodes: Option<Mask>,
    pub preferred: bool,
}

/// What one provider says about one resource: `None` when it has no say, an empty
/// list when nothing can satisfy the request.
pub(crate) type Hints = Option<Vec<Hint>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TopologyPolicy {
    #[default]
    None,
    BestEffort,
    Restricted,
    SingleNumaNode,
}

impl TopologyPolicy {
    /// # Errors
    /// For a name upstream does not have.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "none" => Ok(Self::None),
            "best-effort" => Ok(Self::BestEffort),
            "restricted" => Ok(Self::Restricted),
            "single-numa-node" => Ok(Self::SingleNumaNode),
            other => Err(format!("unknown topology manager policy {other:?}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TopologyScope {
    #[default]
    Container,
    Pod,
}

impl TopologyScope {
    /// # Errors
    /// For a name upstream does not have.
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "container" => Ok(Self::Container),
            "pod" => Ok(Self::Pod),
            other => Err(format!("unknown topology manager scope {other:?}")),
        }
    }
}

// Narrower is better, then the lower nodes.
fn narrower(a: Mask, b: Mask) -> bool {
    (a.count_ones(), a) < (b.count_ones(), b)
}

/// The set of NUMA nodes every resource can come from, and whether the policy lets
/// the container run with it. Each entry of `provided` is one resource's hints.
pub(crate) fn merge(policy: TopologyPolicy, all_nodes: Mask, provided: &[Hints]) -> (Hint, bool) {
    let anywhere = Hint {
        nodes: None,
        preferred: true,
    };
    if policy == TopologyPolicy::None {
        return (anywhere, true);
    }
    let single = policy == TopologyPolicy::SingleNumaNode;
    // One list per resource; a resource without a say is fine anywhere, one that
    // cannot be satisfied is fine nowhere in particular and never preferred.
    let lists: Vec<Vec<Hint>> = provided
        .iter()
        .map(|hints| match hints {
            None => vec![anywhere],
            Some(hints) if hints.is_empty() => vec![Hint {
                nodes: None,
                preferred: false,
            }],
            Some(hints) => hints
                .iter()
                .filter(|hint| {
                    !single
                        || hint.nodes.is_none()
                        || (hint.preferred && hint.nodes.is_some_and(|n| n.count_ones() == 1))
                })
                .copied()
                .collect(),
        })
        .collect();

    let mut best = Hint {
        nodes: Some(all_nodes),
        preferred: false,
    };
    let mut found = false;
    let mut choice = vec![0_usize; lists.len()];
    if lists.iter().all(|list| !list.is_empty()) {
        loop {
            let mut nodes = all_nodes;
            let mut preferred = true;
            for (list, index) in lists.iter().zip(&choice) {
                let hint = list[*index];
                nodes &= hint.nodes.unwrap_or(all_nodes);
                preferred &= hint.preferred;
            }
            if nodes != 0 {
                let candidate = Hint {
                    nodes: Some(nodes),
                    preferred,
                };
                let best_nodes = best.nodes.unwrap_or(all_nodes);
                let better = !found
                    || (preferred && !best.preferred)
                    || (preferred == best.preferred && narrower(nodes, best_nodes));
                if better {
                    best = candidate;
                    found = true;
                }
            }
            // The next combination, as an odometer counts.
            let mut position = 0;
            loop {
                if position == choice.len() {
                    break;
                }
                choice[position] += 1;
                if choice[position] < lists[position].len() {
                    break;
                }
                choice[position] = 0;
                position += 1;
            }
            if position == choice.len() {
                break;
            }
        }
    }
    let everything_anywhere = provided.iter().all(Option::is_none);
    if everything_anywhere {
        return (anywhere, true);
    }
    let admit = match policy {
        TopologyPolicy::None | TopologyPolicy::BestEffort => true,
        TopologyPolicy::Restricted | TopologyPolicy::SingleNumaNode => best.preferred,
    };
    if single && best.nodes == Some(all_nodes) && all_nodes.count_ones() > 1 {
        best.nodes = None;
    }
    (best, admit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hint(nodes: Mask, preferred: bool) -> Hint {
        Hint {
            nodes: Some(nodes),
            preferred,
        }
    }

    #[test]
    fn cpu_lists_round_trip() {
        let cpus = parse_cpu_list("0-3,8,10-11\n").unwrap();
        assert_eq!(cpus.len(), 7);
        assert_eq!(format_cpu_list(&cpus), "0-3,8,10-11");
        assert_eq!(format_cpu_list(&BTreeSet::new()), "");
        assert!(parse_cpu_list("").unwrap().is_empty());
        assert!(parse_cpu_list("3-1").is_err());
        assert!(parse_cpu_list("a").is_err());
    }

    #[test]
    fn the_machine_is_read_from_sys() {
        let sys = std::env::temp_dir().join(format!("v8s-topology-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sys);
        let system = sys.join("devices/system");
        let write = |path: &str, content: &str| {
            let path = system.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        };
        write("cpu/online", "0-3\n");
        for (cpu, core, socket) in [(0, 0, 0), (1, 0, 0), (2, 1, 1), (3, 1, 1)] {
            write(&format!("cpu/cpu{cpu}/topology/core_id"), &core.to_string());
            write(
                &format!("cpu/cpu{cpu}/topology/physical_package_id"),
                &socket.to_string(),
            );
        }
        write("node/node0/cpulist", "0-1\n");
        write("node/node1/cpulist", "2-3\n");
        write("node/node0/meminfo", "Node 0 MemTotal:       1024 kB\n");
        write("node/node1/meminfo", "Node 1 MemTotal:       2048 kB\n");
        write("node/node1/hugepages/hugepages-2048kB/nr_hugepages", "4\n");
        let topology = Topology::read(&sys, 0).unwrap();
        let _ = std::fs::remove_dir_all(&sys);
        assert_eq!(topology.cpus.len(), 4);
        assert_eq!(
            topology.cpus[3],
            Cpu {
                id: 3,
                core: 1,
                socket: 1,
                numa: 1
            }
        );
        assert_eq!(topology.nodes[0].memory_bytes, 1024 * 1024);
        assert_eq!(topology.nodes[1].hugepages[&(2048 * 1024)], 4);
        assert_eq!(topology.all_nodes(), 0b11);
        assert_eq!(topology.masks(), [0b01, 0b10, 0b11]);
    }

    #[test]
    fn hints_merge_as_the_policy_says() {
        use TopologyPolicy::{BestEffort, None as NoPolicy, Restricted, SingleNumaNode};
        let all = 0b11;
        let cpu = Some(vec![hint(0b01, true), hint(0b10, true), hint(0b11, false)]);
        let device_on_1 = Some(vec![hint(0b10, true)]);
        let device_on_0 = Some(vec![hint(0b01, true)]);
        let wide = Some(vec![hint(0b11, true)]);

        // No policy: nothing is aligned, everything admitted.
        let (got, admit) = merge(NoPolicy, all, &[cpu.clone(), device_on_1.clone()]);
        assert_eq!((got.nodes, admit), (None, true));

        // Both can come from node 1.
        for policy in [BestEffort, Restricted, SingleNumaNode] {
            let (got, admit) = merge(policy, all, &[cpu.clone(), device_on_1.clone()]);
            assert_eq!((got, admit), (hint(0b10, true), true), "{policy:?}");
        }

        // Two devices on different nodes cannot be aligned.
        let apart = [device_on_0.clone(), device_on_1.clone()];
        let (got, admit) = merge(BestEffort, all, &apart);
        assert_eq!((got, admit), (hint(0b11, false), true));
        assert!(!merge(Restricted, all, &apart).1);
        assert!(!merge(SingleNumaNode, all, &apart).1);

        // A request that needs both nodes is preferred as wide as it is: restricted
        // takes it, a single node cannot hold it.
        let (got, admit) = merge(Restricted, all, &[wide.clone()]);
        assert_eq!((got, admit), (hint(0b11, true), true));
        assert!(!merge(SingleNumaNode, all, &[wide]).1);

        // A resource that cannot be satisfied at all is never preferred.
        assert!(!merge(Restricted, all, &[Some(Vec::new())]).1);
        assert!(merge(BestEffort, all, &[Some(Vec::new())]).1);

        // Providers without a say leave the container anywhere.
        let (got, admit) = merge(SingleNumaNode, all, &[None, None]);
        assert_eq!((got.nodes, admit), (None, true));
        // The narrower of two preferred sets wins, then the lower node.
        let (got, _) = merge(BestEffort, all, &[cpu]);
        assert_eq!(got, hint(0b01, true));
    }
}
