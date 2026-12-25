//! The machine's CPUs and NUMA nodes, and the topology manager's part: merging what
//! the providers of a container's resources say about where they can come from into
//! the one set of NUMA nodes all of them are then taken from.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// More NUMA nodes than this make the search for the best set too long, unless the
/// operator says otherwise.
pub(crate) const MAX_NUMA_NODES: usize = 8;

/// A set of NUMA nodes: bit `n` stands for node `n`.
pub(crate) type Mask = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cpu {
    pub id: u32,
    /// The lowest CPU of the core, which names the core on the whole machine.
    pub core: u32,
    pub socket: u32,
    pub numa: u32,
    /// The last-level cache the CPU shares; the socket where the machine tells of none.
    pub uncore: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct NumaNode {
    pub id: u32,
    pub memory_bytes: u64,
    /// Page size in bytes to the number of such pages.
    pub hugepages: BTreeMap<u64, u64>,
    /// How far the node is from each node of the machine, by node number; empty when
    /// the machine does not tell.
    pub distances: Vec<u64>,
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
            let distances = std::fs::read_to_string(dir.join("distance")).unwrap_or_default();
            nodes.push(NumaNode {
                id,
                memory_bytes: node_memory(&meminfo),
                hugepages,
                distances: distances
                    .split_whitespace()
                    .filter_map(|distance| distance.parse().ok())
                    .collect(),
            });
        }
        nodes.sort_by_key(|node| node.id);
        if nodes.is_empty() {
            nodes.push(NumaNode {
                id: 0,
                memory_bytes,
                hugepages: BTreeMap::new(),
                distances: Vec::new(),
            });
        }

        // Socket and the kernel's number of the core in it, to the core's lowest CPU.
        let mut cores: BTreeMap<(u32, u32), u32> = BTreeMap::new();
        let cpus = online
            .into_iter()
            .map(|id| {
                let cpu = system.join(format!("cpu/cpu{id}"));
                let number =
                    |file: &str| read_number(&cpu.join(file)).and_then(|n| u32::try_from(n).ok());
                let socket = number("topology/physical_package_id").unwrap_or(0);
                let core = number("topology/core_id").unwrap_or(id);
                Cpu {
                    id,
                    core: *cores.entry((socket, core)).or_insert(id),
                    socket,
                    numa: numa_of.get(&id).copied().unwrap_or(0),
                    uncore: number("cache/index3/id").unwrap_or(socket),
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
        let sets = 1_u64.checked_shl(ids.len() as u32).unwrap_or(u64::MAX);
        for choice in 1..sets {
            let mask = ids
                .iter()
                .enumerate()
                .filter(|(index, _)| choice & bit(*index as u32) != 0)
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
    (0..u64::BITS)
        .filter(|node| mask & bit(*node) != 0)
        .collect()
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

/// The topology manager's policy options, upstream's stable ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopologyOptions {
    /// Among sets of as many NUMA nodes, the one whose nodes are closest to each
    /// other is taken rather than the one of the lowest nodes.
    pub prefer_closest_numa_nodes: bool,
    /// On a machine with more NUMA nodes than this no policy but `none` works.
    pub max_allowable_numa_nodes: usize,
}

impl Default for TopologyOptions {
    fn default() -> Self {
        Self {
            prefer_closest_numa_nodes: false,
            max_allowable_numa_nodes: MAX_NUMA_NODES,
        }
    }
}

/// `name=value` pairs separated by commas, as the policy option flags take them.
pub(crate) fn option_pairs(text: &str) -> Result<Vec<(&str, &str)>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            pair.split_once('=')
                .map(|(name, value)| (name.trim(), value.trim()))
                .ok_or_else(|| format!("{pair:?} is not <option>=<value>"))
        })
        .collect()
}

/// A boolean as Go's `strconv.ParseBool` reads it.
pub(crate) fn option_bool(name: &str, value: &str) -> Result<bool, String> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        _ => Err(format!(
            "bad value for option {name:?}: {value:?} is not a boolean"
        )),
    }
}

impl TopologyOptions {
    /// # Errors
    /// For an option upstream does not have or has not enabled, and for a value the
    /// option cannot take.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut options = Self::default();
        for (name, value) in option_pairs(text)? {
            match name {
                "prefer-closest-numa-nodes" => {
                    options.prefer_closest_numa_nodes = option_bool(name, value)?;
                }
                "max-allowable-numa-nodes" => {
                    let nodes: usize = value.parse().map_err(|_| {
                        format!("unable to convert policy option to integer {name:?}: {value:?}")
                    })?;
                    if nodes < MAX_NUMA_NODES {
                        return Err(format!(
                            "the minimum value of {name:?} should not be less than \
                             {MAX_NUMA_NODES}"
                        ));
                    }
                    if nodes > Mask::BITS as usize {
                        return Err(format!("{name:?} cannot be more than {}", Mask::BITS));
                    }
                    options.max_allowable_numa_nodes = nodes;
                }
                "numa-allocation-strategy" | "numa-score-weights" => {
                    return Err(format!(
                        "topology manager policy alpha-level options not enabled, but option \
                         {name:?} provided"
                    ));
                }
                _ => return Err(format!("unknown Topology Manager Policy option: {name:?}")),
            }
        }
        Ok(options)
    }
}

// What all resources of one choice of hints can share.
#[derive(Clone, Copy)]
struct Merged {
    nodes: Mask,
    preferred: bool,
}

struct Merger<'a> {
    topology: &'a Topology,
    all_nodes: Mask,
    prefer_closest: bool,
    /// The widest of the narrowest sets any resource names.
    best_non_preferred: u32,
}

fn narrower(a: Mask, b: Mask) -> bool {
    (a.count_ones(), a) < (b.count_ones(), b)
}

impl Merger<'_> {
    fn average_distance(&self, mask: Mask) -> f64 {
        let nodes = nodes_of(mask);
        let mut sum = 0.0;
        let mut count = 0.0;
        for from in &nodes {
            let distances = self.topology.nodes.iter().find(|node| node.id == *from);
            for to in &nodes {
                let distance = distances
                    .and_then(|node| node.distances.get(*to as usize))
                    .copied()
                    .unwrap_or(0);
                sum += distance as f64;
                count += 1.0;
            }
        }
        if count == 0.0 { 0.0 } else { sum / count }
    }

    // Whether `candidate` is the better of two sets that are equally preferred.
    fn better_nodes(&self, current: Mask, candidate: Mask) -> bool {
        if candidate == current {
            return false;
        }
        if self.prefer_closest && candidate.count_ones() == current.count_ones() {
            let (ours, theirs) = (
                self.average_distance(current),
                self.average_distance(candidate),
            );
            return match theirs.partial_cmp(&ours) {
                Some(std::cmp::Ordering::Less) => true,
                Some(std::cmp::Ordering::Greater) => false,
                _ => candidate < current,
            };
        }
        narrower(candidate, current)
    }

    fn better(&self, current: Option<Merged>, candidate: Merged) -> Option<Merged> {
        if candidate.nodes == 0 {
            return current;
        }
        let Some(current) = current else {
            return Some(candidate);
        };
        let by_nodes = || {
            if self.better_nodes(current.nodes, candidate.nodes) {
                candidate
            } else {
                current
            }
        };
        let best = self.best_non_preferred;
        let (ours, theirs) = (current.nodes.count_ones(), candidate.nodes.count_ones());
        let chosen = match (current.preferred, candidate.preferred) {
            (false, true) => candidate,
            (true, false) => current,
            (true, true) => by_nodes(),
            (false, false) if ours > best => by_nodes(),
            (false, false) if ours == best => {
                if theirs == best {
                    by_nodes()
                } else {
                    current
                }
            }
            // The current set is narrower than any resource can do with: one closer
            // to that width from below is better.
            (false, false) if theirs > best => current,
            (false, false) if theirs == best || theirs > ours => candidate,
            (false, false) if theirs < ours => current,
            (false, false) => by_nodes(),
        };
        Some(chosen)
    }

    fn merged(&self, choice: &[Hint]) -> Merged {
        let mut preferred = true;
        let mut first: Option<Mask> = None;
        let mut nodes = self.all_nodes;
        for hint in choice {
            if let Some(mask) = hint.nodes {
                if *first.get_or_insert(mask) != mask {
                    preferred = false;
                }
                nodes &= mask;
            }
            preferred &= hint.preferred;
        }
        Merged { nodes, preferred }
    }

    // The best of every choice of one hint per resource.
    fn merge(&self, lists: &[Vec<Hint>]) -> Merged {
        let mut best = None;
        let mut choice = Vec::with_capacity(lists.len());
        self.each_choice(lists, &mut choice, &mut |choice| {
            best = self.better(best, self.merged(choice));
        });
        best.unwrap_or(Merged {
            nodes: self.all_nodes,
            preferred: false,
        })
    }

    fn each_choice(
        &self,
        lists: &[Vec<Hint>],
        choice: &mut Vec<Hint>,
        visit: &mut dyn FnMut(&[Hint]),
    ) {
        let Some((list, rest)) = lists.split_first() else {
            visit(choice);
            return;
        };
        for hint in list {
            choice.push(*hint);
            self.each_choice(rest, choice, visit);
            choice.pop();
        }
    }

    // The best choice among preferred hints that all name the same nodes, if every
    // resource has a preferred hint.
    fn merge_preferred(&self, lists: &[Vec<Hint>]) -> Option<Merged> {
        let preferred: Vec<Vec<Hint>> = lists
            .iter()
            .map(|list| list.iter().filter(|hint| hint.preferred).copied().collect())
            .collect();
        if preferred.iter().any(Vec::is_empty) {
            return None;
        }
        let mut best = None;
        let mut choice = Vec::with_capacity(preferred.len());
        self.each_same(&preferred, None, &mut choice, &mut |choice| {
            best = self.better(best, self.merged(choice));
        });
        best
    }

    fn each_same(
        &self,
        lists: &[Vec<Hint>],
        base: Option<Mask>,
        choice: &mut Vec<Hint>,
        visit: &mut dyn FnMut(&[Hint]),
    ) {
        let Some((list, rest)) = lists.split_first() else {
            visit(choice);
            return;
        };
        for hint in list {
            let next = match (hint.nodes, base) {
                (None, base) => base,
                (Some(mask), None) if mask & self.all_nodes != 0 => Some(mask),
                (Some(mask), Some(base)) if mask == base => Some(base),
                _ => continue,
            };
            choice.push(*hint);
            self.each_same(rest, next, choice, visit);
            choice.pop();
        }
    }
}

/// The set of NUMA nodes every resource can come from, and whether the policy lets
/// the container run with it. Each entry of `provided` is one resource's hints.
pub(crate) fn merge(
    policy: TopologyPolicy,
    options: TopologyOptions,
    topology: &Topology,
    provided: &[Hints],
) -> (Hint, bool) {
    if policy == TopologyPolicy::None {
        let anywhere = Hint {
            nodes: None,
            preferred: true,
        };
        return (anywhere, true);
    }
    let single = policy == TopologyPolicy::SingleNumaNode;
    // A resource without a say is fine anywhere; one that cannot be satisfied is
    // fine nowhere in particular and never preferred.
    let lists: Vec<Vec<Hint>> = provided
        .iter()
        .map(|hints| {
            let hints = match hints {
                None => vec![Hint {
                    nodes: None,
                    preferred: true,
                }],
                Some(hints) if hints.is_empty() => vec![Hint {
                    nodes: None,
                    preferred: false,
                }],
                Some(hints) => hints.clone(),
            };
            if !single {
                return hints;
            }
            let one_node = |hint: &Hint| hint.nodes.is_none_or(|nodes| nodes.count_ones() == 1);
            hints
                .into_iter()
                .filter(|hint| hint.preferred && one_node(hint))
                .collect()
        })
        .collect();
    let best_non_preferred = lists
        .iter()
        .filter_map(|list| {
            let narrowest = list
                .iter()
                .filter_map(|hint| hint.nodes)
                .reduce(|a, b| if narrower(b, a) { b } else { a });
            narrowest.map(Mask::count_ones)
        })
        .max()
        .unwrap_or(0);
    let merger = Merger {
        topology,
        all_nodes: topology.all_nodes(),
        prefer_closest: options.prefer_closest_numa_nodes && !single,
        best_non_preferred,
    };
    let best = match policy {
        TopologyPolicy::SingleNumaNode => merger.merge(&lists),
        _ => merger
            .merge_preferred(&lists)
            .unwrap_or_else(|| merger.merge(&lists)),
    };
    let admit = policy == TopologyPolicy::BestEffort || best.preferred;
    let nodes = (!single || best.nodes != merger.all_nodes).then_some(best.nodes);
    let hint = Hint {
        nodes,
        preferred: best.preferred,
    };
    (hint, admit)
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
        write("node/node1/distance", "21 10\n");
        write("cpu/cpu2/cache/index3/id", "7\n");
        write("cpu/cpu3/cache/index3/id", "7\n");
        let topology = Topology::read(&sys, 0).unwrap();
        let _ = std::fs::remove_dir_all(&sys);
        assert_eq!(topology.cpus.len(), 4);
        assert_eq!(
            topology.cpus[3],
            Cpu {
                id: 3,
                core: 2,
                socket: 1,
                numa: 1,
                uncore: 7,
            }
        );
        // Without a last-level cache to tell of, the socket stands in.
        assert_eq!(topology.cpus[0].uncore, 0);
        assert_eq!(topology.nodes[1].distances, [21, 10]);
        assert_eq!(topology.nodes[0].memory_bytes, 1024 * 1024);
        assert_eq!(topology.nodes[1].hugepages[&(2048 * 1024)], 4);
        assert_eq!(topology.all_nodes(), 0b11);
        assert_eq!(topology.masks(), [0b01, 0b10, 0b11]);
    }

    fn nodes(count: u32, distances: &[&[u64]]) -> Topology {
        Topology {
            cpus: Vec::new(),
            nodes: (0..count)
                .map(|id| NumaNode {
                    id,
                    distances: distances
                        .get(id as usize)
                        .map(|d| d.to_vec())
                        .unwrap_or_default(),
                    ..NumaNode::default()
                })
                .collect(),
        }
    }

    #[test]
    fn hints_merge_as_the_policy_says() {
        use TopologyPolicy::{BestEffort, None as NoPolicy, Restricted, SingleNumaNode};
        let two = nodes(2, &[]);
        let merge = |policy, provided: &[Hints]| {
            super::merge(policy, TopologyOptions::default(), &two, provided)
        };
        let cpu = Some(vec![hint(0b01, true), hint(0b10, true), hint(0b11, false)]);
        let device_on_1 = Some(vec![hint(0b10, true)]);
        let device_on_0 = Some(vec![hint(0b01, true)]);
        let wide = Some(vec![hint(0b11, true)]);

        // No policy: nothing is aligned, everything admitted.
        let (got, admit) = merge(NoPolicy, &[cpu.clone(), device_on_1.clone()]);
        assert_eq!((got.nodes, admit), (None, true));

        // Both can come from node 1.
        for policy in [BestEffort, Restricted, SingleNumaNode] {
            let (got, admit) = merge(policy, &[cpu.clone(), device_on_1.clone()]);
            assert_eq!((got, admit), (hint(0b10, true), true), "{policy:?}");
        }

        // Two devices on different nodes share none: nothing in common is no set to
        // run on, so the whole machine it is, and not preferred.
        let apart = [device_on_0.clone(), device_on_1.clone()];
        let (got, admit) = merge(BestEffort, &apart);
        assert_eq!((got, admit), (hint(0b11, false), true));
        assert!(!merge(Restricted, &apart).1);
        let (got, admit) = merge(SingleNumaNode, &apart);
        assert_eq!((got.nodes, got.preferred, admit), (None, false, false));

        // A request that needs both nodes is preferred as wide as it is: restricted
        // takes it, a single node cannot hold it.
        let (got, admit) = merge(Restricted, std::slice::from_ref(&wide));
        assert_eq!((got, admit), (hint(0b11, true), true));
        assert!(!merge(SingleNumaNode, std::slice::from_ref(&wide)).1);

        // Hints that are each preferred but name different nodes are not preferred
        // together.
        let (got, admit) = merge(Restricted, &[wide, device_on_0.clone()]);
        assert_eq!((got, admit), (hint(0b01, false), false));

        // A resource that cannot be satisfied at all is never preferred.
        assert!(!merge(Restricted, &[Some(Vec::new())]).1);
        assert!(merge(BestEffort, &[Some(Vec::new())]).1);

        // Providers without a say: every node will do, which a single node policy
        // calls no affinity at all.
        let (got, admit) = merge(Restricted, &[None, None]);
        assert_eq!((got, admit), (hint(0b11, true), true));
        let (got, admit) = merge(SingleNumaNode, &[None, None]);
        assert_eq!((got.nodes, admit), (None, true));
        // The narrower of two preferred sets wins, then the lower node.
        let (got, _) = merge(BestEffort, &[cpu]);
        assert_eq!(got, hint(0b01, true));
    }

    #[test]
    fn among_sets_of_one_width_the_closest_nodes_can_be_preferred() {
        // Nodes 0 and 1 are far apart, 1 and 2 are neighbours.
        let three = nodes(3, &[&[10, 30, 30], &[30, 10, 11], &[30, 11, 10]]);
        let pairs = Some(vec![hint(0b011, true), hint(0b110, true)]);
        let lowest = TopologyOptions::default();
        let closest = TopologyOptions {
            prefer_closest_numa_nodes: true,
            ..lowest
        };
        let policy = TopologyPolicy::BestEffort;
        assert_eq!(
            merge(policy, lowest, &three, std::slice::from_ref(&pairs)).0,
            hint(0b011, true)
        );
        assert_eq!(
            merge(policy, closest, &three, &[pairs]).0,
            hint(0b110, true)
        );
    }

    #[test]
    fn policy_options_are_upstreams_stable_ones() {
        let options =
            TopologyOptions::parse("prefer-closest-numa-nodes=true, max-allowable-numa-nodes=16")
                .unwrap();
        assert!(options.prefer_closest_numa_nodes);
        assert_eq!(options.max_allowable_numa_nodes, 16);
        assert_eq!(
            TopologyOptions::parse("").unwrap(),
            TopologyOptions::default()
        );
        for refused in [
            "max-allowable-numa-nodes=4",
            "max-allowable-numa-nodes=many",
            "prefer-closest-numa-nodes=perhaps",
            "numa-allocation-strategy=most-allocated",
            "spread=true",
            "prefer-closest-numa-nodes",
        ] {
            assert!(TopologyOptions::parse(refused).is_err(), "{refused}");
        }
    }
}
