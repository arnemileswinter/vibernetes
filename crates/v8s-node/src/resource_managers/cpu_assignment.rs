//! Which CPUs a request gets of those that are free. Packed: whole NUMA nodes and
//! sockets while the request holds them, then whole cores, then threads of the cores
//! with the fewest left, so that large free groups stay whole for those who need them.
//! Distributed: evenly over as few NUMA nodes as hold the request.

use std::collections::{BTreeMap, BTreeSet};

use super::topology::Cpu;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Numa,
    Socket,
    Uncore,
    Core,
}

impl Level {
    fn of(self, cpu: &Cpu) -> u32 {
        match self {
            Self::Numa => cpu.numa,
            Self::Socket => cpu.socket,
            Self::Uncore => cpu.uncore,
            Self::Core => cpu.core,
        }
    }
}

fn count(cpus: &[Cpu], level: Level) -> usize {
    let ids: BTreeSet<u32> = cpus.iter().map(|cpu| level.of(cpu)).collect();
    ids.len()
}

/// The threads of a core, on a machine whose cores all have as many.
pub(super) fn cpus_per_core(machine: &[Cpu]) -> usize {
    match count(machine, Level::Core) {
        0 => 0,
        cores => machine.len() / cores,
    }
}

struct Accumulator<'a> {
    machine: &'a [Cpu],
    /// The CPUs that can still be taken.
    free: Vec<Cpu>,
    needed: usize,
    taken: BTreeSet<u32>,
    /// A machine with more NUMA nodes than sockets fills sockets before NUMA nodes.
    sockets_first: bool,
}

impl<'a> Accumulator<'a> {
    fn new(machine: &'a [Cpu], available: &BTreeSet<u32>, needed: usize) -> Self {
        Self {
            machine,
            free: machine
                .iter()
                .filter(|cpu| available.contains(&cpu.id))
                .copied()
                .collect(),
            needed,
            taken: BTreeSet::new(),
            sockets_first: count(machine, Level::Socket) < count(machine, Level::Numa),
        }
    }

    fn free_in(&self, level: Level, id: u32) -> BTreeSet<u32> {
        let within = self.free.iter().filter(|cpu| level.of(cpu) == id);
        within.map(|cpu| cpu.id).collect()
    }

    fn all_in(&self, level: Level, id: u32) -> BTreeSet<u32> {
        let within = self.machine.iter().filter(|cpu| level.of(cpu) == id);
        within.map(|cpu| cpu.id).collect()
    }

    fn is_whole(&self, level: Level, id: u32) -> bool {
        self.free_in(level, id).len() == self.all_in(level, id).len()
    }

    // The groups of `level` that have free CPUs within the group `id` of `within`,
    // those with the fewest free CPUs first.
    fn sorted(&self, level: Level, within: Option<(Level, u32)>) -> Vec<u32> {
        let mut ids: Vec<u32> = self
            .free
            .iter()
            .filter(|cpu| within.is_none_or(|(outer, id)| outer.of(cpu) == id))
            .map(|cpu| level.of(cpu))
            .collect::<BTreeSet<u32>>()
            .into_iter()
            .collect();
        ids.sort_by_key(|id| (self.free_in(level, *id).len(), *id));
        ids
    }

    fn nested(&self, outer: (Level, Vec<u32>), level: Level) -> Vec<u32> {
        let (outer, ids) = outer;
        ids.into_iter()
            .flat_map(|id| self.sorted(level, Some((outer, id))))
            .collect()
    }

    fn numa_nodes(&self) -> Vec<u32> {
        if self.sockets_first {
            self.nested((Level::Socket, self.sockets()), Level::Numa)
        } else {
            self.sorted(Level::Numa, None)
        }
    }

    fn sockets(&self) -> Vec<u32> {
        if self.sockets_first {
            self.sorted(Level::Socket, None)
        } else {
            self.nested((Level::Numa, self.numa_nodes()), Level::Socket)
        }
    }

    fn cores(&self) -> Vec<u32> {
        if self.sockets_first {
            self.nested((Level::Numa, self.numa_nodes()), Level::Core)
        } else {
            self.nested((Level::Socket, self.sockets()), Level::Core)
        }
    }

    fn uncore_caches(&self) -> Vec<u32> {
        let mut caches = Vec::new();
        for numa in self.numa_nodes() {
            for cache in self.sorted(Level::Uncore, Some((Level::Numa, numa))) {
                if !caches.contains(&cache) {
                    caches.push(cache);
                }
            }
        }
        caches
    }

    fn take(&mut self, cpus: &BTreeSet<u32>) {
        self.taken.extend(cpus);
        self.free.retain(|cpu| !self.taken.contains(&cpu.id));
        self.needed = self.needed.saturating_sub(cpus.len());
    }

    fn satisfied(&self) -> bool {
        self.needed == 0
    }

    // Takes the groups of `level` that are whole and that the request still holds.
    fn take_whole(&mut self, level: Level, ids: Vec<u32>) {
        for id in ids {
            if !self.is_whole(level, id) {
                continue;
            }
            let group = self.all_in(level, id);
            if self.needed >= group.len() {
                self.take(&group);
            }
        }
    }

    fn take_numa_nodes(&mut self) {
        let nodes = self.numa_nodes();
        self.take_whole(Level::Numa, nodes);
    }

    fn take_sockets(&mut self) {
        let sockets = self.sockets();
        self.take_whole(Level::Socket, sockets);
    }

    // The rest of the request from within one cache, if the cache holds exactly it.
    fn take_part_of_uncore(&mut self, cache: u32) {
        let per_core = cpus_per_core(self.machine).max(1);
        let cores_needed = self.needed.div_ceil(per_core);
        let cores: BTreeSet<u32> = self
            .free
            .iter()
            .filter(|cpu| cpu.uncore == cache)
            .map(|cpu| cpu.core)
            .collect();
        let cores: BTreeSet<u32> = cores.into_iter().take(cores_needed).collect();
        let mut cpus: BTreeSet<u32> = self
            .free
            .iter()
            .filter(|cpu| cores.contains(&cpu.core))
            .map(|cpu| cpu.id)
            .collect();
        if !self.needed.is_multiple_of(2) && per_core > 1 && cpus.len() > self.needed {
            cpus.pop_last();
        }
        if cpus.len() == self.needed {
            self.take(&cpus);
        }
    }

    fn take_uncore_caches(&mut self) {
        let caches = self.uncore_caches();
        for cache in &caches {
            self.take_whole(Level::Uncore, vec![*cache]);
            if self.satisfied() {
                return;
            }
        }
        for cache in caches {
            self.take_part_of_uncore(cache);
            if self.satisfied() {
                return;
            }
        }
    }

    fn take_cores(&mut self) {
        let cores = self.cores();
        self.take_whole(Level::Core, cores);
    }

    fn take_single_cpus(&mut self) {
        let cpus: Vec<u32> = self
            .cores()
            .into_iter()
            .flat_map(|core| self.free_in(Level::Core, core))
            .collect();
        for cpu in cpus {
            if self.satisfied() {
                return;
            }
            self.take(&BTreeSet::from([cpu]));
        }
    }
}

fn too_few(wanted: usize, available: usize) -> String {
    format!(
        "not enough cpus available to satisfy request: requested={wanted}, available={available}"
    )
}

/// `wanted` of the `available` CPUs, packed. With `by_uncore_cache`, CPUs that share
/// a last-level cache are taken together where whole sockets are not.
///
/// # Errors
/// With upstream's words when fewer CPUs are available.
pub(super) fn take_packed(
    machine: &[Cpu],
    available: &BTreeSet<u32>,
    wanted: usize,
    by_uncore_cache: bool,
) -> Result<BTreeSet<u32>, String> {
    let mut acc = Accumulator::new(machine, available, wanted);
    if acc.satisfied() {
        return Ok(acc.taken);
    }
    if wanted > acc.free.len() {
        return Err(too_few(wanted, available.len()));
    }
    if acc.sockets_first {
        acc.take_sockets();
        acc.take_numa_nodes();
    } else {
        acc.take_numa_nodes();
        acc.take_sockets();
    }
    if !acc.satisfied() && by_uncore_cache {
        acc.take_uncore_caches();
    }
    if !acc.satisfied() {
        acc.take_cores();
    }
    if !acc.satisfied() {
        acc.take_single_cpus();
    }
    if acc.satisfied() {
        Ok(acc.taken)
    } else {
        Err("failed to allocate cpus".to_owned())
    }
}

// Every choice of `size` of the items, in the order of the items.
fn combinations(items: &[u32], size: usize) -> Vec<Vec<u32>> {
    fn extend(items: &[u32], size: usize, chosen: &mut Vec<u32>, all: &mut Vec<Vec<u32>>) {
        if size == 0 {
            all.push(chosen.clone());
            return;
        }
        for (index, item) in items.iter().enumerate() {
            if items.len() - index < size {
                break;
            }
            chosen.push(*item);
            extend(&items[index + 1..], size - 1, chosen, all);
            chosen.pop();
        }
    }
    let mut all = Vec::new();
    if size > 0 {
        extend(items, size, &mut Vec::new(), &mut all);
    }
    all
}

// How unevenly the free CPUs are spread, rounded as upstream rounds it.
fn deviation(left: &BTreeMap<u32, usize>) -> f64 {
    let round = |value: f64| (value * 1000.0).round() / 1000.0;
    let count = left.len() as f64;
    let mean = round(left.values().map(|n| *n as f64).sum::<f64>() / count);
    let squares: f64 = left.values().map(|n| (*n as f64 - mean).powi(2)).sum();
    round((squares / count).sqrt())
}

/// `wanted` of the `available` CPUs, evenly from as few NUMA nodes as hold them, in
/// groups of `group` CPUs; among the choices of nodes the one that leaves the free
/// CPUs of the machine most evenly spread. `least_nodes` is the number of nodes the
/// CPUs are to be taken from at least, 0 for none in particular. A request that is
/// no whole number of groups, or fits no such choice, is packed.
///
/// # Errors
/// As [`take_packed`].
pub(super) fn take_distributed(
    machine: &[Cpu],
    available: &BTreeSet<u32>,
    wanted: usize,
    group: usize,
    least_nodes: usize,
) -> Result<BTreeSet<u32>, String> {
    let group = group.max(1);
    if !wanted.is_multiple_of(group) {
        return take_packed(machine, available, wanted, false);
    }
    let mut acc = Accumulator::new(machine, available, wanted);
    if acc.satisfied() {
        return Ok(acc.taken);
    }
    if wanted > acc.free.len() {
        return Err(too_few(wanted, available.len()));
    }
    let nodes = acc.numa_nodes();
    let free_on = |acc: &Accumulator<'_>, node: u32| acc.free_in(Level::Numa, node).len();

    // Between how many nodes the request can be spread at all.
    let groups_per_node = machine
        .len()
        .div_ceil(group)
        .div_ceil(count(machine, Level::Numa).max(1));
    let groups_wanted = wanted.div_ceil(group);
    let mut fewest = groups_wanted.div_ceil(groups_per_node.max(1));
    let most = groups_wanted.min(nodes.len());
    if least_nodes > fewest && least_nodes <= most {
        fewest = least_nodes;
    }

    for size in fewest..=most {
        // The best choice of `size` nodes: (balance, nodes, nodes that take the rest).
        let mut best: Option<(f64, Vec<u32>, Vec<u32>)> = None;
        for combo in combinations(&nodes, size) {
            let groups: usize = combo.iter().map(|node| free_on(&acc, *node) / group).sum();
            if groups * group < wanted {
                continue;
            }
            let each = wanted / combo.len() / group * group;
            if combo.iter().any(|node| free_on(&acc, *node) < each) {
                continue;
            }
            let mut left: BTreeMap<u32, usize> = nodes
                .iter()
                .map(|node| (*node, free_on(&acc, *node)))
                .collect();
            for node in &combo {
                if let Some(free) = left.get_mut(node) {
                    *free -= each;
                }
            }
            let rest = wanted - each * combo.len();
            let can_take_more: Vec<u32> = combo
                .iter()
                .copied()
                .filter(|node| left.get(node).is_some_and(|free| *free >= group))
                .collect();
            let mut local: Option<(f64, Vec<u32>)> =
                (rest == 0).then(|| (deviation(&left), Vec::new()));
            for takers in (1..=can_take_more.len()).rev() {
                if rest == 0 {
                    break;
                }
                for subset in combinations(&can_take_more, takers) {
                    let mut left = left.clone();
                    let spare: usize = subset
                        .iter()
                        .map(|node| left.get(node).copied().unwrap_or(0) / group)
                        .sum();
                    if spare * group < rest {
                        continue;
                    }
                    let mut rest = rest;
                    while rest > 0 {
                        for node in &subset {
                            if rest == 0 {
                                break;
                            }
                            if let Some(free) = left.get_mut(node).filter(|free| **free >= group) {
                                *free -= group;
                                rest -= group;
                            }
                        }
                    }
                    let balance = deviation(&left);
                    if local.as_ref().is_none_or(|(best, _)| balance < *best) {
                        local = Some((balance, subset));
                    }
                }
            }
            let Some((balance, takers)) = local else {
                continue;
            };
            if best.as_ref().is_none_or(|(best, _, _)| balance < *best) {
                best = Some((balance, combo, takers));
            }
        }
        let Some((_, combo, takers)) = best else {
            continue;
        };
        let mut each = wanted / combo.len() / group * group;
        for node in &combo {
            each = each.min(free_on(&acc, *node) / group * group);
        }
        for node in &combo {
            let on_node = acc.free_in(Level::Numa, *node);
            let cpus = take_packed(machine, &on_node, each, false)?;
            acc.take(&cpus);
        }
        while acc.needed > 0 {
            let before = acc.needed;
            for node in &takers {
                if acc.needed == 0 {
                    break;
                }
                let on_node = acc.free_in(Level::Numa, *node);
                if on_node.len() < group {
                    continue;
                }
                let cpus = take_packed(machine, &on_node, group, false)?;
                acc.take(&cpus);
            }
            if acc.needed == before {
                return Err(format!(
                    "accounting error, not enough CPUs allocated, remaining: {}",
                    acc.needed
                ));
            }
        }
        return Ok(acc.taken);
    }
    take_packed(machine, available, wanted, false)
}

#[cfg(test)]
mod tests {
    use super::super::topology::parse_cpu_list;
    use super::*;

    fn set(list: &str) -> BTreeSet<u32> {
        parse_cpu_list(list).unwrap()
    }

    // One socket, four cores of two threads: CPU n and n+4 share a core.
    fn single_socket() -> Vec<Cpu> {
        (0..8)
            .map(|id| Cpu {
                id,
                core: id % 4,
                socket: 0,
                numa: 0,
                uncore: 0,
            })
            .collect()
    }

    // Two sockets that are NUMA nodes, even CPUs on the first; CPU n and n+6 share
    // a core.
    fn dual_socket() -> Vec<Cpu> {
        (0..12)
            .map(|id| Cpu {
                id,
                core: id % 6,
                socket: id % 2,
                numa: id % 2,
                uncore: id % 2,
            })
            .collect()
    }

    // Two sockets of two NUMA nodes each, ten cores per node; CPU n and n+40 share
    // a core.
    fn two_nodes_per_socket() -> Vec<Cpu> {
        (0..80)
            .map(|id| Cpu {
                id,
                core: id % 40,
                socket: (id % 40) / 20,
                numa: (id % 40) / 10,
                uncore: (id % 40) / 20,
            })
            .collect()
    }

    // Upstream's cases for the same machines.
    #[test]
    fn packed_takes_whole_groups_first_and_breaks_the_smallest() {
        let single = single_socket();
        let packed = |machine: &[Cpu], available: &str, wanted| {
            take_packed(machine, &set(available), wanted, false)
        };
        assert_eq!(
            packed(&single, "0,2,4,6", 5).unwrap_err(),
            "not enough cpus available to satisfy request: requested=5, available=4"
        );
        assert_eq!(packed(&single, "0-7", 0).unwrap(), set(""));
        assert_eq!(packed(&single, "0-7", 1).unwrap(), set("0"));
        // The thread of the core that is already broken into.
        assert_eq!(packed(&single, "1,3,5-7", 1).unwrap(), set("6"));
        assert_eq!(packed(&single, "0-7", 2).unwrap(), set("0,4"));
        assert_eq!(packed(&single, "0-7", 8).unwrap(), set("0-7"));
        // The one core that is whole.
        assert_eq!(packed(&single, "0-3,6", 2).unwrap(), set("2,6"));

        assert_eq!(
            packed(&dual_socket(), "0-11", 6).unwrap(),
            set("0,2,4,6,8,10")
        );

        let wide = two_nodes_per_socket();
        assert_eq!(packed(&wide, "0-79", 40).unwrap(), set("0-19,40-59"));
        assert_eq!(packed(&wide, "0-79", 20).unwrap(), set("0-9,40-49"));
        assert_eq!(
            packed(&wide, "10-39,50-79", 20).unwrap(),
            set("10-19,50-59")
        );
        assert_eq!(packed(&wide, "0-79", 60).unwrap(), set("0-29,40-69"));
    }

    #[test]
    fn distributed_spreads_evenly_over_the_fewest_nodes() {
        let distributed = |machine: &[Cpu], available: &str, wanted| {
            take_distributed(machine, &set(available), wanted, 1, 0).unwrap()
        };
        assert_eq!(distributed(&dual_socket(), "0-11", 8), set("0-3,6-9"));
        let wide = two_nodes_per_socket();
        assert_eq!(
            distributed(&wide, "0-79", 64),
            set("0-7,10-17,20-27,30-37,40-47,50-57,60-67,70-77")
        );
        assert_eq!(
            distributed(&wide, "0-79", 48),
            set("0-7,10-17,20-27,40-47,50-57,60-67")
        );
        assert_eq!(
            distributed(&wide, "1-29,32-39,41-69,72-79", 48),
            set("1-8,10-17,20-27,41-48,50-57,60-67")
        );
        // What one node holds comes from one node.
        assert_eq!(distributed(&wide, "0-79", 20), set("0-9,40-49"));
        // Unless the request is to span more.
        let spanning = take_distributed(&wide, &set("0-79"), 20, 1, 2).unwrap();
        assert_eq!(spanning, set("0-4,10-14,40-44,50-54"));
    }

    #[test]
    fn cpus_that_share_a_cache_are_taken_together_when_asked() {
        // One socket, two caches of two cores each, no threads.
        let machine: Vec<Cpu> = (0..4)
            .map(|id| Cpu {
                id,
                core: id,
                socket: 0,
                numa: 0,
                uncore: id / 2,
            })
            .collect();
        // CPU 0 is in use: two CPUs come from the cache that is whole.
        assert_eq!(
            take_packed(&machine, &set("1-3"), 2, true).unwrap(),
            set("2-3")
        );
        assert_eq!(
            take_packed(&machine, &set("1-3"), 2, false).unwrap(),
            set("1-2")
        );
    }
}
