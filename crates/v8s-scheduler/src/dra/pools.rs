//! Resource pools as one node sees them: the slices of each pool's newest generation
//! whose devices the node can use, and whether the pool can be allocated from at all.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::slice::{CounterSet, Name, Slice};
use crate::model::NodeInfo;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoolId {
    pub driver: Name,
    pub pool: Name,
}

impl std::fmt::Display for PoolId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.driver, self.pool)
    }
}

#[derive(Debug)]
pub struct Pool<'a> {
    pub id: PoolId,
    /// Not all slices of the generation are known yet.
    pub incomplete: bool,
    /// Why nothing may be allocated from the pool.
    pub invalid: Option<String>,
    /// Slices with devices the node can use, by name.
    pub slices: Vec<&'a Slice>,
    /// The pool's other slices with devices; their allocated devices consume counters.
    pub others: Vec<&'a Slice>,
    pub counter_sets: BTreeMap<Name, &'a CounterSet>,
}

impl Pool<'_> {
    fn unusable(id: PoolId, incomplete: bool, invalid: Option<String>) -> Self {
        Self {
            id,
            incomplete,
            invalid,
            slices: Vec::new(),
            others: Vec::new(),
            counter_sets: BTreeMap::new(),
        }
    }

    fn has_binding_conditions(&self) -> bool {
        self.slices
            .iter()
            .flat_map(|slice| &slice.devices)
            .any(|device| device.extra().binding_conditions.is_some())
    }
}

fn relevant(slice: &Slice, node: &NodeInfo) -> bool {
    if slice.selects_nodes() {
        slice.node.matches(node)
    } else if slice.per_device_node_selection == Some(true) {
        slice
            .devices
            .iter()
            .any(|device| device.extra().node.matches(node))
    } else {
        false
    }
}

fn build<'a>(id: PoolId, mut targeting: Vec<&'a Slice>, all: Option<Vec<&'a Slice>>) -> Pool<'a> {
    targeting.sort_by(|a, b| a.name.cmp(&b.name));
    let (counter_slices, device_slices): (Vec<_>, Vec<_>) = targeting
        .iter()
        .copied()
        .partition(|slice| !slice.shared_counters.is_empty());
    let mut counter_slices = counter_slices;
    let mut others = Vec::new();
    if let Some(all) = all.filter(|all| targeting.len() < all.len()) {
        let known: BTreeSet<&str> = targeting.iter().map(|slice| &*slice.name).collect();
        for slice in all {
            if known.contains(&*slice.name) {
                continue;
            }
            if slice.shared_counters.is_empty() {
                others.push(slice);
            } else {
                counter_slices.push(slice);
            }
        }
    }
    let invalid = |reason: String| Pool::unusable(id.clone(), false, Some(reason));

    let mut names = BTreeSet::new();
    for device in device_slices.iter().flat_map(|slice| &slice.devices) {
        if !names.insert(&*device.name) {
            return invalid(format!("duplicate device name {}", device.name));
        }
    }
    let mut counter_sets = BTreeMap::new();
    for set in counter_slices
        .iter()
        .flat_map(|slice| &slice.shared_counters)
    {
        if counter_sets.contains_key(&set.name) {
            return invalid(format!("duplicate counter set name {}", set.name));
        }
        for (name, value) in &set.counters {
            if value.sign() < 0 {
                return invalid(format!(
                    "counter {name} in counter set {} has negative value {value}",
                    set.name
                ));
            }
        }
        counter_sets.insert(Arc::clone(&set.name), set);
    }
    for device in device_slices
        .iter()
        .chain(&others)
        .flat_map(|slice| &slice.devices)
    {
        for consumption in &device.extra().consumes_counters {
            let Some(set) = counter_sets.get(&consumption.counter_set) else {
                return invalid(format!("counter set {} not found", consumption.counter_set));
            };
            for (name, value) in &consumption.counters {
                if !set.counters.iter().any(|(known, _)| known == name) {
                    return invalid(format!(
                        "counter {name} not found in counter set {}",
                        set.name
                    ));
                }
                if value.sign() < 0 {
                    return invalid(format!(
                        "consumed counter {name} in counter set {} has negative value {value}",
                        consumption.counter_set
                    ));
                }
            }
        }
    }
    Pool {
        id,
        incomplete: false,
        invalid: None,
        slices: device_slices,
        others,
        counter_sets,
    }
}

/// The pools with devices `node` can use, in the order devices are tried: by driver and
/// pool name, pools whose devices wait for binding conditions last. Slices of outdated
/// generations are left out.
#[must_use]
pub fn gather<'a>(slices: &'a [Arc<Slice>], node: &NodeInfo) -> Vec<Pool<'a>> {
    let mut pools: BTreeMap<PoolId, Vec<&'a Slice>> = BTreeMap::new();
    for slice in slices {
        let slice = &**slice;
        if slice.unsupported_consumption || !relevant(slice, node) {
            continue;
        }
        let id = PoolId {
            driver: Arc::clone(&slice.driver),
            pool: Arc::clone(&slice.pool),
        };
        let known = pools.entry(id).or_default();
        match known.first().map(|first| first.generation) {
            Some(generation) if slice.generation < generation => {}
            Some(generation) if slice.generation > generation => *known = vec![slice],
            _ => known.push(slice),
        }
    }

    let mut plain = Vec::with_capacity(pools.len());
    let mut conditional = Vec::new();
    for (id, targeting) in pools {
        let first = targeting[0];
        let complete = |count: usize| i64::try_from(count).is_ok_and(|n| n == first.slice_count);
        let pool = if targeting.iter().any(|slice| slice.withheld) {
            let reason = "an object that cannot be read may hold its devices";
            Pool::unusable(id, false, Some(reason.to_owned()))
        } else if complete(targeting.len()) {
            build(id, targeting, None)
        } else {
            // Slices that looked irrelevant for the node still count for completeness.
            let mut all = Vec::new();
            let mut obsolete = false;
            for slice in slices {
                if slice.driver != id.driver || slice.pool != id.pool {
                    continue;
                }
                if slice.generation > first.generation {
                    obsolete = true;
                    break;
                }
                if slice.generation == first.generation && !slice.unsupported_consumption {
                    all.push(&**slice);
                }
            }
            if obsolete {
                continue;
            }
            if complete(all.len()) {
                build(id, targeting, Some(all))
            } else {
                Pool::unusable(id, true, None)
            }
        };
        if pool.has_binding_conditions() {
            conditional.push(pool);
        } else {
            plain.push(pool);
        }
    }
    plain.extend(conditional);
    plain
}
