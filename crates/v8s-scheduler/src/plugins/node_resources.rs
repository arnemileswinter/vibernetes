//! Whether a node has room for a pod, and how full it would be with it.

use std::borrow::Cow;
use std::collections::BTreeSet;

use super::{MAX_NODE_SCORE, Plugin, Rejection, shape_score};
use crate::model::{NodeInfo, Pod};
use crate::resources::{
    CPU, EPHEMERAL_STORAGE, MEMORY, PodRequests, Resources, is_extended_resource_name,
};

pub const REASON_TOO_MANY_PODS: &str = "Too many pods";

/// How nodes are scored by how full they would be.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Strategy {
    /// The emptier, the better.
    #[default]
    LeastAllocated,
    /// The fuller, the better.
    MostAllocated,
    /// By points of utilization in percent and the score from 0 to 10 it earns.
    RequestedToCapacityRatio(Vec<(i64, i64)>),
}

/// What a profile sets for the room on nodes.
#[derive(Debug, Clone)]
pub struct FitArgs {
    /// Extended resources that nodes need not have, by name and by the part of the name
    /// before the slash.
    pub ignored: BTreeSet<Box<str>>,
    pub ignored_groups: BTreeSet<Box<str>>,
    pub strategy: Strategy,
    /// The resources that count for the score, with their weights.
    pub resources: Vec<(Box<str>, i64)>,
}

impl Default for FitArgs {
    fn default() -> Self {
        Self {
            ignored: BTreeSet::new(),
            ignored_groups: BTreeSet::new(),
            strategy: Strategy::default(),
            resources: vec![(CPU.into(), 1), (MEMORY.into(), 1)],
        }
    }
}

impl FitArgs {
    fn ignores(&self, name: &str) -> bool {
        let group = name.split('/').next().unwrap_or_default();
        is_extended_resource_name(name)
            && (self.ignored.contains(name) || self.ignored_groups.contains(group))
    }
}

/// One resource the node lacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insufficient {
    pub reason: Cow<'static, str>,
    /// The request exceeds what the node offers even when empty.
    pub unresolvable: bool,
}

#[must_use]
pub fn insufficient_resources(
    request: &Resources,
    node: &NodeInfo,
    delegated: &[Box<str>],
    args: &FitArgs,
) -> Vec<Insufficient> {
    let mut lacking = Vec::new();
    if i64::try_from(node.pods.len()).unwrap_or(i64::MAX) >= node.allowed_pods {
        lacking.push(Insufficient {
            reason: REASON_TOO_MANY_PODS.into(),
            unresolvable: false,
        });
    }
    if request.is_zero() {
        return lacking;
    }
    let mut check = |name: &str, wanted: i64, allocatable: i64, used: i64| {
        if wanted > 0 && wanted > allocatable.saturating_sub(used) {
            lacking.push(Insufficient {
                reason: format!("Insufficient {name}").into(),
                unresolvable: wanted > allocatable,
            });
        }
    };
    check(
        "cpu",
        request.milli_cpu,
        node.allocatable.milli_cpu,
        node.requested.milli_cpu,
    );
    check(
        "memory",
        request.memory,
        node.allocatable.memory,
        node.requested.memory,
    );
    check(
        "ephemeral-storage",
        request.ephemeral_storage,
        node.allocatable.ephemeral_storage,
        node.requested.ephemeral_storage,
    );
    for (name, wanted) in &request.scalar {
        // Devices stand in for a resource the node does not have itself.
        let provided = delegated.contains(name) && node.allocatable.scalar(name) <= 0;
        if provided || args.ignores(name) {
            continue;
        }
        check(
            name,
            *wanted,
            node.allocatable.scalar(name),
            node.requested.scalar(name),
        );
    }
    lacking
}

/// `delegated` names the resources that devices can provide where the node has none.
pub fn filter(
    pod: &Pod,
    node: &NodeInfo,
    delegated: &[Box<str>],
    args: &FitArgs,
) -> Result<(), Rejection> {
    verdict(insufficient_resources(
        &pod.info.requests.requests,
        node,
        delegated,
        args,
    ))
}

/// Whether the node has room for what the pod on it asks for in `desired`. The node counts
/// the pod with that already, so it must merely not be overcommitted. Resizes that other
/// pods of the node wait for do not stand in the way. `has_class` tells the resources
/// that devices can provide.
pub fn filter_resize(
    pod: &Pod,
    desired: &Resources,
    node: &NodeInfo,
    has_class: impl Fn(&str) -> bool,
    args: &FitArgs,
) -> Result<(), Rejection> {
    let mut used = node.requested.clone();
    for other in node.pods.iter().filter(|p| p.meta.uid != pod.meta().uid) {
        if let Some(before_resize) = &other.before_resize {
            used.sub(&other.requests.requests);
            used.add(before_resize);
        }
    }
    let offered = &node.allocatable;
    let native = [
        (CPU, desired.milli_cpu, offered.milli_cpu, used.milli_cpu),
        (MEMORY, desired.memory, offered.memory, used.memory),
        (
            EPHEMERAL_STORAGE,
            desired.ephemeral_storage,
            offered.ephemeral_storage,
            used.ephemeral_storage,
        ),
    ];
    let scalar = desired
        .scalar
        .iter()
        .map(|(name, wanted)| (&**name, *wanted, offered.scalar(name), used.scalar(name)))
        .filter(|(name, _, offered, _)| *offered > 0 || !has_class(name))
        .filter(|(name, ..)| !args.ignores(name));
    let lacking: Vec<Insufficient> = native
        .into_iter()
        .chain(scalar)
        .filter(|(_, wanted, offered, used)| *wanted > 0 && used > offered)
        .map(|(name, wanted, offered, _)| Insufficient {
            reason: format!("Insufficient {name}").into(),
            unresolvable: wanted > offered,
        })
        .collect();
    verdict(lacking)
}

fn verdict(lacking: Vec<Insufficient>) -> Result<(), Rejection> {
    if lacking.is_empty() {
        return Ok(());
    }
    Err(Rejection {
        plugin: Plugin::NodeResourcesFit,
        unresolvable: lacking.iter().any(|l| l.unresolvable),
        failed: false,
        reasons: lacking.into_iter().map(|l| l.reason).collect(),
    })
}

// part · max / whole without overflow, for 0 < part < whole.
fn scaled_fraction(part: i64, whole: i64, max: i64) -> i64 {
    if whole <= 0 || part <= 0 {
        0
    } else if part >= whole {
        max
    } else {
        i64::try_from(i128::from(part) * i128::from(max) / i128::from(whole)).unwrap_or(max)
    }
}

fn least_requested_score(requested: i64, capacity: i64) -> i64 {
    if capacity == 0 || requested > capacity {
        0
    } else {
        scaled_fraction(capacity - requested.max(0), capacity, MAX_NODE_SCORE)
    }
}

fn most_requested_score(requested: i64, capacity: i64) -> i64 {
    scaled_fraction(requested, capacity, MAX_NODE_SCORE)
}

/// One resource of a node, for scoring.
struct Usage {
    offered: i64,
    allocated: i64,
    /// Allocated once the pod is there as well.
    requested: i64,
}

/// What the pod asks of the resource. `defaults` counts containers that do not say what
/// they need with a default, so that they do not look free.
fn wanted(asked: &PodRequests, name: &str, defaults: bool) -> i64 {
    match name {
        CPU if defaults => asked.non_zero_milli_cpu,
        MEMORY if defaults => asked.non_zero_memory,
        CPU => asked.requests.milli_cpu,
        MEMORY => asked.requests.memory,
        EPHEMERAL_STORAGE => asked.requests.ephemeral_storage,
        name => asked.requests.scalar(name),
    }
}

/// `None` for a resource that says nothing about the node: the node has none of it, or it
/// is not one that every pod uses and this pod does not ask for it.
fn usage(asked: &PodRequests, node: &NodeInfo, name: &str, defaults: bool) -> Option<Usage> {
    let (offered, used) = (&node.allocatable, &node.requested);
    let (offered, allocated) = match name {
        CPU if defaults => (offered.milli_cpu, node.non_zero_milli_cpu),
        MEMORY if defaults => (offered.memory, node.non_zero_memory),
        CPU => (offered.milli_cpu, used.milli_cpu),
        MEMORY => (offered.memory, used.memory),
        EPHEMERAL_STORAGE => (offered.ephemeral_storage, used.ephemeral_storage),
        name => (offered.scalar(name), used.scalar(name)),
    };
    let wanted = wanted(asked, name, defaults);
    let everywhere = [CPU, MEMORY, EPHEMERAL_STORAGE].contains(&name);
    (offered != 0 && (everywhere || wanted != 0)).then(|| Usage {
        offered,
        allocated,
        requested: allocated.saturating_add(wanted),
    })
}

/// How well the node would be used with a pod on it that asks for `asked`, by the
/// profile's strategy.
#[must_use]
pub fn score(asked: &PodRequests, node: &NodeInfo, args: &FitArgs) -> i64 {
    let mut total = 0;
    let mut weights = 0;
    for (name, weight) in &args.resources {
        let Some(usage) = usage(asked, node, name, true) else {
            continue;
        };
        let Usage {
            offered, requested, ..
        } = usage;
        let score = match &args.strategy {
            Strategy::LeastAllocated => least_requested_score(requested, offered),
            Strategy::MostAllocated => most_requested_score(requested, offered),
            Strategy::RequestedToCapacityRatio(shape) => {
                let score = shape_score(shape, scaled_fraction(requested, offered, 100));
                // Only resources that earn something count.
                if score <= 0 {
                    continue;
                }
                score
            }
        };
        total += score * weight;
        weights += weight;
    }
    if weights == 0 {
        return 0;
    }
    match args.strategy {
        Strategy::RequestedToCapacityRatio(_) => (total + weights / 2) / weights,
        _ => total / weights,
    }
}

#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "fractions of at most one, scaled to the score range"
)]
fn balance(resources: &[Usage], taken: impl Fn(&Usage) -> i64) -> i64 {
    let fractions: Vec<f64> = resources
        .iter()
        .map(|usage| (taken(usage) as f64 / usage.offered as f64).min(1.0))
        .collect();
    let deviation = match fractions[..] {
        [] | [_] => 0.0,
        [a, b] => ((a - b) / 2.0).abs(),
        _ => {
            let count = fractions.len() as f64;
            let mean = fractions.iter().sum::<f64>() / count;
            let squares = fractions.iter().map(|f| (f - mean) * (f - mean));
            (squares.sum::<f64>() / count).sqrt()
        }
    };
    ((1.0 - deviation) * MAX_NODE_SCORE as f64) as i64
}

/// Whether a pod that asks for `asked` can change the balance of `resources`.
#[must_use]
pub fn changes_balance(asked: &PodRequests, resources: &[Box<str>]) -> bool {
    let mut resources = resources.iter();
    resources.any(|name| wanted(asked, name, false) != 0)
}

/// Favours the node whose use of `resources` the pod brings closer together.
#[must_use]
pub fn balanced_allocation_score(
    asked: &PodRequests,
    node: &NodeInfo,
    resources: &[Box<str>],
) -> i64 {
    let used: Vec<Usage> = resources
        .iter()
        .filter_map(|name| usage(asked, node, name, false))
        .collect();
    let with_pod = balance(&used, |usage| usage.requested);
    let without_pod = balance(&used, |usage| usage.allocated);
    MAX_NODE_SCORE / 2 + (MAX_NODE_SCORE / 2 + with_pod - without_pod) / 2
}
