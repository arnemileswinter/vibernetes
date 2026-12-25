//! Whether a node has room for a pod, and how full it would be with it.

use std::borrow::Cow;

use super::{MAX_NODE_SCORE, Plugin, Rejection};
use crate::model::{NodeInfo, Pod};
use crate::resources::{CPU, EPHEMERAL_STORAGE, MEMORY, Resources};

pub const REASON_TOO_MANY_PODS: &str = "Too many pods";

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
        if delegated.contains(name) && node.allocatable.scalar(name) <= 0 {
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
pub fn filter(pod: &Pod, node: &NodeInfo, delegated: &[Box<str>]) -> Result<(), Rejection> {
    verdict(insufficient_resources(
        &pod.info.requests.requests,
        node,
        delegated,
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
        .filter(|(name, _, offered, _)| *offered > 0 || !has_class(name));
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

/// Favours the node with the most CPU and memory left once the pod is on it. Containers
/// without a request count with a default one, so that they do not look free.
#[must_use]
pub fn least_allocated_score(pod: &Pod, node: &NodeInfo) -> i64 {
    let resources = [
        (
            node.allocatable.milli_cpu,
            node.non_zero_milli_cpu,
            pod.info.requests.non_zero_milli_cpu,
        ),
        (
            node.allocatable.memory,
            node.non_zero_memory,
            pod.info.requests.non_zero_memory,
        ),
    ];
    let mut score = 0;
    let mut weights = 0;
    for (allocatable, allocated, wanted) in resources {
        if allocatable == 0 {
            continue;
        }
        score += least_requested_score(allocated.saturating_add(wanted), allocatable);
        weights += 1;
    }
    if weights == 0 { 0 } else { score / weights }
}

#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "fractions of at most one, scaled to the score range"
)]
fn balance(requested: [i64; 2], allocatable: [i64; 2]) -> i64 {
    let fractions: Vec<f64> = requested
        .iter()
        .zip(allocatable)
        .filter(|(_, allocatable)| *allocatable != 0)
        .map(|(requested, allocatable)| (*requested as f64 / allocatable as f64).min(1.0))
        .collect();
    let deviation = match fractions[..] {
        [a, b] => ((a - b) / 2.0).abs(),
        _ => 0.0,
    };
    ((1.0 - deviation) * MAX_NODE_SCORE as f64) as i64
}

/// Favours the node whose CPU and memory use the pod brings closer together. `None` for a
/// pod that requests neither: it cannot change the balance.
#[must_use]
pub fn balanced_allocation_score(pod: &Pod, node: &NodeInfo) -> Option<i64> {
    let wanted = [
        pod.info.requests.requests.milli_cpu,
        pod.info.requests.requests.memory,
    ];
    if wanted == [0, 0] {
        return None;
    }
    let allocatable = [node.allocatable.milli_cpu, node.allocatable.memory];
    let mut allocated = [node.requested.milli_cpu, node.requested.memory];
    let mut requested = [0; 2];
    for i in 0..2 {
        if allocatable[i] == 0 {
            allocated[i] = 0;
        } else {
            requested[i] = allocated[i].saturating_add(wanted[i]);
        }
    }
    let with_pod = balance(requested, allocatable);
    let without_pod = balance(allocated, allocatable);
    Some(MAX_NODE_SCORE / 2 + (MAX_NODE_SCORE / 2 + with_pod - without_pod) / 2)
}
