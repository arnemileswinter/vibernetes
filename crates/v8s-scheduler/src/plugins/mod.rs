//! The filter and score rules, one module per plugin. Each is a
//! function of a pod and node state; none reads a clock or the API.

use std::borrow::Cow;
use std::fmt;

pub mod deferred_pod_scheduling;
pub(crate) mod device_room;
pub mod dynamic_resources;
pub mod image_locality;
pub mod inter_pod_affinity;
pub mod node_affinity;
pub mod node_declared_features;
pub mod node_name;
pub mod node_ports;
pub mod node_resources;
pub mod node_unschedulable;
pub mod node_volume_limits;
pub mod taint_toleration;
pub mod topology_spread;
pub mod volume_binding;
pub mod volume_restrictions;
pub mod volume_zone;

pub const MAX_NODE_SCORE: i64 = 100;
/// The highest score a point of a shape can set.
pub const MAX_CUSTOM_SCORE: i64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Plugin {
    DefaultBinder,
    DefaultPreemption,
    DeferredPodScheduling,
    DynamicResources,
    /// Not a plugin: the programs of the configuration's `extenders`.
    Extender,
    ImageLocality,
    InterPodAffinity,
    NodeAffinity,
    NodeDeclaredFeatures,
    NodeName,
    NodePorts,
    NodeResourcesBalancedAllocation,
    NodeResourcesFit,
    NodeUnschedulable,
    NodeVolumeLimits,
    PodTopologySpread,
    PrioritySort,
    SchedulingGates,
    TaintToleration,
    VolumeBinding,
    VolumeRestrictions,
    VolumeZone,
}

impl fmt::Display for Plugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Why a node, or with a pre-filter every node, cannot take the pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub plugin: Plugin,
    /// Removing pods from the node would not help.
    pub unresolvable: bool,
    /// The plugin could not tell; the attempt ends and another one follows.
    pub failed: bool,
    pub reasons: Vec<Cow<'static, str>>,
}

impl Rejection {
    pub(crate) fn unschedulable(plugin: Plugin, reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            plugin,
            unresolvable: false,
            failed: false,
            reasons: vec![reason.into()],
        }
    }

    pub(crate) fn unresolvable(plugin: Plugin, reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            plugin,
            unresolvable: true,
            failed: false,
            reasons: vec![reason.into()],
        }
    }

    pub(crate) fn failed(plugin: Plugin, reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            failed: true,
            ..Self::unresolvable(plugin, reason)
        }
    }

    #[must_use]
    pub fn message(&self) -> String {
        self.reasons.join(", ")
    }
}

/// Scales raw scores to `0..=MAX_NODE_SCORE` by the highest one; `reverse` turns the
/// highest raw score into the lowest result.
pub(crate) fn normalize(scores: &mut [i64], reverse: bool) {
    let max = scores.iter().copied().max().unwrap_or(0).max(0);
    for score in scores {
        *score = if max == 0 {
            if reverse { MAX_NODE_SCORE } else { *score }
        } else {
            let scaled = MAX_NODE_SCORE.saturating_mul(*score) / max;
            if reverse {
                MAX_NODE_SCORE - scaled
            } else {
                scaled
            }
        };
    }
}

/// The score at `utilization` percent on the line through the points of `shape`, which are
/// a utilization and a score of up to [`MAX_CUSTOM_SCORE`] each, by rising utilization.
pub(crate) fn shape_score(shape: &[(i64, i64)], utilization: i64) -> i64 {
    let scale = MAX_NODE_SCORE / MAX_CUSTOM_SCORE;
    let mut previous: Option<(i64, i64)> = None;
    for &(at, score) in shape {
        let score = score.saturating_mul(scale);
        if utilization <= at {
            return match previous {
                Some((before, earlier)) if at != before => {
                    earlier + (score - earlier) * (utilization - before) / (at - before)
                }
                _ => score,
            };
        }
        previous = Some((at, score));
    }
    previous.map_or(0, |(_, score)| score)
}
