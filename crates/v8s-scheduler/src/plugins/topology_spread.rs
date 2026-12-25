//! Topology spread constraints: keeping the pods a selector matches evenly distributed over
//! the values of a node label.

use std::collections::{BTreeMap, BTreeSet};

use v8s_api::selector::labels::Selector;

use super::taint_toleration::untolerated_taint;
use super::{MAX_NODE_SCORE, Plugin, Rejection};
use crate::model::{LABEL_HOSTNAME, NodeInfo, Pod, PodInfo, Snapshot, SpreadConstraint};

pub const REASON: &str = "node(s) didn't match pod topology spread constraints";
pub const REASON_MISSING_LABEL: &str =
    "node(s) didn't match pod topology spread constraints (missing required label)";

/// The constraints of pods that have none. They apply to the pods that the pod's services
/// and controller select.
#[derive(Debug, Clone)]
pub struct Defaults {
    /// Their selectors are filled in per pod.
    pub constraints: Vec<SpreadConstraint>,
    /// They are the scheduler's own, and hold for a node as far as it has their labels.
    pub system: bool,
}

impl Default for Defaults {
    fn default() -> Self {
        let constraint = |(topology_key, max_skew): (&str, i32)| SpreadConstraint {
            max_skew,
            topology_key: topology_key.into(),
            hard: false,
            selector: Selector::nothing(),
            min_domains: 1,
            honor_node_affinity: true,
            honor_node_taints: false,
        };
        Self {
            constraints: [(LABEL_HOSTNAME, 3), (LABEL_ZONE, 5)]
                .map(constraint)
                .into(),
            system: true,
        }
    }
}

/// The pod's own constraints, or else the default ones, that rule nodes out (`hard`) or
/// that nodes are scored by.
fn constraints(pod: &Pod, defaults: &Defaults, hard: bool) -> Vec<SpreadConstraint> {
    if !pod.spread.is_empty() {
        let own = pod.spread.iter().filter(|c| c.hard == hard);
        return own.cloned().collect();
    }
    let Some(selector) = &pod.default_spread_selector else {
        return Vec::new();
    };
    let defaults = defaults.constraints.iter().filter(|c| c.hard == hard);
    defaults
        .map(|constraint| SpreadConstraint {
            selector: selector.clone(),
            ..constraint.clone()
        })
        .collect()
}

const LABEL_ZONE: &str = "topology.kubernetes.io/zone";

fn has_all_keys(node: &NodeInfo, constraints: &[SpreadConstraint]) -> bool {
    constraints
        .iter()
        .all(|c| node.labels().contains_key(&c.topology_key))
}

fn counts_for(constraint: &SpreadConstraint, pod: &Pod, node: &NodeInfo) -> bool {
    (!constraint.honor_node_affinity || pod.node_affinity.required_matches(node))
        && (!constraint.honor_node_taints
            || untolerated_taint(&node.taints, &pod.tolerations).is_none())
}

fn selected(selector: &Selector, namespace: &str, existing: &PodInfo) -> bool {
    !existing.is_terminating()
        && &*existing.meta.namespace == namespace
        && selector.matches(&existing.meta.labels)
}

fn matching_pods(selector: &Selector, namespace: &str, node: &NodeInfo) -> i64 {
    let count = node
        .pods
        .iter()
        .filter(|p| selected(selector, namespace, p))
        .count();
    i64::try_from(count).unwrap_or(i64::MAX)
}

/// Matching pods per topology value for each `DoNotSchedule` constraint of one pod.
#[derive(Debug, Clone, Default)]
pub struct State {
    constraints: Vec<SpreadConstraint>,
    counts: Vec<BTreeMap<Box<str>, i64>>,
}

impl State {
    #[must_use]
    pub fn new(pod: &Pod, snapshot: &Snapshot) -> Self {
        let constraints = constraints(pod, &snapshot.profile.args.spread, true);
        let mut counts = vec![BTreeMap::new(); constraints.len()];
        for node in &snapshot.nodes {
            if !has_all_keys(node, &constraints) {
                continue;
            }
            for (constraint, counts) in constraints.iter().zip(&mut counts) {
                if !counts_for(constraint, pod, node) {
                    continue;
                }
                if let Some(value) = node.labels().get(&constraint.topology_key) {
                    *counts.entry(value.into()).or_default() +=
                        matching_pods(&constraint.selector, &pod.meta().namespace, node);
                }
            }
        }
        Self {
            constraints,
            counts,
        }
    }

    /// Accounts for `existing` appearing on (`by` = 1) or leaving (`by` = -1) `node`.
    pub fn update(&mut self, pod: &Pod, existing: &PodInfo, node: &NodeInfo, by: i64) {
        if existing.meta.namespace != pod.meta().namespace || !has_all_keys(node, &self.constraints)
        {
            return;
        }
        for (constraint, counts) in self.constraints.iter().zip(&mut self.counts) {
            if !constraint.selector.matches(&existing.meta.labels)
                || !counts_for(constraint, pod, node)
            {
                continue;
            }
            if let Some(value) = node.labels().get(&constraint.topology_key) {
                *counts.entry(value.into()).or_default() += by;
            }
        }
    }

    pub fn filter(&self, pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
        for (constraint, counts) in self.constraints.iter().zip(&self.counts) {
            let Some(value) = node.labels().get(&constraint.topology_key) else {
                return Err(Rejection::unresolvable(
                    Plugin::PodTopologySpread,
                    REASON_MISSING_LABEL,
                ));
            };
            let domains = i64::try_from(counts.len()).unwrap_or(i64::MAX);
            let least = if domains < i64::from(constraint.min_domains) {
                0
            } else {
                counts
                    .values()
                    .copied()
                    .min()
                    .unwrap_or(i64::from(i32::MAX))
            };
            let own = i64::from(constraint.selector.matches(&pod.meta().labels));
            let here = counts.get(value).copied().unwrap_or(0);
            if here + own - least > i64::from(constraint.max_skew) {
                return Err(Rejection::unschedulable(Plugin::PodTopologySpread, REASON));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ScoreState {
    constraints: Vec<SpreadConstraint>,
    ignored: BTreeSet<Box<str>>,
    /// Per constraint, except for the hostname key where each node is its own domain.
    counts: Vec<BTreeMap<Box<str>, i64>>,
    weights: Vec<f64>,
    namespace: Box<str>,
}

impl ScoreState {
    /// `None` when the pod has nothing to spread by.
    #[must_use]
    pub fn new(pod: &Pod, snapshot: &Snapshot, feasible: &[&NodeInfo]) -> Option<Self> {
        let defaults = &snapshot.profile.args.spread;
        let constraints = constraints(pod, defaults, false);
        if constraints.is_empty() {
            return None;
        }
        // The scheduler's own defaults apply where a node has the label; all others rule
        // out nodes that lack one.
        let require_all = !pod.spread.is_empty() || !defaults.system;
        let mut ignored = BTreeSet::new();
        let mut counts = vec![BTreeMap::new(); constraints.len()];
        for node in feasible {
            if require_all && !has_all_keys(node, &constraints) {
                ignored.insert(node.name().into());
                continue;
            }
            for (constraint, counts) in constraints.iter().zip(&mut counts) {
                if &*constraint.topology_key != LABEL_HOSTNAME {
                    let value = node.labels().get(&constraint.topology_key).unwrap_or("");
                    counts.entry(value.into()).or_insert(0);
                }
            }
        }
        #[expect(clippy::cast_precision_loss, reason = "a count of nodes or domains")]
        let weights = constraints
            .iter()
            .zip(&counts)
            .map(|(constraint, counts)| {
                let size = if &*constraint.topology_key == LABEL_HOSTNAME {
                    feasible.len() - ignored.len()
                } else {
                    counts.len()
                };
                ((size + 2) as f64).ln()
            })
            .collect();
        for node in &snapshot.nodes {
            if require_all && !has_all_keys(node, &constraints) {
                continue;
            }
            for (constraint, counts) in constraints.iter().zip(&mut counts) {
                if !counts_for(constraint, pod, node) {
                    continue;
                }
                let value = node.labels().get(&constraint.topology_key).unwrap_or("");
                if let Some(count) = counts.get_mut(value) {
                    *count += matching_pods(&constraint.selector, &pod.meta().namespace, node);
                }
            }
        }
        Some(Self {
            constraints,
            ignored,
            counts,
            weights,
            namespace: pod.meta().namespace.clone(),
        })
    }

    /// `None` for a node the constraints do not apply to.
    #[must_use]
    pub fn score(&self, node: &NodeInfo) -> Option<i64> {
        if self.ignored.contains(node.name()) {
            return None;
        }
        let mut score = 0.0;
        for ((constraint, counts), weight) in
            self.constraints.iter().zip(&self.counts).zip(&self.weights)
        {
            let Some(value) = node.labels().get(&constraint.topology_key) else {
                continue;
            };
            let count = if &*constraint.topology_key == LABEL_HOSTNAME {
                matching_pods(&constraint.selector, &self.namespace, node)
            } else {
                counts.get(value).copied().unwrap_or(0)
            };
            #[expect(clippy::cast_precision_loss, reason = "a count of pods")]
            let count = count as f64;
            score += count * weight + f64::from(constraint.max_skew - 1);
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "bounded by pods times ln(nodes)"
        )]
        Some(score.round() as i64)
    }
}

/// Turns counts into scores: the fewer matching pods around a node, the higher.
#[must_use]
pub fn normalize_scores(scores: &[Option<i64>]) -> Vec<i64> {
    let min = scores.iter().flatten().copied().min().unwrap_or(i64::MAX);
    let max = scores.iter().flatten().copied().max().unwrap_or(0).max(0);
    scores
        .iter()
        .map(|score| match score {
            None => 0,
            Some(_) if max == 0 => MAX_NODE_SCORE,
            Some(score) => {
                MAX_NODE_SCORE.saturating_mul(max.saturating_add(min).saturating_sub(*score)) / max
            }
        })
        .collect()
}
