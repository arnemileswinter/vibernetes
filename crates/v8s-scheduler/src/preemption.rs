//! Making room for a pod that fits nowhere by evicting less important pods from one node.
//! This module decides who would have to go; carrying it out is the caller's business.

use std::collections::BTreeSet;
use std::sync::Arc;

use v8s_api::selector::labels::Selector;
use v8s_api::time::Time;

use crate::framework::{Cycle, FitError};
use crate::model::{NodeInfo, Pod, PodInfo, Snapshot};
use crate::plugins::{Plugin, Rejection, deferred_pod_scheduling};

pub const NOT_ELIGIBLE_NEVER: &str = "not eligible due to preemptionPolicy=Never.";
pub const NOT_ELIGIBLE_TERMINATING: &str =
    "not eligible due to a terminating pod on the nominated node.";
pub const NOT_ELIGIBLE_TERMINATING_RESIZE: &str =
    "not eligible due to a terminating pod on the assigned node.";
pub(crate) const NO_CANDIDATE_NODE: &str = "no candidate node for preemption";
const NO_VICTIMS: &str = "No preemption victims found for incoming pod";
const NO_VICTIMS_RESIZE: &str = "No preemption victims found for pod resize";
const NOT_HELPFUL: &str = "Preemption is not helpful for scheduling";
const NOT_HELPFUL_RESIZE: &str = "Preemption is not helpful for pod resize";

/// What a profile sets for the search for pods to evict.
#[derive(Debug, Clone)]
pub struct Args {
    /// The share of the nodes that might do that is enough to choose from, in percent.
    pub min_candidate_nodes_percentage: i64,
    /// The number of nodes below which there are not enough to choose from.
    pub min_candidate_nodes_absolute: i64,
}

impl Default for Args {
    /// Looks at every node that might do.
    fn default() -> Self {
        Self {
            min_candidate_nodes_percentage: 100,
            min_candidate_nodes_absolute: 0,
        }
    }
}

impl Args {
    fn candidates(&self, nodes: usize) -> usize {
        let set = |count: i64| usize::try_from(count).unwrap_or(0);
        (nodes * set(self.min_candidate_nodes_percentage) / 100)
            .max(set(self.min_candidate_nodes_absolute))
            .min(nodes)
    }
}

/// What matters of a PodDisruptionBudget when choosing victims.
#[derive(Debug, Clone)]
pub struct DisruptionBudget {
    pub namespace: Box<str>,
    pub selector: Selector,
    pub disruptions_allowed: i32,
    /// Pods whose eviction the budget has already accounted for.
    pub disrupted_pods: BTreeSet<Box<str>>,
}

/// A node on which evicting `victims` lets the pod in.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub node: Box<str>,
    /// Most important first.
    pub victims: Vec<Arc<PodInfo>>,
    pub budget_violations: usize,
}

#[derive(Debug, Clone)]
pub enum Outcome {
    /// The pod may not preempt, or should wait for an earlier preemption to finish.
    NotEligible(&'static str),
    /// Evicting pods does not help anywhere. The error says why, node by node.
    NoCandidate(FitError),
    /// An extender could not say whom to evict.
    Failed(String),
    Preempt(Candidate),
}

impl Outcome {
    /// The verdict as it is appended to the reason the pod is unschedulable.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::NotEligible(why) => format!("preemption: {why}"),
            Self::NoCandidate(error) => format!("preemption: {error}"),
            Self::Failed(why) => format!("preemption: {why}"),
            Self::Preempt(candidate) => format!(
                "preemption: found a potential placement for pod on node {}, preempting {} victims",
                candidate.node,
                candidate.victims.len()
            ),
        }
    }
}

fn start_time(pod: &PodInfo) -> Time {
    // A pod that has not started counts as the newest.
    pod.start_time.unwrap_or(Time::from_unix(i64::MAX))
}

// Higher priority, then longer running.
pub(crate) fn by_importance(a: &Arc<PodInfo>, b: &Arc<PodInfo>) -> std::cmp::Ordering {
    b.priority
        .cmp(&a.priority)
        .then_with(|| start_time(a).cmp(&start_time(b)))
}

/// Splits `pods`, in order, into those whose eviction would overdraw a budget and the rest.
fn split_by_budget(
    pods: Vec<Arc<PodInfo>>,
    budgets: &[DisruptionBudget],
) -> (Vec<Arc<PodInfo>>, Vec<Arc<PodInfo>>) {
    let mut allowed: Vec<i32> = budgets.iter().map(|b| b.disruptions_allowed).collect();
    let mut violating = Vec::new();
    let mut harmless = Vec::new();
    for pod in pods {
        let mut violates = false;
        for (budget, allowed) in budgets.iter().zip(&mut allowed) {
            if budget.namespace != pod.meta.namespace
                || !budget.selector.matches(&pod.meta.labels)
                || budget.disrupted_pods.contains(&pod.meta.name)
            {
                continue;
            }
            *allowed -= 1;
            if *allowed < 0 {
                violates = true;
                break;
            }
        }
        if violates {
            violating.push(pod);
        } else {
            harmless.push(pod);
        }
    }
    (violating, harmless)
}

/// The fewest, least important pods to evict from `node` so that the pod fits.
///
/// # Errors
/// When no eviction makes the pod fit there.
pub fn select_victims(
    cycle: &Cycle<'_>,
    node: &NodeInfo,
    budgets: &[DisruptionBudget],
) -> Result<(Vec<Arc<PodInfo>>, usize), Rejection> {
    let (victims, budget_violations) = dry_run(cycle, node, budgets)?;
    if victims.is_empty() {
        return Err(no_victims(cycle));
    }
    Ok((victims, budget_violations))
}

fn no_victims(cycle: &Cycle<'_>) -> Rejection {
    let why = if cycle.pod.resize.is_some() {
        NO_VICTIMS_RESIZE
    } else {
        NO_VICTIMS
    };
    Rejection::unresolvable(Plugin::NodeResourcesFit, why)
}

/// As [`select_victims`], but there are no victims if the pod fits with all the pods there.
fn dry_run(
    cycle: &Cycle<'_>,
    node: &NodeInfo,
    budgets: &[DisruptionBudget],
) -> Result<(Vec<Arc<PodInfo>>, usize), Rejection> {
    let priority = cycle.pod.info.priority;
    let mut potential: Vec<Arc<PodInfo>> = node
        .pods
        .iter()
        .filter(|p| p.priority < priority)
        .cloned()
        .collect();
    if potential.is_empty() {
        return Err(no_victims(cycle));
    }
    if cycle.pod.resize.is_some() {
        deferred_pod_scheduling::wants_only_room(cycle.pod, node)?;
    }
    let mut cycle = cycle.clone();
    let mut node = node.clone();
    for pod in &potential {
        node.remove_pod(&pod.meta.uid);
        cycle.remove_pod(pod, &node);
    }
    cycle.filter_with_nominated(&node)?;

    // Give back as many as still leave room, the most important and budget-protected first.
    potential.sort_by(by_importance);
    let (violating, harmless) = split_by_budget(potential, budgets);
    let mixed = !violating.is_empty() && !harmless.is_empty();
    let mut victims = Vec::new();
    let mut reprieve = |pod: Arc<PodInfo>| {
        cycle.add_pod(&pod, &node);
        node.add_pod(Arc::clone(&pod));
        let fits = cycle.filter_with_nominated(&node).is_ok();
        if !fits {
            node.remove_pod(&pod.meta.uid);
            cycle.remove_pod(&pod, &node);
            victims.push(pod);
        }
        fits
    };
    let mut budget_violations = 0;
    for pod in violating {
        if !reprieve(pod) {
            budget_violations += 1;
        }
    }
    for pod in harmless {
        reprieve(pod);
    }
    if mixed {
        victims.sort_by(by_importance);
    }
    Ok((victims, budget_violations))
}

/// The candidate that hurts least: fewest budget violations, then the lowest top priority
/// among victims, the lowest priority sum, the fewest victims, the most recently started
/// top victims, and finally the first.
#[must_use]
pub fn pick(mut candidates: Vec<Candidate>) -> Option<Candidate> {
    fn keep_best(candidates: &mut Vec<Candidate>, score: impl Fn(&Candidate) -> i128) {
        if let Some(best) = candidates.iter().map(&score).max() {
            candidates.retain(|c| score(c) == best);
        }
    }
    let top_priority = |c: &Candidate| c.victims.first().map_or(i32::MIN, |v| v.priority);
    keep_best(&mut candidates, |c| -(c.budget_violations as i128));
    keep_best(&mut candidates, |c| -i128::from(top_priority(c)));
    keep_best(&mut candidates, |c| {
        -c.victims
            .iter()
            .map(|v| i128::from(v.priority) + i128::from(i32::MAX) + 1)
            .sum::<i128>()
    });
    keep_best(&mut candidates, |c| -(c.victims.len() as i128));
    keep_best(&mut candidates, |c| {
        let top = top_priority(c);
        c.victims
            .iter()
            .filter(|v| v.priority == top)
            .map(|v| i128::from(start_time(v).unix()))
            .min()
            .unwrap_or(i128::MIN)
    });
    candidates.into_iter().next()
}

/// Looks for a node where evicting lower-priority pods would let the pod in, given why it
/// fits nowhere as things are. `cycle` is the filter state of the failed attempt; a pod that
/// was turned down before any node was looked at has none, and nothing to gain.
#[must_use]
pub fn preempt(
    pod: &Pod,
    snapshot: &Snapshot,
    cycle: Option<&Cycle<'_>>,
    fit: &FitError,
    budgets: &[DisruptionBudget],
) -> Outcome {
    match candidates(pod, snapshot, cycle, fit, budgets, false) {
        Ok(candidates) => {
            pick(candidates).map_or(Outcome::NotEligible(NO_CANDIDATE_NODE), Outcome::Preempt)
        }
        Err(outcome) => outcome,
    }
}

/// The nodes that [`preempt`] picks from; there is at least one. With `without_victims`
/// also those where the pod fits as things are, for an extender to name victims there.
pub(crate) fn candidates(
    pod: &Pod,
    snapshot: &Snapshot,
    cycle: Option<&Cycle<'_>>,
    fit: &FitError,
    budgets: &[DisruptionBudget],
    without_victims: bool,
) -> Result<Vec<Candidate>, Outcome> {
    if pod.preemption_never {
        return Err(Outcome::NotEligible(NOT_ELIGIBLE_NEVER));
    }
    let rejection_of = |node: &str| {
        fit.rejections
            .get(node)
            .or(fit.absent.as_ref())
            .or(fit.pre_filter.as_ref())
    };
    let resize = pod.resize.is_some();
    let target = if resize {
        &pod.node_name
    } else {
        &pod.nominated_node_name
    };
    if !target.is_empty()
        && (resize || !rejection_of(target).is_some_and(|r| r.unresolvable))
        && let Some(node) = snapshot.node(target)
        && node
            .pods
            .iter()
            .any(|p| p.priority < pod.info.priority && p.preempted)
    {
        return Err(Outcome::NotEligible(if resize {
            NOT_ELIGIBLE_TERMINATING_RESIZE
        } else {
            NOT_ELIGIBLE_TERMINATING
        }));
    }

    let mut error = FitError {
        nodes: fit.nodes,
        absent: Some(Rejection::unresolvable(
            Plugin::NodeResourcesFit,
            if resize {
                NOT_HELPFUL_RESIZE
            } else {
                NOT_HELPFUL
            },
        )),
        ..FitError::default()
    };
    let mut candidates = Vec::new();
    if let Some(cycle) = cycle {
        let mut nodes: Vec<&Arc<NodeInfo>> = snapshot
            .nodes
            .iter()
            .filter(|node| {
                let rejection = fit.rejections.get(node.name());
                rejection.is_some_and(|rejection| !rejection.unresolvable)
            })
            .collect();
        let enough = snapshot.profile.args.preemption.candidates(nodes.len());
        if !nodes.is_empty() {
            let start = snapshot.start % nodes.len();
            nodes.rotate_left(start);
        }
        let mut harmless = false;
        for node in nodes {
            let found = if without_victims {
                dry_run(cycle, node, budgets)
            } else {
                select_victims(cycle, node, budgets)
            };
            match found {
                Ok((victims, budget_violations)) => {
                    harmless |= budget_violations == 0;
                    candidates.push(Candidate {
                        node: node.name().into(),
                        victims,
                        budget_violations,
                    });
                    if harmless && candidates.len() >= enough {
                        break;
                    }
                }
                Err(rejection) => {
                    error.rejections.insert(node.name().into(), rejection);
                }
            }
        }
    }
    if candidates.is_empty() {
        return Err(Outcome::NoCandidate(error));
    }
    Ok(candidates)
}
