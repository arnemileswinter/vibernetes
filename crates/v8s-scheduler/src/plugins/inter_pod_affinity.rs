//! Pod affinity and anti-affinity: where a pod may or should go relative to other pods.
//!
//! Matches are counted per topology domain, a `(label key, label value)` pair of the node a
//! matching pod is on; a node is in every domain its labels name.

use std::collections::BTreeMap;

use v8s_api::meta::{ObjectMeta, StringMap};

use super::{MAX_NODE_SCORE, Plugin, Rejection};
use crate::model::{AffinityTerm, NodeInfo, PodInfo, Snapshot};

pub const REASON_AFFINITY: &str = "node(s) didn't match pod affinity rules";
pub const REASON_ANTI_AFFINITY: &str = "node(s) didn't match pod anti-affinity rules";
pub const REASON_EXISTING_ANTI_AFFINITY: &str =
    "node(s) didn't satisfy existing pods anti-affinity rules";

/// What a profile sets for the preferences.
#[derive(Debug, Clone)]
pub struct Args {
    /// How much an existing pod's required affinity to the incoming pod counts.
    pub hard_pod_affinity_weight: i64,
    /// Whether a pod without preferences of its own is placed regardless of those that
    /// existing pods have about it.
    pub ignore_preferred_terms_of_existing_pods: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            hard_pod_affinity_weight: 1,
            ignore_preferred_terms_of_existing_pods: false,
        }
    }
}

type Counts = BTreeMap<(Box<str>, Box<str>), i64>;

fn bump(counts: &mut Counts, node: &NodeInfo, topology_key: &str, by: i64) {
    let Some(value) = node.labels().get(topology_key) else {
        return;
    };
    let domain = (topology_key.into(), value.into());
    let count = counts.entry(domain).or_default();
    *count += by;
    if *count <= 0 {
        let domain = (topology_key.into(), value.into());
        counts.remove(&domain);
    }
}

fn count_at(counts: &Counts, node: &NodeInfo, topology_key: &str) -> Option<i64> {
    let value = node.labels().get(topology_key)?;
    Some(
        counts
            .get(&(topology_key.into(), value.into()))
            .copied()
            .unwrap_or(0),
    )
}

fn matches_all(terms: &[AffinityTerm], pod: &ObjectMeta, namespace_labels: &StringMap) -> bool {
    !terms.is_empty() && terms.iter().all(|t| t.matches(pod, namespace_labels))
}

/// The matches that decide the required terms, for one incoming pod.
#[derive(Debug, Clone, Default)]
pub struct State {
    /// Domains where an existing pod's anti-affinity excludes the incoming pod.
    existing_anti_affinity: Counts,
    /// Domains holding a pod that matches all of the incoming pod's affinity terms.
    affinity: Counts,
    /// Domains holding a pod that one of the incoming pod's anti-affinity terms matches.
    anti_affinity: Counts,
}

impl State {
    #[must_use]
    pub fn new(pod: &PodInfo, snapshot: &Snapshot) -> Self {
        let mut state = Self::default();
        for node in &snapshot.nodes {
            for existing in &node.pods {
                state.update(pod, existing, node, snapshot, 1);
            }
        }
        state
    }

    /// Accounts for `existing` appearing on (`by` = 1) or leaving (`by` = -1) `node`.
    pub fn update(
        &mut self,
        pod: &PodInfo,
        existing: &PodInfo,
        node: &NodeInfo,
        snapshot: &Snapshot,
        by: i64,
    ) {
        let own_namespace = snapshot.namespace_labels(&pod.meta.namespace);
        for term in existing.required_anti_affinity() {
            if term.matches(&pod.meta, own_namespace) {
                bump(
                    &mut self.existing_anti_affinity,
                    node,
                    &term.topology_key,
                    by,
                );
            }
        }
        let Some(affinity) = &pod.affinity else {
            return;
        };
        let existing_namespace = snapshot.namespace_labels(&existing.meta.namespace);
        if matches_all(
            &affinity.required_affinity,
            &existing.meta,
            existing_namespace,
        ) {
            for term in &affinity.required_affinity {
                bump(&mut self.affinity, node, &term.topology_key, by);
            }
        }
        for term in &affinity.required_anti_affinity {
            if term.matches(&existing.meta, existing_namespace) {
                bump(&mut self.anti_affinity, node, &term.topology_key, by);
            }
        }
    }

    pub fn filter(
        &self,
        pod: &PodInfo,
        node: &NodeInfo,
        snapshot: &Snapshot,
    ) -> Result<(), Rejection> {
        let (affinity, anti_affinity) = pod.affinity.as_ref().map_or((&[][..], &[][..]), |a| {
            (&a.required_affinity[..], &a.required_anti_affinity[..])
        });
        if !self.affinity_satisfied(pod, affinity, node, snapshot) {
            return Err(Rejection::unresolvable(
                Plugin::InterPodAffinity,
                REASON_AFFINITY,
            ));
        }
        if anti_affinity
            .iter()
            .any(|t| count_at(&self.anti_affinity, node, &t.topology_key).is_some_and(|c| c > 0))
        {
            return Err(Rejection::unschedulable(
                Plugin::InterPodAffinity,
                REASON_ANTI_AFFINITY,
            ));
        }
        if !self.existing_anti_affinity.is_empty()
            && node.labels().iter().any(|(key, value)| {
                self.existing_anti_affinity
                    .get(&(key.into(), value.into()))
                    .is_some_and(|c| *c > 0)
            })
        {
            return Err(Rejection::unschedulable(
                Plugin::InterPodAffinity,
                REASON_EXISTING_ANTI_AFFINITY,
            ));
        }
        Ok(())
    }

    fn affinity_satisfied(
        &self,
        pod: &PodInfo,
        terms: &[AffinityTerm],
        node: &NodeInfo,
        snapshot: &Snapshot,
    ) -> bool {
        let mut pods_exist = true;
        for term in terms {
            match count_at(&self.affinity, node, &term.topology_key) {
                None => return false,
                Some(count) if count <= 0 => pods_exist = false,
                Some(_) => {}
            }
        }
        // The first pod of a group that wants to be with itself has nobody to join yet.
        pods_exist
            || (self.affinity.is_empty()
                && matches_all(
                    terms,
                    &pod.meta,
                    snapshot.namespace_labels(&pod.meta.namespace),
                ))
    }
}

/// Preferences for or against topology domains, for one incoming pod.
#[derive(Debug, Clone, Default)]
pub struct ScoreState {
    topology: Counts,
}

impl ScoreState {
    /// `None` when neither the pod nor any existing pod has a preference.
    #[must_use]
    pub fn new(pod: &PodInfo, snapshot: &Snapshot) -> Option<Self> {
        let args = &snapshot.profile.args.inter_pod_affinity;
        let own = pod.affinity.as_deref();
        let has_preferences = own.is_some_and(|a| {
            !a.preferred_affinity.is_empty() || !a.preferred_anti_affinity.is_empty()
        });
        if args.ignore_preferred_terms_of_existing_pods && !has_preferences {
            return None;
        }
        let own_namespace = snapshot.namespace_labels(&pod.meta.namespace);
        let mut topology = Counts::new();
        let mut any = has_preferences;
        for node in &snapshot.nodes {
            if node.labels().is_empty() {
                continue;
            }
            for existing in &node.pods {
                if let Some(own) = own {
                    let existing_namespace = snapshot.namespace_labels(&existing.meta.namespace);
                    for (terms, sign) in [
                        (&own.preferred_affinity, 1),
                        (&own.preferred_anti_affinity, -1),
                    ] {
                        for (weight, term) in terms {
                            if term.matches(&existing.meta, existing_namespace) {
                                bump_score(&mut topology, node, term, i64::from(*weight) * sign);
                            }
                        }
                    }
                }
                let Some(theirs) = existing.affinity.as_deref() else {
                    continue;
                };
                any = true;
                for term in &theirs.required_affinity {
                    if term.matches(&pod.meta, own_namespace) {
                        bump_score(&mut topology, node, term, args.hard_pod_affinity_weight);
                    }
                }
                for (terms, sign) in [
                    (&theirs.preferred_affinity, 1),
                    (&theirs.preferred_anti_affinity, -1),
                ] {
                    for (weight, term) in terms {
                        if term.matches(&pod.meta, own_namespace) {
                            bump_score(&mut topology, node, term, i64::from(*weight) * sign);
                        }
                    }
                }
            }
        }
        any.then_some(Self { topology })
    }

    #[must_use]
    pub fn score(&self, node: &NodeInfo) -> i64 {
        self.topology
            .iter()
            .filter(|((key, value), _)| node.labels().get(key) == Some(&**value))
            .map(|(_, score)| *score)
            .sum()
    }

    pub fn normalize_scores(&self, scores: &mut [i64]) {
        if self.topology.is_empty() {
            return;
        }
        let min = scores.iter().copied().min().unwrap_or(0);
        let max = scores.iter().copied().max().unwrap_or(0);
        let spread = max - min;
        for score in scores {
            *score = if spread > 0 {
                #[expect(
                    clippy::cast_precision_loss,
                    clippy::cast_possible_truncation,
                    reason = "a ratio of at most one, scaled to the score range"
                )]
                let scaled =
                    (MAX_NODE_SCORE as f64 * ((*score - min) as f64 / spread as f64)) as i64;
                scaled
            } else {
                0
            };
        }
    }
}

// Unlike the filter counts, a score may be zero or negative and still be a preference.
fn bump_score(topology: &mut Counts, node: &NodeInfo, term: &AffinityTerm, by: i64) {
    if let Some(value) = node.labels().get(&term.topology_key) {
        *topology
            .entry((term.topology_key.clone(), value.into()))
            .or_default() += by;
    }
}
