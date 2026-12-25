use std::collections::BTreeSet;

use super::{Plugin, Rejection, normalize};
use crate::model::{NodeAffinity, NodeInfo, NodeOperator, Pod};

pub const REASON: &str = "node(s) didn't match Pod's node affinity/selector";
pub const REASON_ENFORCED: &str = "node(s) didn't match scheduler-enforced node affinity";
pub const REASON_CONFLICT: &str = "pod affinity terms conflict";

/// The only nodes the required terms can match, when every term names its nodes through
/// `metadata.name`. `None` when any node might match.
///
/// # Errors
/// When the terms name no node at all.
pub fn candidate_nodes(pod: &Pod) -> Result<Option<BTreeSet<Box<str>>>, Rejection> {
    let Some(terms) = pod
        .node_affinity
        .required
        .as_ref()
        .filter(|t| !t.is_empty())
    else {
        return Ok(None);
    };
    let mut names = BTreeSet::new();
    for term in terms {
        let mut term_names: Option<BTreeSet<Box<str>>> = None;
        for field in term
            .fields
            .iter()
            .filter(|f| f.operator == NodeOperator::In)
        {
            let values: BTreeSet<Box<str>> = field.values.iter().cloned().collect();
            term_names = Some(match term_names {
                Some(known) => known.intersection(&values).cloned().collect(),
                None => values,
            });
        }
        match term_names {
            // A term without a node name can match anywhere, and terms are alternatives.
            None => return Ok(None),
            Some(term_names) => names.extend(term_names),
        }
    }
    if names.is_empty() {
        Err(Rejection::unresolvable(
            Plugin::NodeAffinity,
            REASON_CONFLICT,
        ))
    } else {
        Ok(Some(names))
    }
}

/// Holds the node against what the profile demands of every node.
pub fn filter_added(added: &NodeAffinity, node: &NodeInfo) -> Result<(), Rejection> {
    if added.required_matches(node) {
        Ok(())
    } else {
        Err(Rejection::unresolvable(
            Plugin::NodeAffinity,
            REASON_ENFORCED,
        ))
    }
}

pub fn filter(pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
    if pod.node_affinity.required_matches(node) {
        Ok(())
    } else {
        Err(Rejection::unresolvable(Plugin::NodeAffinity, REASON))
    }
}

/// The summed weight of the preferred terms the node matches.
#[must_use]
pub fn score(pod: &Pod, node: &NodeInfo) -> i64 {
    preference(&pod.node_affinity, node)
}

/// As [`score`], for terms that need not be a pod's own.
#[must_use]
pub fn preference(affinity: &NodeAffinity, node: &NodeInfo) -> i64 {
    affinity
        .preferred
        .iter()
        .filter(|(weight, term)| *weight != 0 && term.matches(node))
        .map(|(weight, _)| i64::from(*weight))
        .sum()
}

pub fn normalize_scores(scores: &mut [i64]) {
    normalize(scores, false);
}
