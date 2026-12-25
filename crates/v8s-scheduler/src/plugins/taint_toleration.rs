use super::{Plugin, Rejection, normalize};
use crate::model::{NodeInfo, Pod};
use crate::view::{Taint, Toleration};

pub const REASON: &str = "node(s) had untolerated taint(s)";

fn toleration_matches(toleration: &Toleration, taint: &Taint) -> bool {
    if !toleration.effect.is_empty() && toleration.effect != taint.effect {
        return false;
    }
    if !toleration.key.is_empty() && toleration.key != taint.key {
        return false;
    }
    match toleration.operator.as_str() {
        "" | "Equal" => toleration.value == taint.value,
        "Exists" => true,
        _ => false,
    }
}

#[must_use]
pub fn tolerates(tolerations: &[Toleration], taint: &Taint) -> bool {
    tolerations.iter().any(|t| toleration_matches(t, taint))
}

/// The first taint that keeps pods off a node and that the tolerations do not cover.
#[must_use]
pub fn untolerated_taint<'a>(taints: &'a [Taint], tolerations: &[Toleration]) -> Option<&'a Taint> {
    taints
        .iter()
        .filter(|t| t.effect == "NoSchedule" || t.effect == "NoExecute")
        .find(|taint| !tolerates(tolerations, taint))
}

pub fn filter(pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
    match untolerated_taint(&node.taints, &pod.tolerations) {
        None => Ok(()),
        Some(_) => Err(Rejection::unresolvable(Plugin::TaintToleration, REASON)),
    }
}

/// The number of `PreferNoSchedule` taints the pod does not tolerate.
#[must_use]
pub fn score(pod: &Pod, node: &NodeInfo) -> i64 {
    let tolerations: Vec<Toleration> = pod
        .tolerations
        .iter()
        .filter(|t| t.effect.is_empty() || t.effect == "PreferNoSchedule")
        .cloned()
        .collect();
    let intolerable = node
        .taints
        .iter()
        .filter(|t| t.effect == "PreferNoSchedule" && !tolerates(&tolerations, t))
        .count();
    i64::try_from(intolerable).unwrap_or(i64::MAX)
}

pub fn normalize_scores(scores: &mut [i64]) {
    normalize(scores, true);
}
