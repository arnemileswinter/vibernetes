//! Whether a node that has put off a resize of one of its pods may make room for it by
//! evicting others.

use super::{Plugin, Rejection, node_affinity, node_declared_features, taint_toleration};
use crate::model::{NodeInfo, Pod};

pub const REASON_OTHER_NODE: &str = "pod assigned to different node";
pub const REASON_FORBIDDEN: &str = "node had resize preemption disabled";

pub fn filter(pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
    let reject = |reason| {
        Err(Rejection::unresolvable(
            Plugin::DeferredPodScheduling,
            reason,
        ))
    };
    if *pod.node_name != *node.name() {
        reject(REASON_OTHER_NODE)
    } else if node.forbids_resize_preemption {
        reject(REASON_FORBIDDEN)
    } else {
        Ok(())
    }
}

/// Whether room is all that the node still wants for the resize. It holds the pod against
/// what it holds a new one against, except that it goes by the taints that evict.
///
/// # Errors
/// What keeps the node from resizing the pod however much room there is.
pub(crate) fn wants_only_room(pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
    node_affinity::filter(pod, node)?;
    node_declared_features::filter(pod, node)?;
    let mut evicting = node.taints.iter().filter(|t| t.effect == "NoExecute");
    if evicting.any(|taint| !taint_toleration::tolerates(&pod.tolerations, taint)) {
        return Err(Rejection::unresolvable(
            Plugin::TaintToleration,
            taint_toleration::REASON,
        ));
    }
    Ok(())
}
