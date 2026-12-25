//! Whether a node that has put off a resize of one of its pods may make room for it by
//! evicting others.

use super::{Plugin, Rejection};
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
