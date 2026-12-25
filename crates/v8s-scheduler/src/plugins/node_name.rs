use super::{Plugin, Rejection};
use crate::model::{NodeInfo, Pod};

pub const REASON: &str = "node(s) didn't match the requested node name";

pub fn filter(pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
    if pod.node_name.is_empty() || &*pod.node_name == node.name() {
        Ok(())
    } else {
        Err(Rejection::unresolvable(Plugin::NodeName, REASON))
    }
}
