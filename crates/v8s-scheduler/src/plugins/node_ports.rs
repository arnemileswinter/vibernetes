use super::{Plugin, Rejection};
use crate::model::{NodeInfo, Pod};

pub const REASON: &str = "node(s) didn't have free ports for the requested pod ports";

pub fn filter(pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
    let wanted = &pod.info.host_ports;
    if wanted.is_empty() {
        return Ok(());
    }
    if node
        .used_ports()
        .any(|used| wanted.iter().any(|want| want.conflicts_with(used)))
    {
        Err(Rejection::unschedulable(Plugin::NodePorts, REASON))
    } else {
        Ok(())
    }
}
