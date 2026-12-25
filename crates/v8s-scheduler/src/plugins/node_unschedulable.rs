use super::taint_toleration::tolerates;
use super::{Plugin, Rejection};
use crate::model::{NodeInfo, Pod};
use crate::view::Taint;

pub const REASON: &str = "node(s) were unschedulable";

pub fn filter(pod: &Pod, node: &NodeInfo) -> Result<(), Rejection> {
    if !node.unschedulable {
        return Ok(());
    }
    let cordon = Taint {
        key: "node.kubernetes.io/unschedulable".to_owned(),
        value: String::new(),
        effect: "NoSchedule".to_owned(),
    };
    if tolerates(&pod.tolerations, &cordon) {
        Ok(())
    } else {
        Err(Rejection::unresolvable(Plugin::NodeUnschedulable, REASON))
    }
}
