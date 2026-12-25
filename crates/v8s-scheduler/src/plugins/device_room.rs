//! Room as devices make it: what a pod's devices take of a node counts as asked for, and
//! devices that stand in for a resource the node does not have count as the node's.

use std::borrow::Cow;

use super::dynamic_resources::State;
use crate::dra::Class;
use crate::dra::class_devices::ClassDevices;
use crate::model::{NodeInfo, Pod, Snapshot};
use crate::resources::PodRequests;

pub(crate) struct DeviceRoom<'a> {
    asked: &'a PodRequests,
    /// What the pod's claims take of nodes, where the profile looks for it.
    claims: Option<&'a State>,
    /// By the resource that the devices stand in for.
    classes: Vec<(&'a str, ClassDevices)>,
}

impl<'a> DeviceRoom<'a> {
    /// `names` are the resources that count.
    pub(crate) fn new(
        pod: &'a Pod,
        snapshot: &Snapshot,
        claims: Option<&'a State>,
        names: impl Iterator<Item = &'a str>,
    ) -> Self {
        let asked = &pod.info.requests;
        let devices = &snapshot.devices;
        let named: Vec<_> = names
            .filter(|name| asked.requests.scalar(name) != 0)
            .filter_map(|name| Some((name, devices.device_class(name)?)))
            .collect();
        let classes = if named.is_empty() {
            Vec::new()
        } else {
            let (slices, allocated) = (devices.slices(), devices.allocated());
            let count =
                |class: &Class| ClassDevices::new(class, &slices, &allocated, devices.selectors());
            named
                .into_iter()
                .map(|(name, class)| (name, count(class)))
                .collect()
        };
        Self {
            asked,
            claims,
            classes,
        }
    }

    /// What the pod asks of the node.
    pub(crate) fn asked(&self, node: &NodeInfo) -> Cow<'a, PodRequests> {
        match self.claims.and_then(|claims| claims.demand(node)) {
            Some(demand) => Cow::Owned(self.asked.with(demand)),
            None => Cow::Borrowed(self.asked),
        }
    }

    /// The node with the devices that stand in for resources it does not have.
    pub(crate) fn node<'n>(&self, node: &'n NodeInfo) -> Cow<'n, NodeInfo> {
        let mut node = Cow::Borrowed(node);
        for (name, devices) in &self.classes {
            if node.allocatable.scalar(name) != 0 {
                continue;
            }
            if let Some((all, taken)) = devices.on(&node).filter(|(all, _)| *all > 0) {
                let node = node.to_mut();
                node.allocatable.scalar.insert((*name).into(), all);
                node.requested.scalar.insert((*name).into(), taken);
            }
        }
        node
    }
}
