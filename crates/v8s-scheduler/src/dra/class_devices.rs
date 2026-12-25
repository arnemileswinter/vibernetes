//! How many devices of a class there are on each node, and how many of them are taken.

use std::sync::Arc;
use std::time::Instant;

use super::allocator::FILTER_TIMEOUT;
use super::slice::{Device, Slice};
use super::{AllocatedState, Class, DeviceId, Selectors};
use crate::model::NodeInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    OfAnotherClass,
    Free,
    Allocated,
    /// A selector of the class cannot judge the device.
    Unknown,
}

#[derive(Debug)]
pub(crate) struct ClassDevices {
    /// Each slice with the standing of its devices, in their order.
    slices: Vec<(Arc<Slice>, Vec<Standing>)>,
}

impl ClassDevices {
    pub(crate) fn new(
        class: &Class,
        slices: &[Arc<Slice>],
        allocated: &AllocatedState,
        selectors: &Selectors,
    ) -> Self {
        let deadline = Instant::now() + FILTER_TIMEOUT;
        let standing = |slice: &Slice, device: &Device| match selected(
            class, slice, device, selectors, deadline,
        ) {
            None => Standing::Unknown,
            Some(false) => Standing::OfAnotherClass,
            Some(true) => {
                let id = DeviceId {
                    driver: Arc::clone(&slice.driver),
                    pool: Arc::clone(&slice.pool),
                    device: Arc::clone(&device.name),
                };
                if allocated.is_allocated(&id) {
                    Standing::Allocated
                } else {
                    Standing::Free
                }
            }
        };
        let slices = slices.iter().map(|slice| {
            let devices = slice.devices.iter();
            let standings = devices.map(|device| standing(slice, device)).collect();
            (Arc::clone(slice), standings)
        });
        Self {
            slices: slices.collect(),
        }
    }

    /// The devices of the class on the node and how many of them are allocated; `None`
    /// when one of the node's devices cannot be judged.
    pub(crate) fn on(&self, node: &NodeInfo) -> Option<(i64, i64)> {
        let (mut all, mut taken) = (0, 0);
        for (slice, standings) in &self.slices {
            let each_says = slice.per_device_node_selection == Some(true);
            if !each_says && !slice.node.matches(node) {
                continue;
            }
            for (device, standing) in slice.devices.iter().zip(standings) {
                if *standing == Standing::OfAnotherClass
                    || each_says && !device.extra().node.matches(node)
                {
                    continue;
                }
                match standing {
                    Standing::Unknown => return None,
                    Standing::Allocated => taken += 1,
                    _ => {}
                }
                all += 1;
            }
        }
        Some((all, taken))
    }
}

// `None` when a selector fails.
fn selected(
    class: &Class,
    slice: &Slice,
    device: &Device,
    selectors: &Selectors,
    deadline: Instant,
) -> Option<bool> {
    for selector in class.selectors.iter().filter_map(|s| s.cel.as_ref()) {
        let program = selectors.get(&selector.expression);
        let program = (*program).as_ref().ok()?;
        if !device.cel(&slice.driver).matches(program, deadline).ok()? {
            return Some(false);
        }
    }
    Some(true)
}
