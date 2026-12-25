//! Volume restrictions: a claim for one pod only is not shared, and two pods of a node do
//! not write to the same disk.

use std::collections::BTreeSet;

use super::{Plugin, Rejection};
use crate::model::{NodeInfo, PodInfo, Snapshot};
use crate::volumes::AccessModes;

pub const DISK_CONFLICT: &str = "node(s) had no available disk";
pub const READ_WRITE_ONCE_POD_CONFLICT: &str = "node(s) unavailable due to PersistentVolumeClaim with ReadWriteOncePod access mode already in-use by another pod";

/// How many uses by other pods stand in the way of the pod's exclusive claims.
#[derive(Debug, Clone, Default)]
pub struct State {
    exclusive: BTreeSet<Box<str>>,
    conflicts: i64,
}

fn uses(pod: &PodInfo, exclusive: &BTreeSet<Box<str>>) -> i64 {
    let uses = pod
        .claims
        .iter()
        .filter(|claim| !claim.ephemeral && exclusive.contains(&claim.name))
        .count();
    i64::try_from(uses).unwrap_or(i64::MAX)
}

impl State {
    /// # Errors
    /// When a claim of the pod does not exist.
    pub fn new(pod: &PodInfo, snapshot: &Snapshot) -> Result<Self, Rejection> {
        let namespace = &pod.meta.namespace;
        let mut exclusive = BTreeSet::new();
        for wanted in pod.claims.iter().filter(|claim| !claim.ephemeral) {
            let Some(claim) = snapshot.volumes.claim(namespace, &wanted.name) else {
                return Err(Rejection::unresolvable(
                    Plugin::VolumeRestrictions,
                    format!("persistentvolumeclaim {:?} not found", wanted.name),
                ));
            };
            if claim
                .access_modes
                .contains(AccessModes::READ_WRITE_ONCE_POD)
            {
                exclusive.insert(wanted.name.clone());
            }
        }
        let conflicts = if exclusive.is_empty() {
            0
        } else {
            let used: BTreeSet<&str> = snapshot
                .nodes
                .iter()
                .flat_map(|node| &node.pods)
                .filter(|other| other.meta.namespace == *namespace)
                .flat_map(|other| &*other.claims)
                .filter(|claim| !claim.ephemeral && exclusive.contains(&claim.name))
                .map(|claim| &*claim.name)
                .collect();
            i64::try_from(used.len()).unwrap_or(i64::MAX)
        };
        Ok(Self {
            exclusive,
            conflicts,
        })
    }

    /// Counts `existing` in (`sign` 1) or out (`sign` -1).
    pub fn update(&mut self, pod: &PodInfo, existing: &PodInfo, sign: i64) {
        if existing.meta.namespace == pod.meta.namespace {
            self.conflicts += sign * uses(existing, &self.exclusive);
        }
    }

    /// # Errors
    /// When a pod of the node holds a disk the pod needs, or any pod an exclusive claim.
    pub fn filter(&self, pod: &PodInfo, node: &NodeInfo) -> Result<(), Rejection> {
        let conflict = pod.disks.iter().any(|disk| {
            node.pods
                .iter()
                .flat_map(|existing| &*existing.disks)
                .any(|existing| disk.conflicts_with(existing))
        });
        if conflict {
            return Err(Rejection::unschedulable(
                Plugin::VolumeRestrictions,
                DISK_CONFLICT,
            ));
        }
        if self.conflicts > 0 {
            return Err(Rejection::unschedulable(
                Plugin::VolumeRestrictions,
                READ_WRITE_ONCE_POD_CONFLICT,
            ));
        }
        Ok(())
    }
}
