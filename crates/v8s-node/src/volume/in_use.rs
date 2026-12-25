//! The attachable volumes this node uses or is about to use, as the node status reports
//! them. The attach/detach controller does not detach a volume named here, so a volume is
//! listed before anything is mounted from it and stays listed until its last mount is gone.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use tokio::sync::Notify;

#[derive(Default)]
pub(crate) struct VolumesInUse {
    /// The pods that use each volume, by the volume's unique name.
    pods_by_volume: Mutex<BTreeMap<String, BTreeSet<String>>>,
    changed: Notify,
}

impl VolumesInUse {
    pub(crate) fn claim(&self, volume: &str, pod_uid: &str) {
        let added = {
            let mut volumes = self
                .pods_by_volume
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let new = !volumes.contains_key(volume);
            volumes
                .entry(volume.to_owned())
                .or_default()
                .insert(pod_uid.to_owned());
            new
        };
        if added {
            self.changed.notify_one();
        }
    }

    /// Forgets the pod. Volumes no other pod uses are not in use any more.
    pub(crate) fn release_pod(&self, pod_uid: &str) {
        let removed = {
            let mut volumes = self
                .pods_by_volume
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let before = volumes.len();
            volumes.retain(|_, pods| {
                pods.remove(pod_uid);
                !pods.is_empty()
            });
            volumes.len() != before
        };
        if removed {
            self.changed.notify_one();
        }
    }

    /// Unique names of the volumes in use, sorted.
    pub(crate) fn names(&self) -> Vec<String> {
        self.pods_by_volume
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Resolves when the set of volumes has changed since the last call.
    pub(crate) async fn changed(&self) {
        self.changed.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_volume_is_in_use_until_its_last_pod_is_released() {
        let in_use = VolumesInUse::default();
        in_use.claim("kubernetes.io/csi/d^b", "pod-1");
        in_use.claim("kubernetes.io/csi/d^a", "pod-1");
        in_use.claim("kubernetes.io/csi/d^a", "pod-2");
        assert_eq!(
            in_use.names(),
            ["kubernetes.io/csi/d^a", "kubernetes.io/csi/d^b"]
        );
        in_use.release_pod("pod-1");
        assert_eq!(in_use.names(), ["kubernetes.io/csi/d^a"]);
        in_use.release_pod("pod-2");
        assert!(in_use.names().is_empty());
    }
}
