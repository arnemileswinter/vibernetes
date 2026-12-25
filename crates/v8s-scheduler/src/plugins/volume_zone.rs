//! Volume zone: a pod goes only to nodes in the zone and region its bound volumes are
//! labelled with.

use std::collections::BTreeSet;

use super::{Plugin, Rejection};
use crate::model::{NodeInfo, PodInfo};
use crate::volumes::Volumes;

pub const CONFLICT: &str = "node(s) had no available volume zone";

const BETA_ZONE: &str = "failure-domain.beta.kubernetes.io/zone";
const BETA_REGION: &str = "failure-domain.beta.kubernetes.io/region";
const ZONE: &str = "topology.kubernetes.io/zone";
const REGION: &str = "topology.kubernetes.io/region";
const TOPOLOGY_LABELS: [&str; 4] = [BETA_ZONE, BETA_REGION, ZONE, REGION];

/// A topology label of a volume and the values a node may have for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topology {
    key: &'static str,
    values: BTreeSet<Box<str>>,
}

fn unresolvable(reason: impl Into<String>) -> Rejection {
    Rejection::unresolvable(Plugin::VolumeZone, reason.into())
}

/// The values of a zone label: several zones are joined by `__`.
fn zones(value: &str) -> Option<BTreeSet<Box<str>>> {
    value
        .split("__")
        .map(|zone| Some(zone.trim()).filter(|z| !z.is_empty()).map(Into::into))
        .collect()
}

/// The topology of the volumes bound to the pod's claims.
///
/// # Errors
/// When a claim or its volume cannot be found, or a claim neither is bound nor waits for
/// its first consumer.
pub fn pre_filter(pod: &PodInfo, volumes: &Volumes) -> Result<Vec<Topology>, Rejection> {
    let mut topologies = Vec::new();
    for wanted in pod.claims.iter().filter(|claim| !claim.ephemeral) {
        let name = &*wanted.name;
        if name.is_empty() {
            return Err(unresolvable("PersistentVolumeClaim had no name"));
        }
        let Some(claim) = volumes.claim(&pod.meta.namespace, name) else {
            return Err(unresolvable(format!(
                "persistentvolumeclaim {name:?} not found"
            )));
        };
        if claim.volume_name.is_empty() {
            if claim.class.is_empty() {
                return Err(unresolvable(
                    "PersistentVolumeClaim had no pv name and storageClass name",
                ));
            }
            let Some(class) = volumes.class(&claim.class) else {
                return Err(unresolvable(format!(
                    "storageclass.storage.k8s.io {:?} not found",
                    claim.class
                )));
            };
            match class.wait_for_first_consumer {
                None => {
                    return Err(unresolvable(format!(
                        "VolumeBindingMode not set for StorageClass {:?}",
                        claim.class
                    )));
                }
                Some(true) => continue,
                Some(false) => return Err(unresolvable("PersistentVolume had no name")),
            }
        }
        let Some(volume) = volumes.volume(&claim.volume_name) else {
            return Err(unresolvable(format!(
                "persistentvolume {:?} not found",
                claim.volume_name
            )));
        };
        for key in TOPOLOGY_LABELS {
            if let Some(values) = volume.meta.labels.get(key).and_then(zones) {
                topologies.push(Topology { key, values });
            }
        }
    }
    Ok(topologies)
}

/// # Errors
/// When the node has topology labels and they differ from those of a volume.
pub fn filter(topologies: &[Topology], node: &NodeInfo) -> Result<(), Rejection> {
    let labels = node.labels();
    if !TOPOLOGY_LABELS.iter().any(|key| labels.contains_key(key)) {
        return Ok(());
    }
    for topology in topologies {
        let stable = match topology.key {
            BETA_ZONE => ZONE,
            BETA_REGION => REGION,
            key => key,
        };
        let value = labels.get(topology.key).or_else(|| labels.get(stable));
        if !value.is_some_and(|value| topology.values.contains(value)) {
            return Err(unresolvable(CONFLICT));
        }
    }
    Ok(())
}
