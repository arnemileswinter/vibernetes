//! Node volume limits: a node takes no more volumes of a CSI driver than the driver says
//! it can attach there.

use std::collections::BTreeMap;

use super::{Plugin, Rejection};
use crate::model::{NodeInfo, PodInfo};
use crate::plugins::volume_binding::owned_by;
use crate::volumes::Volumes;

pub const MAX_VOLUME_COUNT_EXCEEDED: &str = "node(s) exceed max volume count";

// Stands in for the handle of a volume that is yet to be provisioned; no driver hands out
// a handle with this prefix.
const UNPROVISIONED: &str = "\0unprovisioned";

/// Adds the pod's CSI volumes to `found`: `driver/handle` to driver name.
fn csi_volumes(
    pod: &PodInfo,
    is_new: bool,
    volumes: &Volumes,
    found: &mut BTreeMap<String, Box<str>>,
) -> Result<(), Rejection> {
    let namespace = &*pod.meta.namespace;
    for wanted in &pod.claims {
        let Some(claim) = volumes.claim(namespace, &wanted.name) else {
            if is_new {
                return Err(Rejection::unresolvable(
                    Plugin::NodeVolumeLimits,
                    format!(
                        "looking up PVC {namespace}/{}: persistentvolumeclaim {:?} not found",
                        wanted.name, wanted.name
                    ),
                ));
            }
            continue;
        };
        if wanted.ephemeral
            && let Err(reason) = owned_by(claim, pod)
        {
            if is_new {
                return Err(Rejection::unresolvable(Plugin::NodeVolumeLimits, reason));
            }
            continue;
        }
        let provisioned = Some(&*claim.volume_name)
            .filter(|name| !name.is_empty())
            .and_then(|name| volumes.volume(name));
        let (driver, handle) = match provisioned {
            Some(volume) => match &volume.csi {
                Some((driver, handle)) => (driver.clone(), handle.to_string()),
                None => continue,
            },
            None => match volumes.class(&claim.class) {
                Some(class) if !claim.class.is_empty() => (
                    class.provisioner.clone(),
                    format!("{UNPROVISIONED}-{namespace}/{}", wanted.name),
                ),
                _ => continue,
            },
        };
        if driver.is_empty() || handle.is_empty() {
            continue;
        }
        found.insert(format!("{driver}/{handle}"), driver);
    }
    Ok(())
}

/// # Errors
/// When the pod's volumes would exceed what a driver can attach to the node, or a driver
/// that must be on the node is not.
pub fn filter(pod: &PodInfo, node: &NodeInfo, volumes: &Volumes) -> Result<(), Rejection> {
    if pod.claims.is_empty() {
        return Ok(());
    }
    let mut new = BTreeMap::new();
    csi_volumes(pod, true, volumes, &mut new)?;
    if new.is_empty() {
        return Ok(());
    }
    let csi_node = volumes.csi_node(node.name());
    let drivers = csi_node.map_or(&[][..], |n| &n.drivers);
    for driver in new.values() {
        let required = volumes
            .csi_driver(driver)
            .is_some_and(|d| d.prevent_pod_scheduling_if_missing);
        if required && !drivers.iter().any(|(name, _)| name == driver) {
            return Err(Rejection::unschedulable(
                Plugin::NodeVolumeLimits,
                format!("{driver} CSI driver is not installed on the node"),
            ));
        }
    }
    let limits: BTreeMap<&str, i64> = drivers
        .iter()
        .filter_map(|(name, count)| Some((&**name, (*count)?)))
        .collect();
    if limits.is_empty() {
        return Ok(());
    }

    let mut attached = BTreeMap::new();
    for existing in &node.pods {
        // An existing pod's claims that cannot be resolved are not counted.
        let _ = csi_volumes(existing, false, volumes, &mut attached);
    }
    let mut attached_count: BTreeMap<&str, i64> = BTreeMap::new();
    for (volume, driver) in &attached {
        new.remove(volume);
        *attached_count.entry(driver).or_default() += 1;
    }
    for attachment in volumes.attachments(node.name()) {
        let handle = attachment
            .volume
            .as_deref()
            .and_then(|name| volumes.volume(name))
            .and_then(|volume| volume.csi.as_ref())
            .map(|(_, handle)| handle);
        if let Some(handle) = handle
            && !attachment.attacher.is_empty()
            && !attached.contains_key(&format!("{}/{handle}", attachment.attacher))
        {
            *attached_count.entry(&attachment.attacher).or_default() += 1;
        }
    }
    let mut new_count: BTreeMap<&str, i64> = BTreeMap::new();
    for driver in new.values() {
        *new_count.entry(driver).or_default() += 1;
    }
    for (driver, count) in new_count {
        if let Some(limit) = limits.get(driver)
            && attached_count.get(driver).copied().unwrap_or(0) + count > *limit
        {
            return Err(Rejection::unschedulable(
                Plugin::NodeVolumeLimits,
                MAX_VOLUME_COUNT_EXCEEDED,
            ));
        }
    }
    Ok(())
}
