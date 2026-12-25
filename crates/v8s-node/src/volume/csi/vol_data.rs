//! The record the agent leaves next to every CSI mount: which driver and volume it belongs
//! to. It is all a restarted agent has to unpublish and unstage what an earlier one set up.
//! Name, keys and encoding are the kubelet's.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use crate::sys::Place;

pub(super) const FILE: &str = "vol_data.json";

pub(super) const SPEC_NAME: &str = "specVolID";
pub(super) const VOLUME_HANDLE: &str = "volumeHandle";
pub(super) const DRIVER: &str = "driverName";
pub(super) const NODE_NAME: &str = "nodeName";
pub(super) const ATTACHMENT_ID: &str = "attachmentID";
pub(super) const LIFECYCLE: &str = "volumeLifecycleMode";
/// The label the volume is mounted with, if with one.
pub(super) const SELINUX_LABEL: &str = "seLinuxMountContext";

pub(super) const PERSISTENT: &str = "Persistent";
pub(super) const EPHEMERAL: &str = "Ephemeral";

pub(super) type VolData = BTreeMap<String, String>;

/// Records the volume in `dir`, which is below `root`, the agent's directory.
pub(super) fn save(root: &Path, dir: &Path, data: &VolData) -> io::Result<()> {
    let mut encoded = serde_json::to_vec(data)?;
    encoded.push(b'\n');
    Place::of(root, &dir.join(FILE))?.replace(&encoded)
}

/// The record in `dir`, or `None` when there is none.
pub(super) fn load(dir: &Path) -> io::Result<Option<VolData>> {
    match std::fs::read(dir.join(FILE)) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn remove(dir: &Path) -> io::Result<()> {
    match std::fs::remove_file(dir.join(FILE)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}
