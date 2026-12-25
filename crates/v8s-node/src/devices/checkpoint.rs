//! The file that keeps device allocations over restarts of the agent: which devices each
//! container holds and what its plugin said the container needs for them.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::DIRECTORY;
use crate::sys::Place;

/// The agent's own file, in the device plugin directory. The kubelet's
/// `kubelet_internal_checkpoint` is another format and is neither read nor written.
pub(super) const FILE: &str = "device-allocations.json";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Mount {
    pub container_path: String,
    pub host_path: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct DeviceNode {
    pub container_path: String,
    pub host_path: String,
    pub permissions: String,
}

/// What a plugin said a container needs to use the devices it was given.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Grant {
    pub envs: BTreeMap<String, String>,
    pub mounts: Vec<Mount>,
    pub devices: Vec<DeviceNode>,
    pub annotations: BTreeMap<String, String>,
    pub cdi_devices: Vec<String>,
}

/// The devices of one resource that one container holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Allocation {
    pub pod_uid: String,
    pub container: String,
    pub resource: String,
    pub device_ids: Vec<String>,
    /// The NUMA nodes of the devices, sorted and without repeats.
    pub numa_nodes: Vec<i64>,
    pub grant: Grant,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Content {
    pub allocations: Vec<Allocation>,
    /// The resources plugins have registered; the node keeps reporting them, with
    /// nothing to give, while their plugins are away.
    pub resources: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum CheckpointError {
    #[error("reading {0}: {1}")]
    Read(PathBuf, #[source] io::Error),
    #[error("{0} is not a device checkpoint: {1}")]
    Decode(PathBuf, #[source] serde_json::Error),
    #[error("writing {0}: {1}")]
    Write(PathBuf, #[source] io::Error),
}

pub(super) struct Checkpointer {
    root: PathBuf,
    path: PathBuf,
}

impl Checkpointer {
    /// The checkpoint of an agent that keeps its state below `root`.
    pub(super) fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            path: root.join(DIRECTORY).join(FILE),
        }
    }

    /// What the file holds; nothing when there is no file.
    pub(super) fn load(&self) -> Result<Content, CheckpointError> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Content::default());
            }
            Err(error) => return Err(CheckpointError::Read(self.path.clone(), error)),
        };
        serde_json::from_slice(&bytes)
            .map_err(|error| CheckpointError::Decode(self.path.clone(), error))
    }

    /// Moves a file that cannot be read out of the way, for whoever looks into it.
    pub(super) fn set_aside(&self) {
        let aside = self.path.with_extension("unreadable");
        if let Err(error) = std::fs::rename(&self.path, &aside) {
            tracing::warn!(%error, path = %self.path.display(), "setting the device checkpoint aside");
        }
    }

    pub(super) fn store(&self, content: &Content) -> Result<(), CheckpointError> {
        let bytes = serde_json::to_vec(content)
            .map_err(|error| CheckpointError::Write(self.path.clone(), io::Error::other(error)))?;
        Place::of(&self.root, &self.path)
            .and_then(|place| place.replace(&bytes))
            .map_err(|error| CheckpointError::Write(self.path.clone(), error))
    }
}
