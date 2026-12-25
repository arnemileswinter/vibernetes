//! The calls the agent makes to a CSI driver's node plugin, over gRPC on its unix socket.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request, Status};

use super::CsiError;
use super::v1::node_client::NodeClient;
use super::v1::node_service_capability::rpc::Type as Rpc;
use super::v1::volume_capability::access_mode::Mode;
use super::v1::volume_capability::{AccessMode, AccessType, BlockVolume, MountVolume};
use super::v1::volume_usage::Unit;
use super::v1::{self, node_service_capability};
use crate::volume::usage::Figures;

/// Deadline of every call to a driver.
const CALL_TIMEOUT: Duration = Duration::from_secs(120);

/// What a driver's node plugin can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Capabilities {
    pub stage_unstage: bool,
    pub expand: bool,
    pub volume_mount_group: bool,
    pub single_node_multi_writer: bool,
    pub volume_stats: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeInfo {
    pub node_id: String,
    pub max_volumes: i64,
    pub topology: BTreeMap<String, String>,
}

/// How a volume is used: as a mounted filesystem or as a raw device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Access {
    Mount {
        fs_type: String,
        mount_options: Vec<String>,
        /// Group the driver is asked to give the volume to, when it can.
        mount_group: Option<i64>,
    },
    Block,
}

#[derive(Debug, Clone)]
pub(crate) struct DriverClient {
    node: NodeClient<Channel>,
}

impl From<Status> for CsiError {
    fn from(status: Status) -> Self {
        // An error with a cause did not come from the driver: the connection broke, and
        // the driver may still be working on the call.
        let broken = matches!(status.code(), Code::Unknown | Code::Internal)
            && std::error::Error::source(&status).is_some();
        Self::Rpc {
            code: if broken {
                Code::Unavailable
            } else {
                status.code()
            },
            message: status.message().to_owned(),
        }
    }
}

async fn call<M, R, F>(message: M, rpc: F) -> Result<R, CsiError>
where
    F: AsyncFnOnce(Request<M>) -> Result<tonic::Response<R>, Status>,
{
    let mut request = Request::new(message);
    request.set_timeout(CALL_TIMEOUT);
    match tokio::time::timeout(CALL_TIMEOUT, rpc(request)).await {
        Ok(response) => Ok(response?.into_inner()),
        Err(_) => Err(CsiError::Rpc {
            code: Code::DeadlineExceeded,
            message: format!("the driver did not answer within {CALL_TIMEOUT:?}"),
        }),
    }
}

/// The channel to the unix socket at `socket`, dialled on first use and again whenever
/// the connection is lost.
pub(crate) fn channel(socket: &Path) -> Result<Channel, CsiError> {
    let invalid = || CsiError::Endpoint(socket.display().to_string());
    let path = socket.to_str().ok_or_else(invalid)?;
    if !socket.is_absolute() {
        return Err(invalid());
    }
    Ok(Endpoint::from_shared(format!("unix://{path}"))
        .map_err(|_| invalid())?
        .connect_timeout(Duration::from_secs(10))
        .connect_lazy())
}

/// The access mode a driver is told for a volume with the given first access mode.
fn csi_access_mode(access_mode: &str, single_node_multi_writer: bool) -> Mode {
    match (access_mode, single_node_multi_writer) {
        ("ReadWriteOnce", false) | ("ReadWriteOncePod", false) => Mode::SingleNodeWriter,
        ("ReadWriteOnce", true) => Mode::SingleNodeMultiWriter,
        ("ReadWriteOncePod", true) => Mode::SingleNodeSingleWriter,
        ("ReadOnlyMany", _) => Mode::MultiNodeReaderOnly,
        ("ReadWriteMany", _) => Mode::MultiNodeMultiWriter,
        _ => Mode::Unknown,
    }
}

pub(crate) fn volume_capability(
    access_mode: &str,
    access: &Access,
    capabilities: Capabilities,
) -> v1::VolumeCapability {
    let access_type = match access {
        Access::Block => AccessType::Block(BlockVolume {}),
        Access::Mount {
            fs_type,
            mount_options,
            mount_group,
        } => AccessType::Mount(MountVolume {
            fs_type: fs_type.clone(),
            mount_flags: mount_options.clone(),
            volume_mount_group: mount_group.map(|g| g.to_string()).unwrap_or_default(),
        }),
    };
    v1::VolumeCapability {
        access_mode: Some(AccessMode {
            mode: csi_access_mode(access_mode, capabilities.single_node_multi_writer).into(),
        }),
        access_type: Some(access_type),
    }
}

impl DriverClient {
    pub(super) fn connect(socket: &Path) -> Result<Self, CsiError> {
        Ok(Self {
            node: NodeClient::new(channel(socket)?),
        })
    }

    pub(crate) async fn capabilities(&self) -> Result<Capabilities, CsiError> {
        let mut client = self.node.clone();
        let response = call(v1::NodeGetCapabilitiesRequest {}, async |r| {
            client.node_get_capabilities(r).await
        })
        .await?;
        let mut capabilities = Capabilities::default();
        for capability in response.capabilities {
            let Some(node_service_capability::Type::Rpc(rpc)) = capability.r#type else {
                continue;
            };
            match Rpc::try_from(rpc.r#type) {
                Ok(Rpc::StageUnstageVolume) => capabilities.stage_unstage = true,
                Ok(Rpc::ExpandVolume) => capabilities.expand = true,
                Ok(Rpc::VolumeMountGroup) => capabilities.volume_mount_group = true,
                Ok(Rpc::SingleNodeMultiWriter) => capabilities.single_node_multi_writer = true,
                Ok(Rpc::GetVolumeStats) => capabilities.volume_stats = true,
                _ => {}
            }
        }
        Ok(capabilities)
    }

    pub(crate) async fn node_info(&self) -> Result<NodeInfo, CsiError> {
        let mut client = self.node.clone();
        let response = call(v1::NodeGetInfoRequest::default(), async |r| {
            client.node_get_info(r).await
        })
        .await?;
        Ok(NodeInfo {
            node_id: response.node_id,
            max_volumes: response.max_volumes_per_node,
            topology: response
                .accessible_topology
                .map(|t| t.segments.into_iter().collect())
                .unwrap_or_default(),
        })
    }

    pub(crate) async fn stage(&self, request: v1::NodeStageVolumeRequest) -> Result<(), CsiError> {
        let mut client = self.node.clone();
        call(request, async |r| client.node_stage_volume(r).await).await?;
        Ok(())
    }

    pub(crate) async fn unstage(&self, volume_id: &str, staging: &Path) -> Result<(), CsiError> {
        let mut client = self.node.clone();
        let request = v1::NodeUnstageVolumeRequest {
            volume_id: volume_id.to_owned(),
            staging_target_path: staging.to_string_lossy().into_owned(),
        };
        call(request, async |r| client.node_unstage_volume(r).await).await?;
        Ok(())
    }

    pub(crate) async fn publish(
        &self,
        request: v1::NodePublishVolumeRequest,
    ) -> Result<(), CsiError> {
        let mut client = self.node.clone();
        call(request, async |r| client.node_publish_volume(r).await).await?;
        Ok(())
    }

    pub(crate) async fn unpublish(&self, volume_id: &str, target: &Path) -> Result<(), CsiError> {
        let mut client = self.node.clone();
        let request = v1::NodeUnpublishVolumeRequest {
            volume_id: volume_id.to_owned(),
            target_path: target.to_string_lossy().into_owned(),
        };
        call(request, async |r| client.node_unpublish_volume(r).await).await?;
        Ok(())
    }

    pub(crate) async fn expand(
        &self,
        request: v1::NodeExpandVolumeRequest,
    ) -> Result<(), CsiError> {
        let mut client = self.node.clone();
        call(request, async |r| client.node_expand_volume(r).await).await?;
        Ok(())
    }

    /// Size and use of the volume published at `target`.
    pub(crate) async fn volume_stats(
        &self,
        volume_id: &str,
        target: &Path,
    ) -> Result<Figures, CsiError> {
        let mut client = self.node.clone();
        let request = v1::NodeGetVolumeStatsRequest {
            volume_id: volume_id.to_owned(),
            volume_path: target.to_string_lossy().into_owned(),
            staging_target_path: String::new(),
        };
        let response = call(request, async |r| client.node_get_volume_stats(r).await).await?;
        if response.usage.is_empty() {
            return Err(CsiError::Invalid(
                "failed to get usage from response. usage is nil".to_owned(),
            ));
        }
        let count = |value: i64| u64::try_from(value).unwrap_or(0);
        let mut figures = Figures::default();
        for usage in response.usage {
            match Unit::try_from(usage.unit) {
                Ok(Unit::Bytes) => {
                    figures.available_bytes = count(usage.available);
                    figures.capacity_bytes = count(usage.total);
                    figures.used_bytes = count(usage.used);
                }
                Ok(Unit::Inodes) => {
                    figures.inodes_free = count(usage.available);
                    figures.inodes = count(usage.total);
                    figures.inodes_used = count(usage.used);
                }
                _ => {}
            }
        }
        Ok(figures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_modes_map_as_the_driver_can_express_them() {
        let cases = [
            ("ReadWriteOnce", false, Mode::SingleNodeWriter),
            ("ReadOnlyMany", false, Mode::MultiNodeReaderOnly),
            ("ReadWriteMany", false, Mode::MultiNodeMultiWriter),
            ("ReadWriteOncePod", false, Mode::SingleNodeWriter),
            ("ReadWriteOnce", true, Mode::SingleNodeMultiWriter),
            ("ReadOnlyMany", true, Mode::MultiNodeReaderOnly),
            ("ReadWriteMany", true, Mode::MultiNodeMultiWriter),
            ("ReadWriteOncePod", true, Mode::SingleNodeSingleWriter),
            ("Bogus", false, Mode::Unknown),
        ];
        for (access_mode, multi_writer, expected) in cases {
            assert_eq!(
                csi_access_mode(access_mode, multi_writer),
                expected,
                "{access_mode}"
            );
        }
    }

    #[test]
    fn capabilities_describe_mounts_and_devices() {
        let mount = volume_capability(
            "ReadWriteOnce",
            &Access::Mount {
                fs_type: "ext4".to_owned(),
                mount_options: vec!["noatime".to_owned()],
                mount_group: Some(3000),
            },
            Capabilities::default(),
        );
        assert_eq!(
            mount.access_type,
            Some(AccessType::Mount(MountVolume {
                fs_type: "ext4".to_owned(),
                mount_flags: vec!["noatime".to_owned()],
                volume_mount_group: "3000".to_owned(),
            }))
        );
        let block = volume_capability("ReadWriteMany", &Access::Block, Capabilities::default());
        assert_eq!(block.access_type, Some(AccessType::Block(BlockVolume {})));
        assert_eq!(
            block.access_mode.map(|m| m.mode),
            Some(i32::from(Mode::MultiNodeMultiWriter))
        );
    }
}
