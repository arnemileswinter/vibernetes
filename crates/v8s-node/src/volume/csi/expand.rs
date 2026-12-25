//! Growing a published volume after its controller-side resize: the node's share of an
//! expansion, and the claim status that reports it.

use std::collections::HashMap;

use k8s_openapi::api::core::v1::{PersistentVolume, PersistentVolumeClaim};
use serde_json::{Value, json};
use tonic::Code;
use v8s_api::client::{Patch, WriteOptions};
use v8s_api::ident::ResourceScope;
use v8s_api::quantity::Quantity;

use super::client::{Access, volume_capability};
use super::{Csi, CsiError, Published, v1};
use crate::api::{self, PERSISTENT_VOLUME_CLAIMS};

const STORAGE: &str = "storage";
const PENDING: &str = "NodeResizePending";
const IN_PROGRESS: &str = "NodeResizeInProgress";
const INFEASIBLE: &str = "NodeResizeInfeasible";
const NODE_RESIZE_ERROR: &str = "NodeResizeError";
const RESIZE_CONDITIONS: [&str; 4] = [
    "FileSystemResizePending",
    "Resizing",
    "ControllerResizeError",
    NODE_RESIZE_ERROR,
];

fn storage(
    quantities: Option<
        &std::collections::BTreeMap<
            String,
            k8s_openapi::apimachinery::pkg::api::resource::Quantity,
        >,
    >,
) -> Option<(Quantity, String)> {
    let text = &quantities?.get(STORAGE)?.0;
    Some((text.parse().ok()?, text.clone()))
}

/// The size the node is to grow the volume to, when the claim waits for the node.
fn wanted_size(
    volume: &PersistentVolume,
    claim: &PersistentVolumeClaim,
) -> Option<(Quantity, String)> {
    let status = claim.status.as_ref()?;
    let resize_status = status
        .allocated_resource_statuses
        .as_ref()
        .and_then(|statuses| statuses.get(STORAGE))
        .map(String::as_str);
    if !matches!(resize_status, Some(PENDING | IN_PROGRESS)) {
        return None;
    }
    storage(volume.spec.as_ref()?.capacity.as_ref())
}

/// The claim's conditions without those of an earlier resize, plus `added`.
fn conditions(claim: &PersistentVolumeClaim, keep_resize: bool, added: Option<Value>) -> Value {
    let added_type = added
        .as_ref()
        .and_then(|c| c["type"].as_str().map(str::to_owned));
    let mut kept: Vec<Value> = claim
        .status
        .as_ref()
        .and_then(|status| status.conditions.as_ref())
        .into_iter()
        .flatten()
        .filter(|condition| {
            let resize = RESIZE_CONDITIONS.contains(&condition.type_.as_str());
            (keep_resize || !resize) && Some(&condition.type_) != added_type.as_ref()
        })
        .filter_map(|condition| serde_json::to_value(condition).ok())
        .collect();
    kept.extend(added);
    Value::Array(kept)
}

impl Csi {
    async fn patch_claim_status(
        &self,
        claim: &PersistentVolumeClaim,
        status: Value,
    ) -> Result<(), CsiError> {
        let namespace = claim.metadata.namespace.as_deref().unwrap_or_default();
        let name = claim.metadata.name.as_deref().unwrap_or_default();
        let target = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS, namespace)
            .object(name)
            .subresource("status");
        let patch = json!({"status": status}).to_string();
        self.client
            .patch(&target, Patch::merge(patch), &WriteOptions::default())
            .await?;
        Ok(())
    }

    fn resize_error(&self, error: &CsiError) -> Value {
        json!({
            "type": NODE_RESIZE_ERROR,
            "status": "True",
            "lastTransitionTime": api::time(self.clock.unix_seconds()),
            "message": format!("failed to expand pvc with {error}"),
        })
    }

    /// Grows the published volume when its claim says the node is to do so, and reports
    /// the outcome in the claim's status.
    pub(super) async fn expand_if_needed(
        &self,
        volume: &PersistentVolume,
        claim: &PersistentVolumeClaim,
        published: &Published,
    ) -> Result<(), CsiError> {
        let Some((size, size_text)) = wanted_size(volume, claim) else {
            return Ok(());
        };
        let Some(source) = volume.spec.as_ref().and_then(|spec| spec.csi.as_ref()) else {
            return Ok(());
        };
        let spec = volume.spec.as_ref();
        let finished = json!({
            "capacity": {STORAGE: size_text},
            "allocatedResourceStatuses": {STORAGE: null},
            "conditions": conditions(claim, false, None),
        });
        let client = self.drivers.client(&source.driver)?;
        let capabilities = client.capabilities().await?;
        if !capabilities.expand {
            return self.patch_claim_status(claim, finished).await;
        }
        self.patch_claim_status(
            claim,
            json!({"allocatedResourceStatuses": {STORAGE: IN_PROGRESS}}),
        )
        .await?;
        let access = if published.block {
            Access::Block
        } else {
            Access::Mount {
                fs_type: source.fs_type.clone().unwrap_or_default(),
                mount_options: spec
                    .and_then(|s| s.mount_options.clone())
                    .unwrap_or_default(),
                mount_group: None,
            }
        };
        let access_mode = spec
            .and_then(|s| s.access_modes.as_ref())
            .and_then(|modes| modes.first())
            .map_or("ReadWriteOnce", String::as_str);
        let secret = source.node_expand_secret_ref.as_ref().map(|r| {
            (
                r.namespace.clone().unwrap_or_default(),
                r.name.clone().unwrap_or_default(),
            )
        });
        let secrets: HashMap<String, String> = self.credentials(secret.as_ref()).await?;
        let request = v1::NodeExpandVolumeRequest {
            volume_id: source.volume_handle.clone(),
            volume_path: published.target.to_string_lossy().into_owned(),
            capacity_range: Some(v1::CapacityRange {
                required_bytes: size.value(),
                limit_bytes: 0,
            }),
            staging_target_path: published
                .staging
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_default(),
            volume_capability: Some(volume_capability(access_mode, &access, capabilities)),
            secrets,
        };
        match client.expand(request).await {
            Ok(()) => self.patch_claim_status(claim, finished).await,
            // The volume is in use in a way the driver cannot resize; a later sync tries
            // again.
            Err(CsiError::Rpc {
                code: Code::FailedPrecondition,
                ..
            }) => Ok(()),
            Err(error) => {
                let infeasible = matches!(
                    error,
                    CsiError::Rpc {
                        code: Code::InvalidArgument | Code::OutOfRange | Code::NotFound,
                        ..
                    }
                );
                if error.is_final() {
                    let mut status = json!({
                        "conditions": conditions(claim, true, Some(self.resize_error(&error))),
                    });
                    if infeasible {
                        status["allocatedResourceStatuses"] = json!({STORAGE: INFEASIBLE});
                    }
                    self.patch_claim_status(claim, status).await?;
                }
                Err(error)
            }
        }
    }
}
