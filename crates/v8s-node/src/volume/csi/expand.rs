//! Growing a published volume after its controller-side resize: the node's share of an
//! expansion, and the claim status that reports it.

use std::collections::HashMap;
use std::sync::PoisonError;

use k8s_openapi::api::core::v1::{PersistentVolume, PersistentVolumeClaim};
use serde_json::{Value, json};
use tonic::Code;
use v8s_api::client::{Patch, WriteOptions};
use v8s_api::ident::ResourceScope;
use v8s_api::quantity::Quantity;

use super::client::{Access, volume_capability};
use super::{Csi, CsiError, Published, Setup, v1};
use crate::api::{self, PERSISTENT_VOLUME_CLAIMS};

const STORAGE: &str = "storage";
const PENDING: &str = "NodeResizePending";
const IN_PROGRESS: &str = "NodeResizeInProgress";
const INFEASIBLE: &str = "NodeResizeInfeasible";
const NODE_RESIZE_ERROR: &str = "NodeResizeError";
/// On a claim whose volume grows without the nodes.
const NODE_NOT_REQUIRED: &str = "volume.kubernetes.io/node-expansion-not-required";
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

/// What the agent knows about the size of a published volume.
#[derive(Clone, Default)]
pub(super) struct Size {
    /// The size the volume has on this node; before the first growth, the claim's.
    held: Option<Quantity>,
    /// The driver does not grow the volume while it is in use.
    refused: bool,
    /// The driver has given up on growing the volume before.
    failed: bool,
}

/// What came of growing a volume on the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Growth {
    Done,
    /// The pod uses the volume for reading only, which leaves its size alone.
    ReadOnly,
}

/// How far the resize controller lets the node go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// The claim waits for this node.
    Node,
    /// Another node has grown the shared volume; this one follows.
    Follow,
    /// The controller keeps no record of its steps, and the volume's size is the only sign.
    Untracked,
    /// The claim has the size already, without the node's help.
    Settled,
    /// The controller is not done, or the expansion was given up.
    Wait,
}

fn turn(volume: &PersistentVolume, claim: &PersistentVolumeClaim, wanted: &Quantity) -> Turn {
    let status = claim.status.as_ref();
    let step = status
        .and_then(|status| status.allocated_resource_statuses.as_ref())
        .and_then(|statuses| statuses.get(STORAGE))
        .map(String::as_str)
        .filter(|step| !step.is_empty());
    if step.is_none() && status.is_none_or(|status| status.allocated_resources.is_none()) {
        return Turn::Untracked;
    }
    match step {
        Some(PENDING | IN_PROGRESS) => return Turn::Node,
        Some(_) => return Turn::Wait,
        None => {}
    }
    let reported = status.and_then(|status| storage(status.capacity.as_ref()));
    if reported.is_none_or(|(size, _)| size < *wanted) {
        return Turn::Wait;
    }
    let shared = volume
        .spec
        .iter()
        .flat_map(|spec| spec.access_modes.iter().flatten())
        .any(|mode| mode == "ReadWriteMany");
    let node_not_needed = claim
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|annotations| annotations.contains_key(NODE_NOT_REQUIRED));
    if shared && !node_not_needed {
        Turn::Follow
    } else {
        Turn::Settled
    }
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
    /// Writes the claim's status, unless `claim` is out of date where it says what it is.
    async fn patch_claim_status(
        &self,
        claim: &PersistentVolumeClaim,
        status: Value,
        guarded: bool,
    ) -> Result<PersistentVolumeClaim, CsiError> {
        let namespace = claim.metadata.namespace.as_deref().unwrap_or_default();
        let name = claim.metadata.name.as_deref().unwrap_or_default();
        let target = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS, namespace)
            .object(name)
            .subresource("status");
        let mut patch = json!({"status": status});
        if guarded && let Some(version) = &claim.metadata.resource_version {
            patch["metadata"] = json!({"resourceVersion": version});
        }
        self.client
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await?
            .decode()
            .map_err(|error| CsiError::Invalid(format!("decoding the claim {name}: {error}")))
    }

    async fn finish(&self, claim: &PersistentVolumeClaim, size_text: &str) -> Result<(), CsiError> {
        let status = json!({
            "capacity": {STORAGE: size_text},
            "allocatedResourceStatuses": {STORAGE: null},
            "conditions": conditions(claim, false, None),
        });
        self.patch_claim_status(claim, status, true).await?;
        Ok(())
    }

    async fn report_failure(
        &self,
        claim: &PersistentVolumeClaim,
        error: &CsiError,
        infeasible: bool,
    ) {
        let condition = json!({
            "type": NODE_RESIZE_ERROR,
            "status": "True",
            "lastTransitionTime": api::time(self.clock.unix_seconds()),
            "message": format!("failed to expand pvc with {error}"),
        });
        let mut status = json!({"conditions": conditions(claim, true, Some(condition))});
        if infeasible {
            status["allocatedResourceStatuses"] = json!({STORAGE: INFEASIBLE});
        }
        if let Err(error) = self.patch_claim_status(claim, status, false).await {
            tracing::warn!(%error, "reporting the failed expansion in the claim's status failed");
        }
    }

    fn note_size(&self, setup: &Setup<'_>, change: impl FnOnce(&mut Size)) {
        let pod_uid = setup.pod.metadata.uid.clone().unwrap_or_default();
        if let Some(published) = self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&(pod_uid, setup.spec_name.to_owned()))
        {
            change(&mut published.size);
        }
    }

    /// Has the driver grow the published volume to `size`; `false` when it cannot.
    async fn grow(
        &self,
        volume: &PersistentVolume,
        published: &Published,
        size: &Quantity,
    ) -> Result<bool, CsiError> {
        let spec = volume.spec.as_ref();
        let Some(source) = spec.and_then(|spec| spec.csi.as_ref()) else {
            return Ok(false);
        };
        let client = self.drivers.client(&source.driver)?;
        let capabilities = client.capabilities().await?;
        if !capabilities.expand {
            return Ok(false);
        }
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
        client
            .expand(v1::NodeExpandVolumeRequest {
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
            })
            .await?;
        Ok(true)
    }

    /// Grows the published volume when its persistent volume has become larger and it is
    /// the node's turn, and reports the outcome in the claim's status.
    pub(super) async fn expand_if_needed(
        &self,
        setup: &Setup<'_>,
        volume: &PersistentVolume,
        claim: &PersistentVolumeClaim,
        published: &Published,
    ) -> Result<Option<Growth>, CsiError> {
        let spec = volume.spec.as_ref();
        let Some((desired, desired_text)) = storage(spec.and_then(|s| s.capacity.as_ref())) else {
            return Ok(None);
        };
        let status = claim.status.as_ref();
        let reported = status
            .and_then(|status| storage(status.capacity.as_ref()))
            .map(|(size, _)| size);
        let held = match &published.size.held {
            Some(held) => held.clone(),
            None => {
                let held = reported.clone().unwrap_or_else(|| desired.clone());
                self.note_size(setup, |size| size.held = Some(held.clone()));
                held
            }
        };
        if desired <= held || published.size.refused {
            return Ok(None);
        }
        if setup.read_only {
            self.note_size(setup, |size| size.held = Some(desired));
            return Ok(Some(Growth::ReadOnly));
        }
        let (wanted, wanted_text) = status
            .and_then(|status| storage(status.allocated_resources.as_ref()))
            .unwrap_or((desired, desired_text));
        let turn = turn(volume, claim, &wanted);
        let mut current = None;
        match turn {
            Turn::Wait => return Ok(None),
            Turn::Settled => {
                self.note_size(setup, |size| size.held = Some(wanted));
                return Ok(None);
            }
            Turn::Node => {
                let step = json!({"allocatedResourceStatuses": {STORAGE: IN_PROGRESS}});
                current = Some(self.patch_claim_status(claim, step, true).await?);
            }
            Turn::Follow | Turn::Untracked => {}
        }
        let claim = current.as_ref().unwrap_or(claim);

        let grown = match self.grow(volume, published, &wanted).await {
            Ok(false) if turn == Turn::Node => Err(CsiError::Invalid(format!(
                "NodeExpand is not supported by the CSI driver {}",
                setup.driver
            ))),
            grown => grown,
        };
        match grown {
            Ok(true) => {
                let reported = reported.is_some_and(|size| size >= wanted);
                if turn == Turn::Node || (turn == Turn::Untracked && !reported) {
                    self.finish(claim, &wanted_text).await?;
                }
                self.note_size(setup, |size| size.held = Some(wanted));
                Ok(Some(Growth::Done))
            }
            Ok(false) => {
                self.note_size(setup, |size| size.held = Some(wanted));
                Ok(None)
            }
            Err(error) => {
                let code = match &error {
                    CsiError::Rpc { code, .. } => Some(*code),
                    _ => None,
                };
                if turn != Turn::Untracked && error.is_final() {
                    let asked = claim
                        .spec
                        .as_ref()
                        .and_then(|spec| spec.resources.as_ref())
                        .and_then(|resources| storage(resources.requests.as_ref()));
                    // The claim asks for another size by now, which the controller can
                    // only turn to once this one is given up.
                    let overtaken =
                        published.size.failed && asked.is_some_and(|(size, _)| size != wanted);
                    let infeasible = overtaken
                        || matches!(
                            code,
                            Some(Code::InvalidArgument | Code::OutOfRange | Code::NotFound)
                        );
                    self.report_failure(claim, &error, infeasible).await;
                    self.note_size(setup, |size| size.failed = true);
                }
                if code == Some(Code::FailedPrecondition) {
                    // The volume cannot grow while it is in use; its next pod grows it.
                    self.note_size(setup, |size| size.refused = true);
                    return Ok(None);
                }
                Err(error)
            }
        }
    }
}
