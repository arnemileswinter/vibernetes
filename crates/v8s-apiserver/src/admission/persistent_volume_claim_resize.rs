use v8s_api::ident::GroupVersionResource;
use v8s_api::quantity::Quantity;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

static STORAGE_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("storage.k8s.io", "v1", "storageclasses");
const CLASS_ANNOTATION: &str = "volume.beta.kubernetes.io/storage-class";

/// A claim may only grow when it is bound and its storage class allows expansion.
pub struct PersistentVolumeClaimResize;

fn size(claim: &Value) -> Quantity {
    claim
        .pointer("/spec/resources/requests/storage")
        .and_then(Value::as_str)
        .and_then(|text| text.parse().ok())
        .unwrap_or_default()
}

fn class(claim: &Value) -> &str {
    claim
        .pointer("/metadata/annotations")
        .and_then(|a| a.get(CLASS_ANNOTATION))
        .or_else(|| claim.pointer("/spec/storageClassName"))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

impl Plugin for PersistentVolumeClaimResize {
    fn name(&self) -> &'static str {
        "PersistentVolumeClaimResize"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        claim: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let (Operation::Update, true, "", Some(old)) = (
            request.operation,
            request.is_resource("", "persistentvolumeclaims"),
            request.subresource,
            request.old_object,
        ) else {
            return Ok(());
        };
        if size(claim) <= size(old) {
            return Ok(());
        }
        if old.pointer("/status/phase").and_then(Value::as_str) != Some("Bound") {
            return Err(
                request.forbidden(claim, "Only bound persistent volume claims can be expanded")
            );
        }
        let name = class(claim);
        let expandable = !name.is_empty()
            && name == class(old)
            && request
                .get(&STORAGE_CLASSES, None, name)
                .ok()
                .flatten()
                .and_then(|class| class.get("allowVolumeExpansion")?.as_bool())
                .unwrap_or(false);
        if !expandable {
            return Err(request.forbidden(
                claim,
                "only dynamically provisioned pvc can be resized and the storageclass that \
                 provisions the pvc must support resize",
            ));
        }
        Ok(())
    }
}
