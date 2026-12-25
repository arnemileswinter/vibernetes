//! Patch requests: the patch formats of `v8s-api` applied through
//! [`Registry::transform`]. Strategic merge patch and apply plug in the same way.

use v8s_api::client::{Patch, PatchType};
use v8s_api::ident::ResourceRef;
use v8s_api::patch::json::JsonPatchError;
use v8s_api::patch::{json, merge};
use v8s_api::status::{Reason, Status};
use v8s_api::value::Value;

use super::{Registry, UserInfo, WriteOptions, Written};

const SUPPORTED: [&str; 2] = [
    "application/json-patch+json",
    "application/merge-patch+json",
];
/// Bytes the `copy` operations of one JSON patch may duplicate.
const MAX_COPY_BYTES: usize = 8 * 1024 * 1024;

fn unprocessable(message: String) -> Status {
    Status {
        code: 422,
        reason: Reason::Invalid,
        message,
        details: None,
    }
}

impl Registry {
    /// Patches the object, or the part of it the subresource in `target` owns.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive; 415 for a patch type that is not
    /// supported.
    pub async fn patch(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        patch: &Patch,
        options: &WriteOptions,
    ) -> Result<Written, Status> {
        let body = &patch.body;
        let patch_type = patch.patch_type;
        if !matches!(patch_type, PatchType::Merge | PatchType::Json) {
            return Err(Status::unsupported_media_type(&SUPPORTED));
        }
        let apply = |current: &Value| match patch_type {
            PatchType::Merge => {
                merge::apply(current, body).map_err(|e| Status::bad_request(e.to_string()))
            }
            _ => json::apply(current, body, MAX_COPY_BYTES).map_err(|e| match e {
                JsonPatchError::Apply(message) => unprocessable(message),
                other => Status::bad_request(other.to_string()),
            }),
        };
        self.transform(user, target, &apply, options).await
    }
}
