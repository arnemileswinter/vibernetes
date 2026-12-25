use std::sync::Arc;

use v8s_api::status::Status;
use v8s_api::value::Value;

use super::certificate_approval::signer_name;
use super::{Operation, Outcome, Plugin, Request, allowed_for_signer};
use crate::authz::Authorizer;

/// Writing a trust bundle in a signer's name needs `attest` on that signer.
pub struct ClusterTrustBundleAttest {
    authorizer: Arc<dyn Authorizer>,
}

impl ClusterTrustBundleAttest {
    #[must_use]
    pub fn new(authorizer: Arc<dyn Authorizer>) -> Self {
        Self { authorizer }
    }
}

/// Whether an update changes nothing but what the garbage collector writes.
fn only_gc_fields_differ(object: &Value, old: &Value) -> bool {
    let without = |value: &Value| {
        let mut value = value.clone();
        if let Some(metadata) = value.get_mut("metadata").and_then(Value::as_object_mut) {
            for field in [
                "ownerReferences",
                "finalizers",
                "managedFields",
                "resourceVersion",
            ] {
                metadata.remove(field);
            }
        }
        value
    };
    without(object) == without(old)
}

impl Plugin for ClusterTrustBundleAttest {
    fn name(&self) -> &'static str {
        "ClusterTrustBundleAttest"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        bundle: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !matches!(request.operation, Operation::Create | Operation::Update)
            || !request.is_resource("certificates.k8s.io", "clustertrustbundles")
        {
            return Ok(());
        }
        let signer = signer_name(bundle);
        if signer.is_empty()
            || request
                .old_object
                .is_some_and(|old| only_gc_fields_differ(bundle, old))
        {
            return Ok(());
        }
        if !allowed_for_signer(&*self.authorizer, request.user, "attest", signer) {
            return Err(request.forbidden(
                bundle,
                format_args!("user not permitted to attest for signerName {signer:?}"),
            ));
        }
        Ok(())
    }
}
