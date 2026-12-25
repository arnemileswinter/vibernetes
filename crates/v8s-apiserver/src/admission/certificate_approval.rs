use std::sync::Arc;

use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request, allowed_for_signer};
use crate::authz::Authorizer;

/// Approving or denying a certificate request needs `approve` on its signer.
pub struct CertificateApproval {
    authorizer: Arc<dyn Authorizer>,
}

impl CertificateApproval {
    #[must_use]
    pub fn new(authorizer: Arc<dyn Authorizer>) -> Self {
        Self { authorizer }
    }
}

pub(super) fn signer_name(request: &Value) -> &str {
    request
        .pointer("/spec/signerName")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

impl Plugin for CertificateApproval {
    fn name(&self) -> &'static str {
        "CertificateApproval"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let (Operation::Update, "approval", true, Some(old)) = (
            request.operation,
            request.subresource,
            request.is_resource("certificates.k8s.io", "certificatesigningrequests"),
            request.old_object,
        ) else {
            return Ok(());
        };
        let signer = signer_name(old);
        if !allowed_for_signer(&*self.authorizer, request.user, "approve", signer) {
            return Err(request.forbidden(
                object,
                format_args!("user not permitted to approve requests with signerName {signer:?}"),
            ));
        }
        Ok(())
    }
}
