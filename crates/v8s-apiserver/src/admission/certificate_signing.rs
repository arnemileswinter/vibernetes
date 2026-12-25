use std::sync::Arc;

use v8s_api::status::Status;
use v8s_api::value::Value;

use super::certificate_approval::signer_name;
use super::{Operation, Outcome, Plugin, Request, allowed_for_signer};
use crate::authz::Authorizer;

/// Issuing a certificate for a request, or changing its conditions through `status`,
/// needs `sign` on its signer.
pub struct CertificateSigning {
    authorizer: Arc<dyn Authorizer>,
}

impl CertificateSigning {
    #[must_use]
    pub fn new(authorizer: Arc<dyn Authorizer>) -> Self {
        Self { authorizer }
    }
}

impl Plugin for CertificateSigning {
    fn name(&self) -> &'static str {
        "CertificateSigning"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let (Operation::Update, "status", true, Some(old)) = (
            request.operation,
            request.subresource,
            request.is_resource("certificates.k8s.io", "certificatesigningrequests"),
            request.old_object,
        ) else {
            return Ok(());
        };
        let status = |csr: &Value, field: &str| {
            csr.get("status")
                .and_then(|status| status.get(field))
                .filter(|value| !value.is_null())
                .filter(|value| value.as_array().is_none_or(|list| !list.is_empty()))
                .cloned()
        };
        if status(old, "certificate") == status(object, "certificate")
            && status(old, "conditions") == status(object, "conditions")
        {
            return Ok(());
        }
        let signer = signer_name(old);
        if !allowed_for_signer(&*self.authorizer, request.user, "sign", signer) {
            return Err(request.forbidden(
                object,
                format_args!("user not permitted to sign requests with signerName {signer:?}"),
            ));
        }
        Ok(())
    }
}
