//! SelfSubjectAccessReview: asks the authorizer whether the requester may do something.

use v8s_api::status::Status;
use v8s_api::value::Value;

use super::subjectaccessreview::{decide, spec_errors};
use super::{Context, Strategy};

pub struct SelfSubjectAccessReview;

impl Strategy for SelfSubjectAccessReview {
    fn review(&self, ctx: &Context<'_>, object: &mut Value) -> Option<Result<(), Status>> {
        if let Err(status) = spec_errors("SelfSubjectAccessReview", object) {
            return Some(Err(status));
        }
        decide(&ctx.registry.authorizer(), ctx.user, object);
        Some(Ok(()))
    }
}
