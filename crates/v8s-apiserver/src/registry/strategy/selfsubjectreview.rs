//! SelfSubjectReview: tells the requester who the server takes them for.

use serde_json::json;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Context, Strategy};
use crate::authn::UserInfo;

pub struct SelfSubjectReview;

/// An identity as `authentication.k8s.io` writes it.
pub(super) fn user_info(user: &UserInfo) -> Value {
    let mut info = json!({"username": user.name});
    if !user.uid.is_empty() {
        info["uid"] = user.uid.as_str().into();
    }
    if !user.groups.is_empty() {
        info["groups"] = json!(user.groups);
    }
    if !user.extra.is_empty() {
        info["extra"] = json!(user.extra);
    }
    info
}

impl Strategy for SelfSubjectReview {
    fn review(&self, ctx: &Context<'_>, object: &mut Value) -> Option<Result<(), Status>> {
        object["status"] = json!({"userInfo": user_info(ctx.user)});
        Some(Ok(()))
    }
}
