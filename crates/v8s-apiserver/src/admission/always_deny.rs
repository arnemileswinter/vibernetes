use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Outcome, Plugin, Request};

/// Refuses every write.
pub struct AlwaysDeny;

fn refuse(request: &Request<'_>, object: &Value) -> Result<(), Status> {
    Err(request.forbidden(object, "admission control is denying all modifications"))
}

impl Plugin for AlwaysDeny {
    fn name(&self) -> &'static str {
        "AlwaysDeny"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        refuse(request, object)
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        refuse(request, object)
    }
}
