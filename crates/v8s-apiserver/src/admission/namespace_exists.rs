use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

/// Refuses every write in a namespace that does not exist.
pub struct NamespaceExists;

impl Plugin for NamespaceExists {
    fn name(&self) -> &'static str {
        "NamespaceExists"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        _object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if request.operation == Operation::Connect || !request.is_in_namespace() {
            return Ok(());
        }
        request.own_namespace().map(drop)
    }
}
