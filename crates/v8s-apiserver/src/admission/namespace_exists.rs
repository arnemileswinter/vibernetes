use v8s_api::ident::{GroupResource, GroupVersionResource};
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");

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
        match request.get(&NAMESPACES, None, request.namespace)? {
            Some(_) => Ok(()),
            None => Err(Status::not_found(
                &GroupResource::new("", "namespaces"),
                request.namespace,
            )),
        }
    }
}
