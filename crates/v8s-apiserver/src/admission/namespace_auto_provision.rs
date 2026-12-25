use serde_json::json;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{AsyncPlugin, BoxFuture, Operation, Outcome, Request};
use crate::registry::{WriteOptions, system_user};

static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");

/// Creates the namespace an object is created in, if it is missing.
pub struct NamespaceAutoProvision;

impl AsyncPlugin for NamespaceAutoProvision {
    fn name(&self) -> &'static str {
        "NamespaceAutoProvision"
    }

    fn admit<'a>(
        &'a self,
        request: &'a Request<'a>,
        object: &'a mut Value,
        _outcome: &'a mut Outcome,
    ) -> BoxFuture<'a, Result<(), Status>> {
        Box::pin(async move {
            if request.operation != Operation::Create
                || request.dry_run
                || !request.is_in_namespace()
                || request.get(&NAMESPACES, None, request.namespace)?.is_some()
            {
                return Ok(());
            }
            let namespace = json!({
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": request.namespace},
            });
            let created = request
                .registry
                .create(
                    &system_user("system:apiserver"),
                    &ResourceScope::all(NAMESPACES.clone()),
                    namespace.to_string().as_bytes(),
                    &WriteOptions::default(),
                )
                .await;
            match created {
                Ok(_) => Ok(()),
                Err(status) if status.is_already_exists() => Ok(()),
                Err(status) => Err(request.forbidden(object, status)),
            }
        })
    }
}
