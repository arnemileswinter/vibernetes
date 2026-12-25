use v8s_api::ident::{GroupResource, GroupVersionResource};
use v8s_api::status::{Status, StatusCause};
use v8s_api::value::Value;

use super::{Operation, Outcome, Plugin, Request};

static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");
/// Namespaces the cluster cannot do without.
const IMMORTAL: [&str; 3] = ["default", "kube-system", "kube-public"];

/// Keeps the protected namespaces alive and new content out of namespaces that are
/// missing or on their way out.
pub struct NamespaceLifecycle;

impl Plugin for NamespaceLifecycle {
    fn name(&self) -> &'static str {
        "NamespaceLifecycle"
    }

    fn admit(
        &self,
        request: &Request<'_>,
        object: &mut Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let is_namespace = request.kind.group.is_empty() && request.kind.kind == "Namespace";
        if is_namespace {
            if request.operation == Operation::Delete && IMMORTAL.contains(&request.name) {
                return Err(Status::forbidden(
                    &request.group_resource(),
                    request.name,
                    "this namespace may not be deleted",
                ));
            }
            return Ok(());
        }
        // A permission check must not reveal which namespaces exist.
        if request.namespace.is_empty()
            || request.operation != Operation::Create
            || request.is_resource("authorization.k8s.io", "localsubjectaccessreviews")
        {
            return Ok(());
        }
        let Some(namespace) = request.get(&NAMESPACES, None, request.namespace)? else {
            return Err(Status::not_found(
                &GroupResource::new("", "namespaces"),
                request.namespace,
            ));
        };
        if namespace.pointer("/status/phase").and_then(Value::as_str) != Some("Terminating") {
            return Ok(());
        }
        let mut status = request.forbidden(
            object,
            format_args!(
                "unable to create new content in namespace {} because it is being terminated",
                request.namespace
            ),
        );
        let mut details = status.details.take().unwrap_or_default();
        details.causes.push(StatusCause {
            cause_type: "NamespaceTerminating".to_owned(),
            message: format!("namespace {} is being terminated", request.namespace),
            field: "metadata.namespace".to_owned(),
        });
        status.details = Some(details);
        Err(status)
    }
}
