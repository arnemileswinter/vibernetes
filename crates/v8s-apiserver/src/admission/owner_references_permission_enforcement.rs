use std::sync::Arc;

use v8s_api::ident::parse_api_version;
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Access, Operation, Outcome, Plugin, Request};
use crate::authz::Authorizer;

/// Setting an owner needs the right to delete the object, and making that owner wait
/// for the object (`blockOwnerDeletion`) needs the right to set the owner's finalizers.
pub struct OwnerReferencesPermissionEnforcement {
    authorizer: Arc<dyn Authorizer>,
}

impl OwnerReferencesPermissionEnforcement {
    #[must_use]
    pub fn new(authorizer: Arc<dyn Authorizer>) -> Self {
        Self { authorizer }
    }
}

fn owners(object: &Value) -> &[Value] {
    object
        .pointer("/metadata/ownerReferences")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn blocks(reference: &Value) -> bool {
    reference.get("blockOwnerDeletion").and_then(Value::as_bool) == Some(true)
}

/// The owners that newly block on this object.
fn new_blocking<'a>(object: &'a Value, old: Option<&Value>) -> Vec<&'a Value> {
    let uid = |reference: &Value| reference.get("uid").cloned();
    owners(object)
        .iter()
        .filter(|reference| blocks(reference))
        .filter(|reference| {
            // Of several old references with one UID the last counts.
            !old.is_some_and(|old| {
                owners(old)
                    .iter()
                    .rfind(|before| uid(before) == uid(reference))
                    .is_some_and(blocks)
            })
        })
        .collect()
}

impl Plugin for OwnerReferencesPermissionEnforcement {
    fn name(&self) -> &'static str {
        "OwnerReferencesPermissionEnforcement"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        if !matches!(request.operation, Operation::Create | Operation::Update)
            || (request.is_resource("", "pods") && request.subresource == "status")
        {
            return Ok(());
        }
        let changing = match request.old_object {
            None => !owners(object).is_empty(),
            Some(old) => owners(old) != owners(object),
        };
        if !changing {
            return Ok(());
        }
        if request.operation != Operation::Create {
            let decision = Access {
                verb: "delete",
                group: &request.resource.group,
                version: &request.resource.version,
                resource: &request.resource.resource,
                subresource: request.subresource,
                namespace: request.namespace,
                name: request.name,
            }
            .authorize(&*self.authorizer, request.user);
            if !decision.is_allowed() {
                return Err(request.forbidden(
                    object,
                    format_args!(
                        "cannot set an ownerRef on a resource you can't delete: {}, <nil>",
                        decision.reason
                    ),
                ));
            }
        }

        let blocking = new_blocking(object, request.old_object);
        if blocking.is_empty() {
            return Ok(());
        }
        let finalizers =
            |group: &str, version: &str, resource: &str, namespace: &str, name: &str| {
                Access {
                    verb: "update",
                    group,
                    version,
                    resource,
                    subresource: "finalizers",
                    namespace,
                    name,
                }
                .authorize(&*self.authorizer, request.user)
            };
        if finalizers("*", "*", "*", "", "*").is_allowed() {
            return Ok(());
        }
        for reference in blocking {
            let text = |field| reference.get(field).and_then(Value::as_str).unwrap_or("");
            let (api_version, kind) = (text("apiVersion"), text("kind"));
            let mapping = parse_api_version(api_version)
                .ok()
                .and_then(|(group, version)| {
                    request.registry.catalog().iter().find(|info| {
                        info.gvk.group == group
                            && info.gvk.version == version
                            && info.gvk.kind == kind
                    })
                });
            let Some(owner) = mapping else {
                return Err(request.forbidden(
                    object,
                    format_args!(
                        "cannot set blockOwnerDeletion in this case because cannot find \
                         RESTMapping for APIVersion {api_version} Kind {kind}: no matches for \
                         kind {kind:?} in version {api_version:?}"
                    ),
                ));
            };
            let namespace = if owner.namespaced {
                request.namespace
            } else {
                ""
            };
            let decision = finalizers(
                &owner.gvr.group,
                &owner.gvr.version,
                &owner.gvr.resource,
                namespace,
                text("name"),
            );
            if !decision.is_allowed() {
                return Err(request.forbidden(
                    object,
                    format_args!(
                        "cannot set blockOwnerDeletion if an ownerReference refers to a \
                         resource you can't set finalizers on: {}, <nil>",
                        decision.reason
                    ),
                ));
            }
        }
        Ok(())
    }
}
