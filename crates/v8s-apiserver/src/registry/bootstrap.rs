//! Objects every cluster has from the start. Reconciled at each start; creation is
//! idempotent, so several servers may run it at once.

use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;
use v8s_api::value::Value;

use crate::authz::bootstrap_policy::{self, ADMIN_CLUSTER_ROLE_BINDING};
use crate::authz::rbac::API_GROUP as GROUP;

use super::{Registry, UserInfo, WriteOptions, system_user};

const NAMESPACES: [&str; 4] = ["default", "kube-system", "kube-public", "kube-node-lease"];

#[derive(Debug, thiserror::Error)]
#[error("bootstrap of {what}: {status}")]
pub struct BootstrapError {
    what: String,
    status: Status,
}

impl Registry {
    /// Creates what is missing of the default namespaces and of the default RBAC policy.
    ///
    /// # Errors
    /// When an object cannot be written.
    pub async fn bootstrap(&self) -> Result<(), BootstrapError> {
        let user = system_user("system:apiserver");
        let namespaces =
            ResourceScope::all(GroupVersionResource::from_static("", "v1", "namespaces"));
        for name in NAMESPACES {
            let body = format!(r#"{{"metadata":{{"name":"{name}"}}}}"#);
            self.ensure(&user, &namespaces, body.as_bytes())
                .await
                .map_err(|status| BootstrapError {
                    what: format!("namespace {name}"),
                    status,
                })?;
        }
        let rbac =
            |resource: &'static str| GroupVersionResource::from_static(GROUP, "v1", resource);
        let lists = [
            ("clusterroles", bootstrap_policy::CLUSTER_ROLES),
            (
                "clusterrolebindings",
                bootstrap_policy::CLUSTER_ROLE_BINDINGS,
            ),
            ("roles", bootstrap_policy::NAMESPACE_ROLES),
            ("rolebindings", bootstrap_policy::NAMESPACE_ROLE_BINDINGS),
        ];
        let admin: Value = parse("clusterrolebindings", ADMIN_CLUSTER_ROLE_BINDING)?;
        for (resource, list) in lists {
            let list: Value = parse(resource, list)?;
            let items = list.get("items").and_then(Value::as_array);
            let extra = (resource == "clusterrolebindings").then_some(&admin);
            for object in items.into_iter().flatten().chain(extra) {
                let namespace = object
                    .pointer("/metadata/namespace")
                    .and_then(Value::as_str);
                let scope = ResourceScope {
                    gvr: rbac(resource),
                    namespace: namespace.map(Into::into),
                };
                let body = serde_json::to_vec(object).unwrap_or_default();
                self.ensure(&user, &scope, &body)
                    .await
                    .map_err(|status| BootstrapError {
                        what: format!("default RBAC policy, {resource}"),
                        status,
                    })?;
            }
        }
        Ok(())
    }

    async fn ensure(
        &self,
        user: &UserInfo,
        scope: &ResourceScope,
        body: &[u8],
    ) -> Result<(), Status> {
        match self
            .create(user, scope, body, &WriteOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(status) if status.is_already_exists() => Ok(()),
            Err(status) => Err(status),
        }
    }
}

fn parse(resource: &str, json: &str) -> Result<Value, BootstrapError> {
    serde_json::from_str(json).map_err(|e| BootstrapError {
        what: format!("default RBAC policy, {resource}"),
        status: Status::internal_error(e),
    })
}
