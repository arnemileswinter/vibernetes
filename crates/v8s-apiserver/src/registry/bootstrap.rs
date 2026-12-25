//! Objects every cluster has from the start. Reconciled at each start: what is missing is
//! created, and rules and subjects missing from the default RBAC policy are added back.
//! Every step is idempotent, so several servers may run it at once.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;
use v8s_api::value::Value;

use crate::authz::bootstrap_policy::{
    self, ADMIN_CLUSTER_ROLE_BINDING, KUBELET_CLIENT_CLUSTER_ROLE_BINDING,
};
use crate::authz::rbac::API_GROUP as GROUP;

use super::{Registry, UserInfo, WriteOptions, strategy, system_user};

/// Set to `false` on an RBAC object, it keeps the object as its administrator left it.
const AUTOUPDATE: &str = "/metadata/annotations/rbac.authorization.kubernetes.io~1autoupdate";

/// The pre-shared key of the node-to-node mesh, in `kube-system`.
const MESH_SECRET: &str = "vibernetes-mesh";
const NAMESPACES: [&str; 4] = ["default", "kube-system", "kube-public", "kube-node-lease"];

#[derive(Debug, thiserror::Error)]
#[error("bootstrap of {what}: {status}")]
pub struct BootstrapError {
    what: String,
    status: Status,
}

impl Registry {
    /// Creates what is missing of the default namespaces, of the default RBAC policy and of
    /// the objects the strategies name, and completes the policy objects that lost rules or
    /// subjects.
    ///
    /// # Errors
    /// When an object cannot be written.
    pub async fn bootstrap(&self) -> Result<(), BootstrapError> {
        let user = system_user("system:apiserver");
        let namespaces =
            ResourceScope::all(GroupVersionResource::from_static("", "v1", "namespaces"));
        for name in NAMESPACES {
            let namespace = serde_json::json!({"metadata": {"name": name}});
            self.ensure(&user, &namespaces, &namespace)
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
            (
                "clusterrolebindings",
                bootstrap_policy::NODE_JOIN_CLUSTER_ROLE_BINDINGS,
            ),
            ("roles", bootstrap_policy::NAMESPACE_ROLES),
            ("rolebindings", bootstrap_policy::NAMESPACE_ROLE_BINDINGS),
        ];
        let mut objects = vec![
            (
                "clusterrolebindings",
                parse("clusterrolebindings", ADMIN_CLUSTER_ROLE_BINDING)?,
            ),
            (
                "clusterrolebindings",
                parse("clusterrolebindings", KUBELET_CLIENT_CLUSTER_ROLE_BINDING)?,
            ),
            (
                "clusterrolebindings",
                parse(
                    "clusterrolebindings",
                    bootstrap_policy::NODE_PROXIER_CLUSTER_ROLE_BINDING,
                )?,
            ),
        ];
        for (resource, list) in lists {
            objects.extend(items(resource, list)?.map(|object| (resource, object)));
        }
        for object in items("pod network", bootstrap_policy::POD_NETWORK)? {
            let resource = match object.get("kind").and_then(Value::as_str) {
                Some("ClusterRole") => "clusterroles",
                Some("ClusterRoleBinding") => "clusterrolebindings",
                Some("Role") => "roles",
                _ => "rolebindings",
            };
            objects.push((resource, object));
        }
        for (resource, object) in objects {
            let namespace = object
                .pointer("/metadata/namespace")
                .and_then(Value::as_str);
            let scope = ResourceScope {
                gvr: rbac(resource),
                namespace: namespace.map(Into::into),
            };
            self.ensure(&user, &scope, &object)
                .await
                .map_err(|status| BootstrapError {
                    what: format!("default RBAC policy, {resource}"),
                    status,
                })?;
        }
        for wanted in strategy::bootstrap_objects(self) {
            let scope = ResourceScope {
                gvr: wanted.gvr,
                namespace: wanted.namespace.map(Into::into),
            };
            self.ensure(&user, &scope, &wanted.object)
                .await
                .map_err(|status| BootstrapError {
                    what: format!(
                        "{} {}",
                        scope.gvr.resource,
                        wanted
                            .object
                            .pointer("/metadata/name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                    ),
                    status,
                })?;
        }
        self.ensure_mesh_secret(&user)
            .await
            .map_err(|status| BootstrapError {
                what: format!("secret {MESH_SECRET}"),
                status,
            })
    }

    /// Creates the secret the nodes key their mesh with, unless there is one. Rotating it
    /// is the operator's: the nodes follow `psk-next`.
    async fn ensure_mesh_secret(&self, user: &UserInfo) -> Result<(), Status> {
        let scope = ResourceScope {
            gvr: GroupVersionResource::from_static("", "v1", "secrets"),
            namespace: Some("kube-system".into()),
        };
        match self.get(&scope.object(MESH_SECRET)) {
            Ok(_) => return Ok(()),
            Err(status) if status.code == 404 => {}
            Err(status) => return Err(status),
        }
        let key: [u8; 32] = v8s_crypto::random::bytes().map_err(Status::internal_error)?;
        let secret = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": MESH_SECRET, "namespace": "kube-system"},
            "type": "Opaque",
            "data": {"psk": STANDARD.encode(key)},
        });
        let body = serde_json::to_vec(&secret).map_err(Status::internal_error)?;
        match self
            .create(user, &scope, &body, &WriteOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            // Another server of the cluster was first; its secret is the one.
            Err(status) if status.is_already_exists() => Ok(()),
            Err(status) => Err(status),
        }
    }

    async fn ensure(
        &self,
        user: &UserInfo,
        scope: &ResourceScope,
        expected: &Value,
    ) -> Result<(), Status> {
        let options = WriteOptions::default();
        let body = serde_json::to_vec(expected).map_err(Status::internal_error)?;
        match self.create(user, scope, &body, &options).await {
            Ok(_) => return Ok(()),
            Err(status) if status.is_already_exists() => {}
            Err(status) => return Err(status),
        }
        let name = expected.pointer("/metadata/name").and_then(Value::as_str);
        let target = scope.object(name.unwrap_or_default());
        let mut live: Value =
            serde_json::from_slice(&self.get(&target)?).map_err(Status::internal_error)?;
        if live.pointer(AUTOUPDATE).and_then(Value::as_str) == Some("false") {
            return Ok(());
        }
        let mut changed = false;
        for list in ["rules", "subjects"] {
            let wanted = expected.get(list).and_then(Value::as_array);
            let present = live.get(list).and_then(Value::as_array);
            let missing: Vec<Value> = wanted
                .into_iter()
                .flatten()
                .filter(|entry| !present.is_some_and(|present| present.contains(entry)))
                .cloned()
                .collect();
            if missing.is_empty() {
                continue;
            }
            let mut entries = present.cloned().unwrap_or_default();
            entries.extend(missing);
            live[list] = entries.into();
            changed = true;
        }
        if !changed {
            return Ok(());
        }
        let body = serde_json::to_vec(&live).map_err(Status::internal_error)?;
        match self.update(user, &target, &body, &options).await {
            // Another server completed the object first.
            Err(status) if status.is_conflict() => Ok(()),
            other => other.map(|_| ()),
        }
    }
}

/// The objects of a `List`.
fn items(what: &str, json: &str) -> Result<impl Iterator<Item = Value>, BootstrapError> {
    let list: Value = parse(what, json)?;
    let items = list.get("items").and_then(Value::as_array);
    Ok(items.cloned().unwrap_or_default().into_iter())
}

fn parse(resource: &str, json: &str) -> Result<Value, BootstrapError> {
    serde_json::from_str(json).map_err(|e| BootstrapError {
        what: format!("default RBAC policy, {resource}"),
        status: Status::internal_error(e),
    })
}
