//! Objects every cluster has from the start. Reconciled at each start: what is missing is
//! created, and rules and subjects missing from the default RBAC policy are added back.
//! The policy objects that are this distribution's own are made exact, and deleted once
//! the policy drops them.
//! Every step is idempotent, so several servers may run it at once.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_api::value::Value;

use crate::authz::bootstrap_policy::{
    self, ADMIN_CLUSTER_ROLE_BINDING, KUBELET_CLIENT_CLUSTER_ROLE_BINDING,
};
use crate::authz::rbac::API_GROUP as GROUP;

use super::{ListOptions, Registry, UserInfo, WriteOptions, strategy, system_user};

/// Set to `false` on an RBAC object, it keeps the object as its administrator left it.
const AUTOUPDATE: &str = "/metadata/annotations/rbac.authorization.kubernetes.io~1autoupdate";

/// Marks an RBAC object as part of the default policy.
const BOOTSTRAPPING: &str = "/metadata/labels/kubernetes.io~1bootstrapping";

/// The prefix of the policy objects that are this distribution's own. Those are kept
/// exactly as the policy has them and removed when the policy drops them; the objects
/// upstream defines are only completed, as upstream does, so that what an administrator
/// or the aggregation of roles added to them stays.
const OWNED: &str = "vibernetes:";

/// Objects of earlier policies, by resource and name: removed wherever they are found.
const RETIRED: [(&str, &str); 3] = [
    ("clusterroles", "vibernetes:pod-network"),
    ("clusterrolebindings", "vibernetes:pod-network"),
    ("clusterrolebindings", "vibernetes:node-proxier"),
];

/// The pre-shared key of the node-to-node mesh, in `kube-system`.
const MESH_SECRET: &str = "vibernetes-mesh";
const NAMESPACES: [&str; 4] = ["default", "kube-system", "kube-public", "kube-node-lease"];
/// ConfigMaps in `kube-system` that parts of the server keep their state in. They are
/// created empty here, so that those parts need the right to change only these and not to
/// create ConfigMaps of any name.
const SERVER_CONFIG_MAPS: [&str; 2] = ["vibernetes-control-ports", "vibernetes-token-file"];

#[derive(Debug, thiserror::Error)]
#[error("bootstrap of {what}: {status}")]
pub struct BootstrapError {
    what: String,
    status: Status,
}

impl Registry {
    /// Creates what is missing of the default namespaces, of the default RBAC policy and of
    /// the objects the strategies name, completes the policy objects that lost rules or
    /// subjects, makes the policy objects that are this distribution's own exactly what the
    /// policy says, and removes those the policy no longer has.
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
        let config_maps = ResourceScope {
            gvr: GroupVersionResource::from_static("", "v1", "configmaps"),
            namespace: Some("kube-system".into()),
        };
        for name in SERVER_CONFIG_MAPS {
            let config_map = serde_json::json!({"metadata": {"name": name}});
            self.ensure(&user, &config_maps, &config_map)
                .await
                .map_err(|status| BootstrapError {
                    what: format!("configmap {name}"),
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
            ("clusterroles", bootstrap_policy::CONTROLLER_ROLES),
            (
                "clusterrolebindings",
                bootstrap_policy::CONTROLLER_ROLE_BINDINGS,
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
        ];
        for (resource, list) in lists {
            objects.extend(items(resource, list)?.map(|object| (resource, object)));
        }
        let mixed = items("pod network", bootstrap_policy::POD_NETWORK)?
            .chain(items("control loops", bootstrap_policy::CONTROL_LOOPS)?)
            .chain(items(
                "resource metrics",
                bootstrap_policy::RESOURCE_METRICS,
            )?);
        for object in mixed {
            let resource = match object.get("kind").and_then(Value::as_str) {
                Some("ClusterRole") => "clusterroles",
                Some("ClusterRoleBinding") => "clusterrolebindings",
                Some("Role") => "roles",
                _ => "rolebindings",
            };
            objects.push((resource, object));
        }
        // Whether this one is there is decided in `bootstrap_manifests`.
        let mut policy = vec![(
            "clusterrolebindings",
            String::new(),
            bootstrap_policy::MANIFESTS_USER.to_owned(),
        )];
        for (resource, object) in objects {
            let namespace = object
                .pointer("/metadata/namespace")
                .and_then(Value::as_str);
            let name = object.pointer("/metadata/name").and_then(Value::as_str);
            policy.push((
                resource,
                namespace.unwrap_or_default().to_owned(),
                name.unwrap_or_default().to_owned(),
            ));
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
        self.retire(&user, &policy)
            .await
            .map_err(|status| BootstrapError {
                what: "default RBAC policy, retired objects".to_owned(),
                status,
            })?;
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
            })?;
        strategy::warn_of_unenforced(self);
        Ok(())
    }

    /// Makes the policy follow whether this server deploys the cluster DNS addon: what
    /// CoreDNS reads is granted while it does, and the grant is removed when it does not.
    ///
    /// # Errors
    /// When an object cannot be written or removed.
    pub async fn bootstrap_cluster_dns(&self, deployed: bool) -> Result<(), BootstrapError> {
        self.bootstrap_optional("cluster DNS", bootstrap_policy::CLUSTER_DNS, deployed)
            .await
    }

    /// Makes the policy follow whether this server applies manifests from a directory: the
    /// identity that does is a cluster administrator while it does, and nobody otherwise.
    ///
    /// # Errors
    /// When an object cannot be written or removed.
    pub async fn bootstrap_manifests(&self, applied: bool) -> Result<(), BootstrapError> {
        self.bootstrap_optional("manifests", bootstrap_policy::MANIFESTS, applied)
            .await
    }

    /// Grants or removes the part of the policy that belongs to the feature `what`. A role
    /// or binding of the same name that is not of the default policy, or that its
    /// administrator keeps from updates, stays.
    async fn bootstrap_optional(
        &self,
        what: &str,
        list: &str,
        wanted: bool,
    ) -> Result<(), BootstrapError> {
        let user = system_user("system:apiserver");
        for object in items(what, list)? {
            let resource = match object.get("kind").and_then(Value::as_str) {
                Some("ClusterRole") => "clusterroles",
                _ => "clusterrolebindings",
            };
            let scope =
                ResourceScope::all(GroupVersionResource::from_static(GROUP, "v1", resource));
            let done = if wanted {
                self.ensure(&user, &scope, &object).await
            } else {
                self.withdraw(&user, &scope, &object).await
            };
            done.map_err(|status| BootstrapError {
                what: format!("{what} policy, {resource}"),
                status,
            })?;
        }
        Ok(())
    }

    /// Removes the stored object of the name of `retired`, if it is of the default policy
    /// and its administrator did not take it over.
    async fn withdraw(
        &self,
        user: &UserInfo,
        scope: &ResourceScope,
        retired: &Value,
    ) -> Result<(), Status> {
        let name = retired.pointer("/metadata/name").and_then(Value::as_str);
        let target = scope.object(name.unwrap_or_default());
        let live: Value = match self.get(&target) {
            Ok(live) => serde_json::from_slice(&live).map_err(Status::internal_error)?,
            Err(status) if status.code == 404 => return Ok(()),
            Err(status) => return Err(status),
        };
        let text = |pointer: &str| live.pointer(pointer).and_then(Value::as_str);
        if text(BOOTSTRAPPING) != Some("rbac-defaults") || text(AUTOUPDATE) == Some("false") {
            return Ok(());
        }
        match self.delete(user, &target, &DeleteOptions::default()).await {
            Ok(_) => Ok(()),
            // Another server removed it first.
            Err(status) if status.code == 404 => Ok(()),
            Err(status) => Err(status),
        }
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

    /// Deletes the policy objects of this distribution that `policy` (resource, namespace,
    /// name) does not hold any more.
    async fn retire(
        &self,
        user: &UserInfo,
        policy: &[(&'static str, String, String)],
    ) -> Result<(), Status> {
        for resource in [
            "clusterroles",
            "clusterrolebindings",
            "roles",
            "rolebindings",
        ] {
            let scope = ResourceScope {
                gvr: GroupVersionResource::from_static(GROUP, "v1", resource),
                namespace: None,
            };
            for item in self.list(&scope, &ListOptions::default())?.items {
                let object: Value =
                    serde_json::from_slice(&item).map_err(Status::internal_error)?;
                let text = |pointer: &str| object.pointer(pointer).and_then(Value::as_str);
                let name = text("/metadata/name").unwrap_or_default();
                let namespace = text("/metadata/namespace").unwrap_or_default();
                let owned = name.starts_with(OWNED) && text(BOOTSTRAPPING) == Some("rbac-defaults");
                let retired = RETIRED.contains(&(resource, name));
                let kept = policy
                    .iter()
                    .any(|(r, ns, n)| *r == resource && ns == namespace && n == name);
                if kept || !(owned || retired) {
                    continue;
                }
                let target = ResourceScope {
                    gvr: scope.gvr.clone(),
                    namespace: (!namespace.is_empty()).then(|| namespace.into()),
                }
                .object(name);
                match self.delete(user, &target, &DeleteOptions::default()).await {
                    Ok(_) => {}
                    // Another server removed it first.
                    Err(status) if status.is_not_found() => {}
                    Err(status) => return Err(status),
                }
            }
        }
        Ok(())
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
        if name.is_some_and(|name| name.starts_with(OWNED)) {
            return self.make_exact(user, &target, scope, expected, live).await;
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

impl Registry {
    /// Makes a policy object of this distribution what the policy says: no rule and no
    /// subject more or less, and the label that marks it. A binding that refers to another
    /// role is replaced, as the reference cannot be changed.
    async fn make_exact(
        &self,
        user: &UserInfo,
        target: &ResourceRef,
        scope: &ResourceScope,
        expected: &Value,
        mut live: Value,
    ) -> Result<(), Status> {
        let options = WriteOptions::default();
        if live.get("roleRef") != expected.get("roleRef") {
            match self.delete(user, target, &DeleteOptions::default()).await {
                Ok(_) => {}
                Err(status) if status.is_not_found() => {}
                Err(status) => return Err(status),
            }
            let body = serde_json::to_vec(expected).map_err(Status::internal_error)?;
            return match self.create(user, scope, &body, &options).await {
                Err(status) if status.is_already_exists() => Ok(()),
                other => other.map(|_| ()),
            };
        }
        let mut changed = false;
        for field in ["rules", "subjects"] {
            if live.get(field) == expected.get(field) {
                continue;
            }
            match (expected.get(field), live.as_object_mut()) {
                (Some(wanted), Some(object)) => {
                    object.insert(field.to_owned(), wanted.clone());
                }
                (None, Some(object)) => {
                    object.remove(field);
                }
                (_, None) => {}
            }
            changed = true;
        }
        if live.pointer(BOOTSTRAPPING).and_then(Value::as_str) != Some("rbac-defaults") {
            live["metadata"]["labels"]["kubernetes.io/bootstrapping"] = "rbac-defaults".into();
            changed = true;
        }
        if !changed {
            return Ok(());
        }
        let body = serde_json::to_vec(&live).map_err(Status::internal_error)?;
        match self.update(user, target, &body, &options).await {
            // Another server made it exact first.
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
