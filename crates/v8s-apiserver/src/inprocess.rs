//! The [`Client`] the server's own components use: the registry, called directly. Every
//! call is authorized for the identity the client acts as, and writes take the same path
//! as HTTP requests, so admission sees who asks.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_core::Stream;
use tokio::sync::{mpsc, watch};
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, PatchType, Result,
    WatchEvent, WatchOptions, WatchStream, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::patch::{APPLY_PATCH_YAML, JSON_PATCH, MERGE_PATCH, STRATEGIC_MERGE_PATCH};
use v8s_api::status::Status;

use crate::authn::AUTHENTICATED_GROUP;
use crate::authz::node::{NODE_USER_PREFIX, NODES_GROUP};
use crate::authz::{Attributes, Authorizer, forbidden_message};
use crate::registry::{self, FieldValidation, Registry, UserInfo, system_user};
use crate::settle::settled;

/// Events a consumer may leave unread before the forwarding task waits for it.
const WATCH_BUFFER: usize = 16;

pub struct InProcess {
    registry: Registry,
    user: UserInfo,
    /// Changes when bookmarks are asked for.
    bookmark_requests: watch::Sender<()>,
}

impl InProcess {
    /// A client acting as a part of the API server itself, `name`, which may do anything.
    #[must_use]
    pub fn new(registry: Registry, name: &str) -> Self {
        Self::acting_as(registry, system_user(name))
    }

    /// A client acting as `user`, allowed what the cluster's policy allows that user.
    #[must_use]
    pub fn acting_as(registry: Registry, user: UserInfo) -> Self {
        Self {
            registry,
            user,
            bookmark_requests: watch::Sender::default(),
        }
    }

    /// A client acting as the user `name`, member of no group of its own.
    #[must_use]
    pub fn user(registry: Registry, name: &str) -> Self {
        let user = UserInfo {
            name: name.to_owned(),
            groups: vec![AUTHENTICATED_GROUP.to_owned()],
            ..UserInfo::default()
        };
        Self::acting_as(registry, user)
    }

    /// A client acting as the service account `name` in `namespace`.
    #[must_use]
    pub fn service_account(registry: Registry, namespace: &str, name: &str) -> Self {
        let user = UserInfo {
            name: format!("system:serviceaccount:{namespace}:{name}"),
            groups: vec![
                "system:serviceaccounts".to_owned(),
                format!("system:serviceaccounts:{namespace}"),
                AUTHENTICATED_GROUP.to_owned(),
            ],
            ..UserInfo::default()
        };
        Self::acting_as(registry, user)
    }

    /// A client acting as the agent of the node `node_name`, for a server that is a node
    /// itself.
    #[must_use]
    pub fn node(registry: Registry, node_name: &str) -> Self {
        let user = UserInfo {
            name: format!("{NODE_USER_PREFIX}{node_name}"),
            groups: vec![NODES_GROUP.to_owned(), AUTHENTICATED_GROUP.to_owned()],
            ..UserInfo::default()
        };
        Self::acting_as(registry, user)
    }

    /// A client acting as the network identity of the node `node_name`: what the service
    /// proxy and the pod network of a server that is a node itself read the cluster with.
    #[must_use]
    pub fn node_network(registry: Registry, node_name: &str) -> Self {
        let user = UserInfo {
            name: format!("system:node-network:{node_name}"),
            groups: vec![
                "system:node-networks".to_owned(),
                AUTHENTICATED_GROUP.to_owned(),
            ],
            ..UserInfo::default()
        };
        Self::acting_as(registry, user)
    }
}

/// What a call is about, as the authorizer is asked.
struct Access<'a> {
    verb: &'a str,
    gvr: &'a GroupVersionResource,
    namespace: Option<&'a str>,
    name: &'a str,
    subresource: Option<&'a str>,
    selectors: Option<&'a ListOptions>,
}

impl<'a> Access<'a> {
    fn to(verb: &'a str, target: &'a ResourceRef) -> Self {
        Self {
            verb,
            gvr: &target.gvr,
            namespace: target.namespace.as_deref(),
            name: &target.name,
            subresource: target.subresource.as_deref(),
            selectors: None,
        }
    }

    fn within(verb: &'a str, scope: &'a ResourceScope, selectors: Option<&'a ListOptions>) -> Self {
        Self {
            verb,
            gvr: &scope.gvr,
            namespace: scope.namespace.as_deref(),
            name: "",
            subresource: None,
            selectors,
        }
    }
}

fn object(bytes: Bytes) -> Result<Object> {
    Object::from_bytes(bytes).map_err(Status::internal_error)
}

impl InProcess {
    /// Refuses what the policy does not allow the identity of this client.
    async fn authorize(&self, access: &Access<'_>) -> Result<()> {
        let selectors = access.selectors;
        let field_selector = selectors.and_then(|options| options.field_selector.as_deref());
        let label_selector = selectors.and_then(|options| options.label_selector.as_deref());
        let attributes = Attributes {
            user: &self.user,
            verb: access.verb,
            is_resource_request: true,
            path: "",
            namespace: access.namespace.unwrap_or_default(),
            api_group: &access.gvr.group,
            api_version: &access.gvr.version,
            resource: &access.gvr.resource,
            subresource: access.subresource.unwrap_or_default(),
            name: access.name,
            field_selector: field_selector.unwrap_or_default(),
            label_selector: label_selector.unwrap_or_default(),
        };
        let authorizer = self.registry.authorizer();
        let authorization = settled(|| authorizer.authorize(&attributes)).await?;
        if authorization.is_allowed() {
            return Ok(());
        }
        Err(Status::forbidden(
            &access.gvr.group_resource(),
            access.name,
            forbidden_message(&attributes, &authorization.explanation()),
        ))
    }

    /// Fields the component writes are recorded under its name without `system:`.
    fn write_options(&self, options: &WriteOptions) -> registry::WriteOptions {
        let name = &self.user.name;
        registry::WriteOptions {
            dry_run: options.dry_run,
            field_manager: options.field_manager.clone(),
            field_validation: FieldValidation::Ignore,
            client: Some(name.strip_prefix("system:").unwrap_or(name).to_owned()),
            alias: None,
        }
    }
}

fn list_options(options: &ListOptions) -> registry::ListOptions {
    registry::ListOptions {
        label_selector: options.label_selector.clone(),
        field_selector: options.field_selector.clone(),
        limit: options.limit.map(i64::from),
        continue_token: options.continue_token.clone(),
        resource_version: options.resource_version.clone(),
        resource_version_match: options
            .resource_version_match
            .map(|m| m.as_str().to_owned()),
        ..registry::ListOptions::default()
    }
}

struct Events(mpsc::Receiver<Result<WatchEvent>>);

impl Stream for Events {
    type Item = Result<WatchEvent>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

fn convert(event: registry::WatchEvent) -> Result<WatchEvent> {
    Ok(match event {
        registry::WatchEvent::Added(bytes) => WatchEvent::Added(object(bytes)?),
        registry::WatchEvent::Modified(bytes) => WatchEvent::Modified(object(bytes)?),
        registry::WatchEvent::Deleted(bytes) => WatchEvent::Deleted(object(bytes)?),
        registry::WatchEvent::Bookmark { revision, .. } => WatchEvent::Bookmark {
            resource_version: revision.to_string(),
        },
        registry::WatchEvent::Error(status) => return Err(status),
    })
}

impl Client for InProcess {
    fn request_bookmarks(&self) {
        self.bookmark_requests.send_replace(());
    }

    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move {
            self.authorize(&Access::to("get", target)).await?;
            object(self.registry.get(target)?)
        })
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        Box::pin(async move {
            self.authorize(&Access::within("list", scope, Some(options)))
                .await?;
            let list = self.registry.list(scope, &list_options(options))?;
            Ok(ObjectList {
                resource_version: list.revision.to_string(),
                continue_token: list.continue_token,
                remaining_item_count: list.remaining,
                items: list.items.into_iter().map(object).collect::<Result<_>>()?,
            })
        })
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        Box::pin(async move {
            let selectors = ListOptions {
                label_selector: options.label_selector.clone(),
                field_selector: options.field_selector.clone(),
                ..ListOptions::default()
            };
            self.authorize(&Access::within("watch", scope, Some(&selectors)))
                .await?;
            let options = registry::ListOptions {
                label_selector: options.label_selector.clone(),
                field_selector: options.field_selector.clone(),
                resource_version: options.resource_version.clone(),
                allow_watch_bookmarks: options.allow_bookmarks,
                ..registry::ListOptions::default()
            };
            let bookmark_requests = self.bookmark_requests.subscribe();
            let mut watch = self.registry.watch(scope, &options).await?;
            watch.bookmark_on(bookmark_requests);
            let (sender, receiver) = mpsc::channel(WATCH_BUFFER);
            tokio::spawn(async move {
                loop {
                    let event = tokio::select! {
                        event = watch.next() => event,
                        () = sender.closed() => return,
                    };
                    let Some(event) = event else { return };
                    let event = convert(event);
                    let last = event.is_err();
                    if sender.send(event).await.is_err() || last {
                        return;
                    }
                }
            });
            Ok(Box::pin(Events(receiver)) as WatchStream)
        })
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move {
            self.authorize(&Access::within("create", scope, None))
                .await?;
            let options = self.write_options(options);
            let written = self
                .registry
                .create(&self.user, scope, &body, &options)
                .await?;
            object(written.object)
        })
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes>> {
        Box::pin(async move {
            self.authorize(&Access::to("create", target)).await?;
            let options = self.write_options(options);
            let written = self
                .registry
                .create_subresource(&self.user, target, &body, &options)
                .await?;
            Ok(written.object)
        })
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move {
            self.authorize(&Access::to("update", target)).await?;
            let options = self.write_options(options);
            let written = self
                .registry
                .update(&self.user, target, &body, &options)
                .await?;
            object(written.object)
        })
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move {
            self.authorize(&Access::to("patch", target)).await?;
            let options = self.write_options(options);
            let (content_type, force) = match patch.patch_type {
                PatchType::Json => (JSON_PATCH, None),
                PatchType::Merge => (MERGE_PATCH, None),
                PatchType::StrategicMerge => (STRATEGIC_MERGE_PATCH, None),
                PatchType::Apply => (APPLY_PATCH_YAML, Some(patch.force)),
            };
            let written = self
                .registry
                .patch(
                    &self.user,
                    target,
                    content_type,
                    &patch.body,
                    force,
                    &options,
                )
                .await?;
            object(written.object)
        })
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>>> {
        Box::pin(async move {
            self.authorize(&Access::to("delete", target)).await?;
            let deleted = self.registry.delete(&self.user, target, options).await?;
            if deleted.pending {
                return object(deleted.object).map(Some);
            }
            Ok(None)
        })
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.authorize(&Access::within("deletecollection", scope, Some(selection)))
                .await?;
            self.registry
                .delete_collection(&self.user, scope, &list_options(selection), options)
                .await?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Arc;

    use serde_json::{Value, json};
    use v8s_api::ident::GroupVersionResource;
    use v8s_store::{Config, Memory, Store};

    use super::*;

    static CONFIGMAPS: GroupVersionResource =
        GroupVersionResource::from_static("", "v1", "configmaps");

    async fn registry() -> Registry {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        registry
    }

    async fn client() -> Arc<dyn Client> {
        Arc::new(InProcess::new(registry().await, "system:test"))
    }

    fn config_map(name: &str) -> Bytes {
        json!({"metadata": {"name": name}}).to_string().into()
    }

    #[tokio::test]
    async fn a_service_account_does_only_what_its_roles_allow() {
        let registry = registry().await;
        let root = InProcess::new(registry.clone(), "system:test");
        let roles = GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", "roles");
        let bindings =
            GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", "rolebindings");
        let options = WriteOptions::default();
        let role = json!({
            "metadata": {"name": "writer"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["create"]}],
        });
        let binding = json!({
            "metadata": {"name": "writer"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "writer"},
            "subjects": [{"kind": "ServiceAccount", "namespace": "kube-system", "name": "writer"}],
        });
        let scope = ResourceScope::namespaced(roles, "default");
        root.create(&scope, role.to_string().into(), &options)
            .await
            .unwrap();
        let scope = ResourceScope::namespaced(bindings, "default");
        root.create(&scope, binding.to_string().into(), &options)
            .await
            .unwrap();

        let writer = InProcess::service_account(registry, "kube-system", "writer");
        let allowed = ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
        writer
            .create(&allowed, config_map("a"), &options)
            .await
            .unwrap();

        let elsewhere = ResourceScope::namespaced(CONFIGMAPS.clone(), "kube-system");
        let refused = writer
            .create(&elsewhere, config_map("a"), &options)
            .await
            .unwrap_err();
        assert_eq!(refused.code, 403);
        assert!(refused.message.starts_with(
            "configmaps is forbidden: User \"system:serviceaccount:kube-system:writer\" cannot \
             create resource \"configmaps\" in API group \"\" in the namespace \"kube-system\""
        ));
        let target = allowed.object("a");
        assert_eq!(writer.get(&target).await.unwrap_err().code, 403);
        let deleted = writer.delete(&target, &DeleteOptions::default()).await;
        assert_eq!(deleted.unwrap_err().code, 403);
        let listed = writer.list(&allowed, &ListOptions::default()).await;
        assert_eq!(listed.unwrap_err().code, 403);
        assert!(root.get(&target).await.is_ok());
    }

    fn code<T>(result: Result<T>) -> u16 {
        result.err().map_or(200, |status| status.code)
    }

    #[tokio::test]
    async fn a_controller_cannot_act_outside_the_role_of_its_account() {
        let registry = registry().await;
        let controller = |name| InProcess::service_account(registry.clone(), "kube-system", name);
        let secrets = GroupVersionResource::from_static("", "v1", "secrets");
        let secrets = ResourceScope::namespaced(secrets, "default");
        let config_maps = ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
        let (options, all) = (WriteOptions::default(), ListOptions::default());
        let gone = DeleteOptions::default();
        let root = InProcess::new(registry.clone(), "system:test");
        root.create(&config_maps, config_map("a"), &options)
            .await
            .unwrap();

        let quota = controller("resourcequota-controller");
        assert_eq!(code(quota.list(&secrets, &all).await), 200);
        assert_eq!(code(quota.get(&config_maps.object("a")).await), 403);
        assert_eq!(
            code(quota.delete(&config_maps.object("a"), &gone).await),
            403
        );

        let aggregation = controller("clusterrole-aggregation-controller");
        assert_eq!(code(aggregation.list(&secrets, &all).await), 403);
        let bindings = GroupVersionResource::from_static(
            "rbac.authorization.k8s.io",
            "v1",
            "clusterrolebindings",
        );
        let binding = json!({
            "metadata": {"name": "takeover"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                        "name": "cluster-admin"},
            "subjects": [{"kind": "ServiceAccount", "namespace": "kube-system",
                          "name": "clusterrole-aggregation-controller"}],
        });
        let bound = aggregation
            .create(
                &ResourceScope::all(bindings),
                binding.to_string().into(),
                &options,
            )
            .await;
        assert_eq!(code(bound), 403);

        let namespaces = controller("namespace-controller");
        assert_eq!(
            code(
                namespaces
                    .create(&config_maps, config_map("b"), &options)
                    .await
            ),
            403
        );
        assert_eq!(
            code(namespaces.delete(&config_maps.object("a"), &gone).await),
            200
        );

        let manager = InProcess::user(registry.clone(), "system:kube-controller-manager");
        assert_eq!(code(manager.list(&config_maps, &all).await), 200);
        assert_eq!(
            code(
                manager
                    .create(&config_maps, config_map("c"), &options)
                    .await
            ),
            403
        );

        let scheduler = InProcess::user(registry.clone(), "system:kube-scheduler");
        assert_eq!(code(scheduler.list(&secrets, &all).await), 403);

        let server = InProcess::user(registry, "system:apiserver");
        let system = ResourceScope::namespaced(CONFIGMAPS.clone(), "kube-system");
        assert_eq!(
            code(server.get(&system.object("vibernetes-control-ports")).await),
            200
        );
        assert_eq!(
            code(server.get(&system.object("kube-root-ca.crt")).await),
            403
        );
        assert_eq!(
            code(server.create(&system, config_map("other"), &options).await),
            403
        );
        assert_eq!(code(server.list(&secrets, &all).await), 403);
    }

    #[tokio::test]
    async fn the_named_parts_of_the_server_write_only_their_objects() {
        let registry = registry().await;
        let options = WriteOptions::default();
        let secrets = GroupVersionResource::from_static("", "v1", "secrets");
        let secrets = ResourceScope::namespaced(secrets, "kube-system");
        let config_maps = ResourceScope::namespaced(CONFIGMAPS.clone(), "kube-system");
        let mesh = secrets.object("vibernetes-mesh");
        let merge = |patch: Value| Patch::merge(patch.to_string());

        let tokens = InProcess::user(registry.clone(), "vibernetes:join-token");
        let token = json!({"metadata": {"name": "bootstrap-token-abcdef"}});
        let created = tokens
            .create(&secrets, token.to_string().into(), &options)
            .await;
        assert_eq!(code(created), 200);
        assert_eq!(code(tokens.get(&mesh).await), 403);
        let overwritten = tokens
            .update(&mesh, token.to_string().into(), &options)
            .await;
        assert_eq!(code(overwritten), 403);
        let seen = config_maps.object("vibernetes-token-file");
        let noted = tokens
            .patch(&seen, merge(json!({"data": {"abcdef": "1"}})), &options)
            .await;
        assert_eq!(code(noted), 200);
        let other = config_maps.object("vibernetes-control-ports");
        let strayed = tokens
            .patch(&other, merge(json!({"data": {"abcdef": "1"}})), &options)
            .await;
        assert_eq!(code(strayed), 403);

        let labels = InProcess::user(registry.clone(), "vibernetes:server-label");
        let nodes = GroupVersionResource::from_static("", "v1", "nodes");
        let nodes = ResourceScope::all(nodes);
        let node = json!({"metadata": {"name": "a"}});
        let created = labels
            .create(&nodes, node.to_string().into(), &options)
            .await;
        assert_eq!(code(created), 403);
        let deleted = labels
            .delete(&nodes.object("a"), &DeleteOptions::default())
            .await;
        assert_eq!(code(deleted), 403);
        assert_eq!(code(labels.get(&mesh).await), 403);

        let addons = InProcess::user(registry, "vibernetes:addons");
        assert_eq!(code(addons.get(&mesh).await), 403);
        let strayed = addons
            .patch(&seen, merge(json!({"data": {"x": "1"}})), &options)
            .await;
        assert_eq!(code(strayed), 403);
        let roles =
            GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", "clusterroles");
        let admin = ResourceRef::cluster(roles, "cluster-admin");
        let widened = addons
            .patch(&admin, merge(json!({"rules": []})), &options)
            .await;
        assert_eq!(code(widened), 403);
    }

    #[tokio::test]
    async fn a_disabled_cluster_dns_addon_grants_nothing() {
        let registry = registry().await;
        let root = InProcess::new(registry.clone(), "system:test");
        let role = ResourceRef::cluster(
            GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", "clusterroles"),
            "system:coredns",
        );
        let pods = GroupVersionResource::from_static("", "v1", "pods");
        let pods = ResourceScope::all(pods);
        let all = ListOptions::default();
        let coredns = InProcess::service_account(registry.clone(), "kube-system", "coredns");
        assert_eq!(code(root.get(&role).await), 404);
        assert_eq!(code(coredns.list(&pods, &all).await), 403);

        registry.bootstrap_cluster_dns(true).await.unwrap();
        assert_eq!(code(coredns.list(&pods, &all).await), 200);

        registry.bootstrap_cluster_dns(false).await.unwrap();
        assert_eq!(code(root.get(&role).await), 404);
        assert_eq!(code(coredns.list(&pods, &all).await), 403);

        // A role of the name that is not the policy's own is the operator's and stays.
        let own = json!({"metadata": {"name": "system:coredns"}, "rules": []});
        let roles = ResourceScope::all(role.gvr.clone());
        root.create(&roles, own.to_string().into(), &WriteOptions::default())
            .await
            .unwrap();
        registry.bootstrap_cluster_dns(false).await.unwrap();
        assert_eq!(code(root.get(&role).await), 200);
    }

    #[tokio::test]
    async fn manifests_are_applied_by_an_administrator_only_while_they_are_applied() {
        let registry = registry().await;
        let root = InProcess::new(registry.clone(), "system:test");
        let manifests = InProcess::user(registry.clone(), "vibernetes:manifests");
        let roles =
            GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", "clusterroles");
        let bindings = GroupVersionResource::from_static(
            "rbac.authorization.k8s.io",
            "v1",
            "clusterrolebindings",
        );
        let admin = ResourceRef::cluster(roles, "cluster-admin");
        let binding = ResourceRef::cluster(bindings, "vibernetes:manifests");
        assert_eq!(code(manifests.get(&admin).await), 403);

        registry.bootstrap_manifests(true).await.unwrap();
        assert_eq!(code(manifests.get(&admin).await), 200);
        // The next start leaves the grant in place until it is known whether it stays.
        let uid = root.get(&binding).await.unwrap().meta.uid.clone();
        registry.bootstrap().await.unwrap();
        assert_eq!(root.get(&binding).await.unwrap().meta.uid, uid);

        registry.bootstrap_manifests(false).await.unwrap();
        assert_eq!(code(root.get(&binding).await), 404);
        assert_eq!(code(manifests.get(&admin).await), 403);
    }

    #[tokio::test]
    async fn a_user_without_a_role_is_refused() {
        let nobody = InProcess::user(registry().await, "nobody");
        let scope = ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
        let refused = nobody
            .create(&scope, config_map("a"), &WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(refused.code, 403);
        assert_eq!(
            nobody
                .watch(&scope, &WatchOptions::default())
                .await
                .err()
                .map(|status| status.code),
            Some(403)
        );
    }

    #[tokio::test]
    async fn a_requested_bookmark_follows_the_events_before_it() {
        let client = client().await;
        let watch_options = WatchOptions {
            allow_bookmarks: true,
            ..WatchOptions::default()
        };
        let watched = ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
        let elsewhere = ResourceScope::namespaced(CONFIGMAPS.clone(), "kube-system");
        let options = WriteOptions::default();
        let mut events = client.watch(&watched, &watch_options).await.unwrap();
        let mut next = async || {
            let event = poll_fn(|cx| events.as_mut().poll_next(cx)).await;
            event.unwrap().unwrap()
        };
        let revision = |bookmark: WatchEvent| match bookmark {
            WatchEvent::Bookmark { resource_version } => resource_version.parse::<u64>().unwrap(),
            other => panic!("expected a bookmark, got {other:?}"),
        };
        // The initial events, of which there are none, end with one.
        revision(next().await);

        let created = client.create(&watched, config_map("a"), &options).await;
        created.unwrap();
        let created = client.create(&elsewhere, config_map("b"), &options).await;
        let last: u64 = created.unwrap().meta.resource_version.parse().unwrap();
        client.request_bookmarks();
        assert!(matches!(next().await, WatchEvent::Added(object) if &*object.meta.name == "a"));
        assert!(revision(next().await) >= last);
    }

    #[tokio::test]
    async fn components_read_and_write_through_the_registry() {
        let client = client().await;
        let scope = ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
        let options = WriteOptions::default();
        let watch_options = WatchOptions::default();
        let mut events = client.watch(&scope, &watch_options).await.unwrap();

        let body = json!({"metadata": {"name": "a"}, "data": {"k": "v"}}).to_string();
        let created = client.create(&scope, body.into(), &options).await.unwrap();
        assert_eq!(&*created.meta.name, "a");
        assert_eq!(&*created.meta.namespace, "default");
        let invalid = client
            .create(&scope, "{}".into(), &options)
            .await
            .unwrap_err();
        assert!(invalid.is_invalid());

        let at = scope.object("a");
        let patch = Patch::merge(r#"{"data":{"k":null,"n":"1"}}"#);
        let patched = client.patch(&at, patch, &options).await.unwrap();
        assert_eq!(
            patched.decode::<Value>().unwrap()["data"],
            json!({"n": "1"})
        );
        let listed = client.list(&scope, &ListOptions::default()).await.unwrap();
        assert_eq!(listed.items.as_slice(), std::slice::from_ref(&patched));
        assert_eq!(client.get(&at).await.unwrap(), patched);
        assert_eq!(
            client.delete(&at, &DeleteOptions::default()).await.unwrap(),
            None
        );
        assert!(client.get(&at).await.unwrap_err().is_not_found());

        let mut kinds = Vec::new();
        for _ in 0..3 {
            let event = poll_fn(|cx| events.as_mut().poll_next(cx)).await;
            kinds.push(match event.unwrap().unwrap() {
                WatchEvent::Added(_) => "added",
                WatchEvent::Modified(_) => "modified",
                WatchEvent::Deleted(_) => "deleted",
                WatchEvent::Bookmark { .. } => "bookmark",
            });
        }
        assert_eq!(kinds, ["added", "modified", "deleted"]);
    }
}
