//! The [`Client`] the server's own components use: the registry, called directly, with a
//! system identity. Writes take the same path as HTTP requests.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_core::Stream;
use tokio::sync::mpsc;
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, PatchType, Result,
    WatchEvent, WatchOptions, WatchStream, WriteOptions,
};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::patch::{APPLY_PATCH_YAML, JSON_PATCH, MERGE_PATCH, STRATEGIC_MERGE_PATCH};
use v8s_api::status::Status;

use crate::authn::AUTHENTICATED_GROUP;
use crate::authz::node::{NODE_USER_PREFIX, NODES_GROUP};
use crate::registry::{self, FieldValidation, Registry, UserInfo, system_user};

/// Events a consumer may leave unread before the forwarding task waits for it.
const WATCH_BUFFER: usize = 16;

pub struct InProcess {
    registry: Registry,
    user: UserInfo,
}

impl InProcess {
    /// A client acting as the system component `name`.
    #[must_use]
    pub fn new(registry: Registry, name: &str) -> Self {
        Self {
            registry,
            user: system_user(name),
        }
    }

    /// A client acting as the agent of the node `node_name`, for a server that is a node
    /// itself.
    #[must_use]
    pub fn node(registry: Registry, node_name: &str) -> Self {
        Self {
            registry,
            user: UserInfo {
                name: format!("{NODE_USER_PREFIX}{node_name}"),
                groups: vec![NODES_GROUP.to_owned(), AUTHENTICATED_GROUP.to_owned()],
                ..UserInfo::default()
            },
        }
    }

    /// A client acting as the network identity of the node `node_name`: what the service
    /// proxy and the pod network of a server that is a node itself read the cluster with.
    #[must_use]
    pub fn node_network(registry: Registry, node_name: &str) -> Self {
        Self {
            registry,
            user: UserInfo {
                name: format!("system:node-network:{node_name}"),
                groups: vec![
                    "system:node-networks".to_owned(),
                    AUTHENTICATED_GROUP.to_owned(),
                ],
                ..UserInfo::default()
            },
        }
    }
}

fn object(bytes: Bytes) -> Result<Object> {
    Object::from_bytes(bytes).map_err(Status::internal_error)
}

impl InProcess {
    /// Fields the component writes are recorded under its name without `system:`.
    fn write_options(&self, options: &WriteOptions) -> registry::WriteOptions {
        let name = &self.user.name;
        registry::WriteOptions {
            dry_run: options.dry_run,
            field_manager: options.field_manager.clone(),
            field_validation: FieldValidation::Ignore,
            client: Some(name.strip_prefix("system:").unwrap_or(name).to_owned()),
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
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move { object(self.registry.get(target)?) })
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        Box::pin(async move {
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
            let options = registry::ListOptions {
                label_selector: options.label_selector.clone(),
                field_selector: options.field_selector.clone(),
                resource_version: options.resource_version.clone(),
                allow_watch_bookmarks: options.allow_bookmarks,
                ..registry::ListOptions::default()
            };
            let mut watch = self.registry.watch(scope, &options)?;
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
            let options = self.write_options(options);
            self.registry
                .create_subresource(&self.user, target, &body, &options)
                .await
        })
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        Box::pin(async move {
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

    async fn client() -> Arc<dyn Client> {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        Arc::new(InProcess::new(registry, "system:test"))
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
