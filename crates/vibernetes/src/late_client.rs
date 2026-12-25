//! A client of a cluster this machine has not joined yet. Every call fails as one to an
//! API server that cannot be reached, until the join hands over the client it made;
//! from then on that client answers. Nothing else is ever tried: no other credential,
//! no other connection.

use std::sync::OnceLock;

use bytes::Bytes;
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, Result, WatchOptions,
    WatchStream, WriteOptions,
};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::status::Status;

pub struct Late<C> {
    joined: OnceLock<C>,
}

impl<C> Default for Late<C> {
    fn default() -> Self {
        Self {
            joined: OnceLock::new(),
        }
    }
}

impl<C> Late<C> {
    /// Hands over the client of the cluster. The first one handed over stays.
    pub fn fill(&self, client: C) {
        let _ = self.joined.set(client);
    }
}

fn not_joined<'a, T: Send + 'a>() -> BoxFuture<'a, Result<T>> {
    Box::pin(async {
        Err(Status::service_unavailable(
            "this node has not joined the cluster yet",
        ))
    })
}

impl<C: Client> Client for Late<C> {
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
        match self.joined.get() {
            Some(client) => client.get(target),
            None => not_joined(),
        }
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        match self.joined.get() {
            Some(client) => client.list(scope, options),
            None => not_joined(),
        }
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        match self.joined.get() {
            Some(client) => client.watch(scope, options),
            None => not_joined(),
        }
    }

    fn list_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        match self.joined.get() {
            Some(client) => client.list_metadata(scope, options),
            None => not_joined(),
        }
    }

    fn watch_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        match self.joined.get() {
            Some(client) => client.watch_metadata(scope, options),
            None => not_joined(),
        }
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        match self.joined.get() {
            Some(client) => client.create(scope, body, options),
            None => not_joined(),
        }
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes>> {
        match self.joined.get() {
            Some(client) => client.create_subresource(target, body, options),
            None => not_joined(),
        }
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        match self.joined.get() {
            Some(client) => client.update(target, body, options),
            None => not_joined(),
        }
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        match self.joined.get() {
            Some(client) => client.patch(target, patch, options),
            None => not_joined(),
        }
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>>> {
        match self.joined.get() {
            Some(client) => client.delete(target, options),
            None => not_joined(),
        }
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<()>> {
        match self.joined.get() {
            Some(client) => client.delete_collection(scope, selection, options),
            None => not_joined(),
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::client::fake::FakeClient;
    use v8s_api::ident::GroupVersionResource;
    use v8s_api::status::Reason;

    use super::*;

    #[tokio::test]
    async fn calls_fail_until_the_client_is_handed_over_and_reach_it_after() {
        let nodes = ResourceScope::all(GroupVersionResource::from_static("", "v1", "nodes"));
        let late = Late::default();
        let before = late
            .list(&nodes, &ListOptions::default())
            .await
            .unwrap_err();
        assert_eq!(before.reason, Reason::ServiceUnavailable);
        let before = late
            .create(&nodes, Bytes::from_static(b"{}"), &WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(before.reason, Reason::ServiceUnavailable);

        late.fill(FakeClient::new());
        let after = late.list(&nodes, &ListOptions::default()).await.unwrap();
        assert!(after.items.is_empty());
    }
}
