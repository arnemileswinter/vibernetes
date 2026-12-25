//! Which objects belong to a controller: adoption of matching orphans, release of owned
//! objects that stopped matching.

use serde_json::{Value, json};
use tokio::sync::OnceCell;
use v8s_api::client::{Client, Object, Patch, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::meta::ObjectMeta;

use super::Error;

/// A controller object as its dependents refer to it.
#[derive(Clone, Copy)]
pub struct Owner<'a> {
    pub resource: &'a GroupVersionResource,
    pub api_version: &'a str,
    pub kind: &'a str,
    pub meta: &'a ObjectMeta,
}

impl Owner<'_> {
    /// The owner reference that marks a dependent as controlled by this object.
    #[must_use]
    pub fn controller_reference(&self) -> Value {
        json!({
            "apiVersion": self.api_version,
            "kind": self.kind,
            "name": &*self.meta.name,
            "uid": &*self.meta.uid,
            "controller": true,
            "blockOwnerDeletion": true,
        })
    }

    pub(crate) fn target(&self) -> ResourceRef {
        object_ref(self.resource, self.meta)
    }
}

pub(crate) fn object_ref(resource: &GroupVersionResource, meta: &ObjectMeta) -> ResourceRef {
    if meta.namespace.is_empty() {
        ResourceRef::cluster(resource.clone(), &*meta.name)
    } else {
        ResourceRef::namespaced(resource.clone(), &*meta.namespace, &*meta.name)
    }
}

/// Whether `meta` is controlled by the object with `uid`.
#[must_use]
pub fn is_controlled_by(meta: &ObjectMeta, uid: &str) -> bool {
    meta.controller().is_some_and(|owner| &*owner.uid == uid)
}

/// Claims dependents of one resource for one owner.
pub struct RefManager<'a> {
    client: &'a dyn Client,
    owner: Owner<'a>,
    dependents: &'a GroupVersionResource,
    /// Added on adoption, removed on release.
    finalizers: &'a [&'a str],
    can_adopt: OnceCell<Result<(), String>>,
}

impl<'a> RefManager<'a> {
    #[must_use]
    pub fn new(
        client: &'a dyn Client,
        owner: Owner<'a>,
        dependents: &'a GroupVersionResource,
    ) -> Self {
        Self {
            client,
            owner,
            dependents,
            finalizers: &[],
            can_adopt: OnceCell::new(),
        }
    }

    #[must_use]
    pub fn with_finalizers(mut self, finalizers: &'a [&'a str]) -> Self {
        self.finalizers = finalizers;
        self
    }

    /// Returns the objects that belong to the owner: those it controls and `matches`, plus
    /// matching orphans, which it adopts. Controlled objects that do not match are released.
    /// An owner that is being deleted neither adopts nor releases.
    ///
    /// # Errors
    /// The first failure, after every object was tried.
    pub async fn claim(
        &self,
        objects: Vec<Object>,
        matches: impl Fn(&Object) -> bool,
    ) -> Result<Vec<Object>, Error> {
        let mut claimed = Vec::with_capacity(objects.len());
        let mut failure = None;
        for object in objects {
            match self.claim_one(object, &matches).await {
                Ok(Some(object)) => claimed.push(object),
                Ok(None) => {}
                Err(error) => failure = failure.or(Some(error)),
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(claimed),
        }
    }

    async fn claim_one(
        &self,
        object: Object,
        matches: &impl Fn(&Object) -> bool,
    ) -> Result<Option<Object>, Error> {
        let owner = self.owner.meta;
        if let Some(controller) = object.meta.controller() {
            if controller.uid != owner.uid {
                return Ok(None);
            }
            if matches(&object) {
                return Ok(Some(object));
            }
            if !owner.is_deleting() {
                self.release(&object).await?;
            }
            return Ok(None);
        }
        if owner.is_deleting() || !matches(&object) || object.meta.is_deleting() {
            return Ok(None);
        }
        if !owner.namespace.is_empty() && owner.namespace != object.meta.namespace {
            return Ok(None);
        }
        self.adopt(&object).await
    }

    /// Adoption is allowed only if the owner, read afresh, is still the same object and not
    /// being deleted: the cached owner may be a deleted one whose name was reused.
    async fn check_can_adopt(&self) -> Result<(), Error> {
        let owner = &self.owner;
        let verdict = self
            .can_adopt
            .get_or_try_init(|| async {
                let fresh = self.client.get(&owner.target()).await?;
                let name = format!(
                    "{} {}/{}",
                    owner.kind, owner.meta.namespace, owner.meta.name
                );
                Ok::<_, Error>(if fresh.meta.uid != owner.meta.uid {
                    Err(format!(
                        "original {name} is gone: got uid {}, wanted {}",
                        fresh.meta.uid, owner.meta.uid
                    ))
                } else if let Some(deleted) = fresh.meta.deletion_timestamp {
                    Err(format!("{name} has just been deleted at {deleted}"))
                } else {
                    Ok(())
                })
            })
            .await?;
        verdict.clone().map_err(Error::Invalid)
    }

    /// The dependent as the API has it now, with its owner references and finalizers.
    async fn fresh(
        &self,
        cached: &Object,
    ) -> Result<Option<(Object, Vec<Value>, Vec<Value>)>, Error> {
        let target = object_ref(self.dependents, &cached.meta);
        let fresh = match self.client.get(&target).await {
            Ok(fresh) if fresh.meta.uid == cached.meta.uid => fresh,
            Ok(_) => return Ok(None),
            Err(status) if status.is_not_found() => return Ok(None),
            Err(status) => return Err(status.into()),
        };
        let mut value: Value = fresh.decode()?;
        let mut list = |field: &str| match value.pointer_mut(&format!("/metadata/{field}")) {
            Some(Value::Array(items)) => std::mem::take(items),
            _ => Vec::new(),
        };
        let owners = list("ownerReferences");
        let finalizers = list("finalizers");
        Ok(Some((fresh, owners, finalizers)))
    }

    async fn write(
        &self,
        fresh: &Object,
        owners: Vec<Value>,
        finalizers: Vec<Value>,
    ) -> Result<Option<Object>, Error> {
        let patch = json!({"metadata": {
            "uid": &*fresh.meta.uid,
            "resourceVersion": &*fresh.meta.resource_version,
            "ownerReferences": owners,
            "finalizers": finalizers,
        }});
        let target = object_ref(self.dependents, &fresh.meta);
        match self
            .client
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
        {
            Ok(object) => Ok(Some(object)),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(status.into()),
        }
    }

    async fn adopt(&self, object: &Object) -> Result<Option<Object>, Error> {
        self.check_can_adopt().await.map_err(|error| {
            Error::Invalid(format!(
                "can't adopt {} {}/{} ({}): {error}",
                object.meta.kind, object.meta.namespace, object.meta.name, object.meta.uid
            ))
        })?;
        let Some((fresh, mut owners, mut finalizers)) = self.fresh(object).await? else {
            return Ok(None);
        };
        if fresh.meta.controller().is_some() || fresh.meta.is_deleting() {
            return Ok(None);
        }
        owners.retain(|owner| owner["uid"] != *self.owner.meta.uid);
        owners.push(self.owner.controller_reference());
        for finalizer in self.finalizers {
            if !finalizers.iter().any(|present| present == finalizer) {
                finalizers.push((*finalizer).into());
            }
        }
        self.write(&fresh, owners, finalizers).await
    }

    async fn release(&self, object: &Object) -> Result<(), Error> {
        let Some((fresh, mut owners, mut finalizers)) = self.fresh(object).await? else {
            return Ok(());
        };
        owners.retain(|owner| owner["uid"] != *self.owner.meta.uid);
        finalizers.retain(|present| !self.finalizers.iter().any(|ours| present == ours));
        match self.write(&fresh, owners, finalizers).await {
            Ok(_) => Ok(()),
            // The object changed identity or lost the reference on its own.
            Err(Error::Api(status)) if status.is_invalid() => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;
    use v8s_api::client::fake::FakeClient;
    use v8s_api::client::{DeleteOptions, PropagationPolicy};
    use v8s_api::ident::ResourceScope;

    use super::*;
    use crate::framework::resource::{PODS, REPLICA_SETS};

    async fn create(client: &FakeClient, gvr: &GroupVersionResource, body: Value) -> Object {
        let scope = ResourceScope::namespaced(gvr.clone(), "ns");
        client
            .create(
                &scope,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap()
    }

    async fn pod(client: &FakeClient, name: &str, app: &str, owner: Option<Value>) -> Object {
        let owners: Vec<Value> = owner.into_iter().collect();
        create(
            client,
            &PODS,
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {
                "name": name, "labels": {"app": app}, "ownerReferences": owners,
            }}),
        )
        .await
    }

    async fn replica_set(client: &FakeClient, name: &str) -> Object {
        create(
            client,
            &REPLICA_SETS,
            json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {"name": name}}),
        )
        .await
    }

    fn owner(object: &Object) -> Owner<'_> {
        Owner {
            resource: &REPLICA_SETS,
            api_version: "apps/v1",
            kind: "ReplicaSet",
            meta: &object.meta,
        }
    }

    fn names(objects: &[Object]) -> Vec<&str> {
        objects.iter().map(|object| &*object.meta.name).collect()
    }

    fn matches_app(object: &Object) -> bool {
        object.meta.labels.get("app") == Some("web")
    }

    #[tokio::test]
    async fn claims_owned_and_orphans_and_releases_what_no_longer_matches() {
        let client = Arc::new(FakeClient::new());
        let rs = replica_set(&client, "rs").await;
        let other = replica_set(&client, "other").await;
        let ours = owner(&rs).controller_reference();
        let theirs = owner(&other).controller_reference();

        let pods = vec![
            pod(&client, "owned-matching", "web", Some(ours.clone())).await,
            pod(&client, "owned-not-matching", "db", Some(ours)).await,
            pod(&client, "orphan-matching", "web", None).await,
            pod(&client, "orphan-not-matching", "db", None).await,
            pod(&client, "foreign-matching", "web", Some(theirs)).await,
        ];
        let manager =
            RefManager::new(&*client, owner(&rs), &PODS).with_finalizers(&["example.com/track"]);
        let claimed = manager.claim(pods, matches_app).await.unwrap();
        assert_eq!(names(&claimed), ["owned-matching", "orphan-matching"]);

        let adopted = &claimed[1];
        let controller = adopted.meta.controller().unwrap();
        assert_eq!(controller.uid, rs.meta.uid);
        assert!(controller.block_owner_deletion);
        assert_eq!(&*adopted.meta.finalizers, ["example.com/track".into()]);

        let get = |name: &'static str| {
            let client = client.clone();
            async move {
                client
                    .get(&ResourceRef::namespaced(PODS.clone(), "ns", name))
                    .await
                    .unwrap()
            }
        };
        assert!(
            get("owned-not-matching")
                .await
                .meta
                .owner_references
                .is_empty()
        );
        assert!(get("orphan-not-matching").await.meta.controller().is_none());
        assert_eq!(
            get("foreign-matching").await.meta.controller().unwrap().uid,
            other.meta.uid
        );
    }

    #[tokio::test]
    async fn release_keeps_other_owners_and_drops_our_finalizers() {
        let client = Arc::new(FakeClient::new());
        let rs = replica_set(&client, "rs").await;
        let mut ours = owner(&rs).controller_reference();
        ours["controller"] = true.into();
        let pod = create(
            &client,
            &PODS,
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {
                "name": "p", "labels": {"app": "db"},
                "finalizers": ["example.com/track", "example.com/keep"],
                "ownerReferences": [
                    {"apiVersion": "v1", "kind": "Other", "name": "o", "uid": "other-uid"},
                    ours,
                ],
            }}),
        )
        .await;
        let manager =
            RefManager::new(&*client, owner(&rs), &PODS).with_finalizers(&["example.com/track"]);
        assert!(
            manager
                .claim(vec![pod], matches_app)
                .await
                .unwrap()
                .is_empty()
        );

        let released = client
            .get(&ResourceRef::namespaced(PODS.clone(), "ns", "p"))
            .await
            .unwrap();
        assert_eq!(released.meta.owner_references.len(), 1);
        assert_eq!(&*released.meta.owner_references[0].uid, "other-uid");
        assert_eq!(&*released.meta.finalizers, ["example.com/keep".into()]);
    }

    #[tokio::test]
    async fn a_deleted_or_replaced_owner_does_not_adopt() {
        let client = Arc::new(FakeClient::new());
        let rs = replica_set(&client, "rs").await;
        let orphan = pod(&client, "orphan", "web", None).await;

        // Same name, new identity.
        let target = ResourceRef::namespaced(REPLICA_SETS.clone(), "ns", "rs");
        client
            .delete(&target, &DeleteOptions::default())
            .await
            .unwrap();
        let replacement = replica_set(&client, "rs").await;
        let error = RefManager::new(&*client, owner(&rs), &PODS)
            .claim(vec![orphan.clone()], matches_app)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("is gone"), "{error}");

        // Deleted since the controller cached it.
        let options = DeleteOptions {
            propagation_policy: Some(PropagationPolicy::Foreground),
            ..DeleteOptions::default()
        };
        client.delete(&target, &options).await.unwrap();
        let error = RefManager::new(&*client, owner(&replacement), &PODS)
            .claim(vec![orphan.clone()], matches_app)
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("has just been deleted"),
            "{error}"
        );

        // An owner that knows it is being deleted does not even ask, and does not release.
        let deleting = client.get(&target).await.unwrap();
        let owned = pod(
            &client,
            "owned",
            "db",
            Some(owner(&deleting).controller_reference()),
        )
        .await;
        let claimed = RefManager::new(&*client, owner(&deleting), &PODS)
            .claim(vec![orphan, owned], matches_app)
            .await
            .unwrap();
        assert!(claimed.is_empty());
        let owned = client
            .get(&ResourceRef::namespaced(PODS.clone(), "ns", "owned"))
            .await
            .unwrap();
        assert!(owned.meta.controller().is_some());
    }

    #[tokio::test]
    async fn vanished_and_deleting_orphans_are_skipped() {
        let client = Arc::new(FakeClient::new());
        let rs = replica_set(&client, "rs").await;
        let gone = pod(&client, "gone", "web", None).await;
        client
            .delete(
                &ResourceRef::namespaced(PODS.clone(), "ns", "gone"),
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        let claimed = RefManager::new(&*client, owner(&rs), &PODS)
            .claim(vec![gone], matches_app)
            .await
            .unwrap();
        assert!(claimed.is_empty());
    }
}
