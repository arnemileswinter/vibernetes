//! What every [`Client`] implementation must do alike, as one executable description.
//!
//! The in-memory, in-process and HTTP clients each run [`check`] in their tests. It uses
//! only ConfigMaps in one namespace and only behaviour that needs no schema, so it holds
//! for a server with or without validation, and it removes what it creates.

use std::future::poll_fn;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};

use super::{
    Client, DeleteOptions, ListOptions, Object, Patch, Preconditions, WatchEvent, WatchOptions,
    WatchStream, WriteOptions,
};
use crate::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use crate::status::Status;

const CONFIG_MAPS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "configmaps");
const LABEL: &str = "client-conformance";
const EVENT_TIMEOUT: Duration = Duration::from_secs(10);

/// A deviation, naming the expectation that did not hold.
pub type Deviation = String;

macro_rules! expect {
    ($condition:expr, $($what:tt)+) => {
        if !$condition {
            return Err(format!($($what)+));
        }
    };
}

struct Suite<'a> {
    client: &'a dyn Client,
    scope: ResourceScope,
    /// Distinguishes this run's objects from anything else in the namespace.
    run: String,
}

fn body(value: &Value) -> Bytes {
    value.to_string().into()
}

fn failed(what: &str) -> impl FnOnce(Status) -> Deviation + '_ {
    move |status| format!("{what}: {} ({})", status.message, status.code)
}

fn revision(object: &Object) -> Result<u64, Deviation> {
    object.meta.resource_version.parse().map_err(|_| {
        format!(
            "resourceVersion {:?} is not a number",
            object.meta.resource_version
        )
    })
}

async fn next(stream: &mut WatchStream) -> Result<WatchEvent, Deviation> {
    let event = tokio::time::timeout(EVENT_TIMEOUT, poll_fn(|cx| stream.as_mut().poll_next(cx)));
    match event.await {
        Err(_) => Err("no watch event arrived".to_owned()),
        Ok(None) => Err("the watch ended".to_owned()),
        Ok(Some(Err(status))) => Err(failed("watch event")(status)),
        Ok(Some(Ok(event))) => Ok(event),
    }
}

/// The next event that is not a bookmark, as (type, name, revision).
async fn next_change(stream: &mut WatchStream) -> Result<(&'static str, String, u64), Deviation> {
    loop {
        let (kind, object) = match next(stream).await? {
            WatchEvent::Added(object) => ("ADDED", object),
            WatchEvent::Modified(object) => ("MODIFIED", object),
            WatchEvent::Deleted(object) => ("DELETED", object),
            WatchEvent::Bookmark { .. } => continue,
        };
        return Ok((kind, object.meta.name.to_string(), revision(&object)?));
    }
}

impl Suite<'_> {
    fn name(&self, suffix: &str) -> String {
        format!("{}-{suffix}", self.run)
    }

    fn target(&self, suffix: &str) -> ResourceRef {
        self.scope.object(self.name(suffix))
    }

    fn selector(&self) -> String {
        format!("{LABEL}={}", self.run)
    }

    fn config_map(&self, suffix: &str, data: &str) -> Value {
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": self.name(suffix),
                "labels": {LABEL: self.run, "item": suffix},
            },
            "data": {"key": data},
        })
    }

    async fn create(&self, suffix: &str) -> Result<Object, Deviation> {
        self.client
            .create(
                &self.scope,
                body(&self.config_map(suffix, "1")),
                &WriteOptions::default(),
            )
            .await
            .map_err(failed("create"))
    }

    async fn list(&self, options: ListOptions) -> Result<super::ObjectList, Deviation> {
        self.client
            .list(&self.scope, &options)
            .await
            .map_err(failed("list"))
    }

    fn selected(&self) -> ListOptions {
        ListOptions {
            label_selector: Some(self.selector()),
            ..ListOptions::default()
        }
    }

    async fn create_and_get(&self) -> Result<(), Deviation> {
        let created = self.create("a").await?;
        expect!(!created.meta.uid.is_empty(), "create: no uid");
        expect!(
            created.meta.creation_timestamp.is_some(),
            "create: no creationTimestamp"
        );
        expect!(
            *created.meta.name == *self.name("a"),
            "create: name changed"
        );
        revision(&created)?;

        let fetched = self
            .client
            .get(&self.target("a"))
            .await
            .map_err(failed("get"))?;
        expect!(
            fetched.meta == created.meta,
            "get: metadata differs from what create returned"
        );
        let data: Value = fetched.decode().map_err(|e| e.to_string())?;
        expect!(data["data"]["key"] == "1", "get: data lost");

        let again = self
            .client
            .create(
                &self.scope,
                body(&self.config_map("a", "1")),
                &WriteOptions::default(),
            )
            .await;
        expect!(
            again.as_ref().is_err_and(Status::is_already_exists),
            "create of an existing name: {again:?}"
        );
        let missing = self.client.get(&self.target("missing")).await;
        expect!(
            missing.as_ref().is_err_and(Status::is_not_found),
            "get of a missing object: {missing:?}"
        );

        let generated = json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"generateName": self.name("gen-"), "labels": {LABEL: self.run}}});
        let generated = self
            .client
            .create(&self.scope, body(&generated), &WriteOptions::default())
            .await
            .map_err(failed("create with generateName"))?;
        expect!(
            generated.meta.name.starts_with(&self.name("gen-"))
                && generated.meta.name.len() > self.name("gen-").len(),
            "generateName: got {:?}",
            generated.meta.name
        );
        Ok(())
    }

    async fn update_and_patch(&self) -> Result<(), Deviation> {
        let target = self.target("a");
        let current = self.client.get(&target).await.map_err(failed("get"))?;
        let mut changed: Value = current.decode().map_err(|e| e.to_string())?;
        changed["data"]["key"] = "2".into();
        let updated = self
            .client
            .update(&target, body(&changed), &WriteOptions::default())
            .await
            .map_err(failed("update"))?;
        expect!(
            revision(&updated)? > revision(&current)?,
            "update: revision did not grow"
        );
        expect!(updated.meta.uid == current.meta.uid, "update: uid changed");

        // `changed` still carries the revision the first update replaced.
        let stale = self
            .client
            .update(&target, body(&changed), &WriteOptions::default())
            .await;
        expect!(
            stale.as_ref().is_err_and(Status::is_conflict),
            "update with a stale resourceVersion: {stale:?}"
        );

        let patch = Patch::merge(
            r#"{"data":{"key":null,"other":"3"},"metadata":{"labels":{"patched":"yes"}}}"#,
        );
        let patched = self
            .client
            .patch(&target, patch, &WriteOptions::default())
            .await
            .map_err(failed("merge patch"))?;
        let value: Value = patched.decode().map_err(|e| e.to_string())?;
        expect!(
            value["data"] == json!({"other": "3"}),
            "merge patch: data is {}",
            value["data"]
        );
        expect!(
            patched.meta.labels.get("patched") == Some("yes")
                && patched.meta.labels.get(LABEL) == Some(&self.run),
            "merge patch: labels are {:?}",
            patched.meta.labels
        );
        let missing = self
            .client
            .patch(
                &self.target("missing"),
                Patch::merge("{}"),
                &WriteOptions::default(),
            )
            .await;
        expect!(
            missing.as_ref().is_err_and(Status::is_not_found),
            "patch of a missing object: {missing:?}"
        );
        Ok(())
    }

    async fn list_selects_and_pages(&self) -> Result<(), Deviation> {
        for suffix in ["b", "c", "d"] {
            self.create(suffix).await?;
        }
        let all = self.list(self.selected()).await?;
        expect!(
            all.items.len() >= 4,
            "list: {} of at least 4 items",
            all.items.len()
        );
        expect!(
            all.continue_token.is_none(),
            "list without a limit has a continue token"
        );
        let list_revision: u64 = all
            .resource_version
            .parse()
            .map_err(|_| format!("list resourceVersion {:?}", all.resource_version))?;
        for item in &all.items {
            expect!(
                revision(item)? <= list_revision,
                "list: item newer than the list"
            );
        }

        let one = self
            .list(ListOptions {
                label_selector: Some(format!("{},item in (c)", self.selector())),
                ..ListOptions::default()
            })
            .await?;
        expect!(
            one.items.len() == 1 && *one.items[0].meta.name == *self.name("c"),
            "list with a set selector: {} items",
            one.items.len()
        );

        let mut names = Vec::new();
        let mut options = ListOptions {
            limit: Some(2),
            ..self.selected()
        };
        loop {
            let page = self.list(options.clone()).await?;
            expect!(
                page.items.len() <= 2,
                "list: page of {} with limit 2",
                page.items.len()
            );
            names.extend(page.items.iter().map(|o| o.meta.name.to_string()));
            match page.continue_token {
                Some(token) => options.continue_token = Some(token),
                None => break,
            }
        }
        let mut expected: Vec<_> = all.items.iter().map(|o| o.meta.name.to_string()).collect();
        expected.sort();
        names.sort();
        expect!(
            names == expected,
            "paged list: {names:?} instead of {expected:?}"
        );
        Ok(())
    }

    async fn watch_follows_changes(&self) -> Result<(), Deviation> {
        let options = WatchOptions {
            label_selector: Some(format!("{},item=w", self.selector())),
            ..WatchOptions::default()
        };
        let from = self.list(self.selected()).await?.resource_version;
        let mut resumed = self
            .client
            .watch(
                &self.scope,
                &WatchOptions {
                    resource_version: Some(from),
                    allow_bookmarks: true,
                    ..options.clone()
                },
            )
            .await
            .map_err(failed("watch from a revision"))?;

        let created = self.create("w").await?;
        let target = self.target("w");
        let patched = self
            .client
            .patch(
                &target,
                Patch::merge(r#"{"data":{"key":"2"}}"#),
                &WriteOptions::default(),
            )
            .await
            .map_err(failed("patch"))?;

        // The state when a watch without a revision starts comes first, as an addition.
        let mut fresh = self
            .client
            .watch(&self.scope, &options)
            .await
            .map_err(failed("watch from nothing"))?;
        let name = self.name("w");
        let first = next_change(&mut fresh).await?;
        expect!(
            first == ("ADDED", name.clone(), revision(&patched)?),
            "watch from nothing starts with {first:?}"
        );

        let gone = self
            .client
            .delete(&target, &DeleteOptions::default())
            .await
            .map_err(failed("delete"))?;
        expect!(gone.is_none(), "delete without finalizers left the object");

        let seen = [
            next_change(&mut resumed).await?,
            next_change(&mut resumed).await?,
            next_change(&mut resumed).await?,
        ];
        expect!(
            seen[0] == ("ADDED", name.clone(), revision(&created)?)
                && seen[1] == ("MODIFIED", name.clone(), revision(&patched)?)
                && seen[2].0 == "DELETED"
                && seen[2].1 == name
                && seen[2].2 > seen[1].2,
            "resumed watch saw {seen:?}"
        );
        let last = next_change(&mut fresh).await?;
        expect!(
            last == seen[2],
            "the second watch saw {last:?} for the deletion"
        );
        Ok(())
    }

    async fn metadata_only(&self) -> Result<(), Deviation> {
        let list = self
            .client
            .list_metadata(&self.scope, &self.selected())
            .await
            .map_err(failed("metadata list"))?;
        expect!(!list.items.is_empty(), "metadata list is empty");
        for item in &list.items {
            let value: Value = item.decode().map_err(|e| e.to_string())?;
            expect!(
                value.get("data").is_none() && !item.meta.uid.is_empty(),
                "metadata list item is {value}"
            );
        }
        let mut events = self
            .client
            .watch_metadata(
                &self.scope,
                &WatchOptions {
                    label_selector: Some(self.selector()),
                    resource_version: Some(list.resource_version),
                    allow_bookmarks: false,
                    ..WatchOptions::default()
                },
            )
            .await
            .map_err(failed("metadata watch"))?;
        self.create("m").await?;
        let WatchEvent::Added(object) = next(&mut events).await? else {
            return Err("metadata watch: expected an addition".to_owned());
        };
        let value: Value = object.decode().map_err(|e| e.to_string())?;
        expect!(
            *object.meta.kind == *"PartialObjectMetadata"
                && *object.meta.name == *self.name("m")
                && value.get("data").is_none(),
            "metadata watch event is {value}"
        );
        Ok(())
    }

    async fn delete_semantics(&self) -> Result<(), Deviation> {
        let mut held = self.config_map("f", "1");
        held["metadata"]["finalizers"] = json!(["example.com/hold"]);
        let created = self
            .client
            .create(&self.scope, body(&held), &WriteOptions::default())
            .await
            .map_err(failed("create with a finalizer"))?;
        let target = self.target("f");

        let wrong = DeleteOptions {
            preconditions: Preconditions {
                uid: Some("not-the-uid".to_owned()),
                resource_version: None,
            },
            ..DeleteOptions::default()
        };
        let refused = self.client.delete(&target, &wrong).await;
        expect!(
            refused.as_ref().is_err_and(Status::is_conflict),
            "delete with a foreign uid: {refused:?}"
        );

        let exact = DeleteOptions {
            preconditions: Preconditions {
                uid: Some(created.meta.uid.to_string()),
                resource_version: None,
            },
            ..DeleteOptions::default()
        };
        let pending = self
            .client
            .delete(&target, &exact)
            .await
            .map_err(failed("delete with a finalizer"))?;
        let Some(pending) = pending else {
            return Err("delete ignored the finalizer".to_owned());
        };
        expect!(
            pending.meta.is_deleting(),
            "held object has no deletionTimestamp"
        );

        let released = self
            .client
            .patch(
                &target,
                Patch::merge(r#"{"metadata":{"finalizers":null}}"#),
                &WriteOptions::default(),
            )
            .await;
        expect!(
            released.is_ok() || released.as_ref().is_err_and(Status::is_not_found),
            "removing the finalizer: {released:?}"
        );
        let after = self.client.get(&target).await;
        expect!(
            after.as_ref().is_err_and(Status::is_not_found),
            "object without finalizers still exists: {after:?}"
        );
        let missing = self.client.delete(&target, &DeleteOptions::default()).await;
        expect!(
            missing.as_ref().is_err_and(Status::is_not_found),
            "delete of a missing object: {missing:?}"
        );
        Ok(())
    }

    async fn delete_collection(&self) -> Result<(), Deviation> {
        self.client
            .delete_collection(&self.scope, &self.selected(), &DeleteOptions::default())
            .await
            .map_err(failed("delete collection"))?;
        let left = self.list(self.selected()).await?;
        expect!(
            left.items.is_empty(),
            "delete collection left {} items",
            left.items.len()
        );
        Ok(())
    }
}

/// Runs every check against `client`, creating ConfigMaps named `<run>-…` in `namespace`,
/// which must exist. `run` is a DNS label unique among concurrent runs.
///
/// # Errors
/// The first deviation found.
pub async fn check(client: &dyn Client, namespace: &str, run: &str) -> Result<(), Deviation> {
    let suite = Suite {
        client,
        scope: ResourceScope::namespaced(CONFIG_MAPS, namespace),
        run: run.to_owned(),
    };
    let outcome = async {
        suite.create_and_get().await?;
        suite.update_and_patch().await?;
        suite.list_selects_and_pages().await?;
        suite.watch_follows_changes().await?;
        suite.metadata_only().await?;
        suite.delete_semantics().await
    }
    .await;
    let cleanup = suite.delete_collection().await;
    outcome.and(cleanup)
}
