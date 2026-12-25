//! Carries out StorageVersionMigrations: every object of the named resource that was
//! last written before the migration began is written again, so that it is stored the
//! way the server stores it now.
//!
//! One migration per resource runs at a time, the oldest first. A running migration
//! first records the resource version it starts from; objects written after it are
//! already in the current form and are left alone.

use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::cache::ObjectKey;
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, ListOptions, Object, Patch, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;

use crate::discovery::{ApiResource, Discovery, Verbs};
use crate::framework::{Clock, Context, Error, Informer, Reconciler, update_status};

pub(crate) const MIGRATIONS: GroupVersionResource =
    GroupVersionResource::from_static("storagemigration.k8s.io", "v1", "storageversionmigrations");

const DEFINITIONS: GroupVersionResource =
    GroupVersionResource::from_static("apiextensions.k8s.io", "v1", "customresourcedefinitions");

const NAME: &str = "storage-version-migrator-controller";
const RUNNING: &str = "Running";
const SUCCEEDED: &str = "Succeeded";
const FAILED: &str = "Failed";
const RUNNING_REASON: &str = "MigrationRunning";
const COMPLETED_REASON: &str = "MigrationCompleted";
const SUCCEEDED_REASON: &str = "StorageVersionMigrationSucceeded";
const FAILED_REASON: &str = "StorageVersionMigrationFailed";
/// The condition a CustomResourceDefinition carries while its objects are migrated.
const STORAGE_MIGRATING: &str = "StorageMigrating";
const COMPLETED_MESSAGE: &str = "Migration completed";
/// How long a new migration waits for its resource to show up in discovery, in seconds.
const DISCOVERY_PATIENCE: i64 = 60;
/// How often a migration looks whether the one ahead of it is done.
const TURN_INTERVAL: Duration = Duration::from_secs(5);
/// A namespace nobody has: a list in it costs nothing and still tells the latest
/// resource version.
const EMPTY_NAMESPACE: &str = "storage-version-migration-no-such-namespace";

fn list_of(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn conditions(status: &Value) -> &[Value] {
    list_of(&status["conditions"])
}

fn is_true(status: &Value, kind: &str) -> bool {
    conditions(status)
        .iter()
        .any(|condition| condition["type"] == kind && condition["status"] == "True")
}

fn is_terminal(status: &Value) -> bool {
    is_true(status, SUCCEEDED) || is_true(status, FAILED)
}

/// One state of a condition.
struct Condition<'a> {
    kind: &'a str,
    status: &'a str,
    reason: &'a str,
    message: &'a str,
    /// The generation of the object the condition was observed at, where that is told.
    observed_generation: Option<i64>,
}

/// Sets a condition, moving its transition time only when its status changes. Returns
/// whether anything changed.
fn set_condition(status: &mut Value, wanted: &Condition<'_>, now: &str) -> bool {
    let mut all = conditions(status).to_vec();
    let existing = all
        .iter_mut()
        .find(|condition| condition["type"] == wanted.kind);
    let changed = match existing {
        Some(condition) => {
            let turned = condition["status"] != wanted.status;
            let reworded =
                condition["reason"] != wanted.reason || condition["message"] != wanted.message;
            if turned {
                condition["status"] = wanted.status.into();
                condition["lastTransitionTime"] = now.into();
            }
            condition["reason"] = wanted.reason.into();
            condition["message"] = wanted.message.into();
            let observed = wanted.observed_generation;
            let moved = observed.is_some_and(|at| condition["observedGeneration"] != at);
            if let Some(at) = observed {
                condition["observedGeneration"] = at.into();
            }
            turned || reworded || moved
        }
        None => {
            let mut condition = json!({
                "type": wanted.kind,
                "status": wanted.status,
                "reason": wanted.reason,
                "message": wanted.message,
                "lastTransitionTime": now,
            });
            if let Some(at) = wanted.observed_generation {
                condition["observedGeneration"] = at.into();
            }
            all.push(condition);
            true
        }
    };
    status["conditions"] = all.into();
    changed
}

fn running(message: &str) -> Condition<'_> {
    Condition {
        kind: RUNNING,
        status: "True",
        reason: RUNNING_REASON,
        message,
        observed_generation: None,
    }
}

fn failed(message: &str) -> Condition<'_> {
    Condition {
        kind: FAILED,
        status: "True",
        reason: FAILED_REASON,
        message,
        observed_generation: None,
    }
}

/// What the Running condition says: how many of the objects are still to be written,
/// and the error the migration is retrying after.
fn running_message(progress: Option<(usize, usize)>, transient: Option<&str>) -> String {
    let mut message = "The migration is running".to_owned();
    match progress {
        Some((pending, total)) if total > 0 && pending > 0 => {
            message = format!("{message}, {pending}/{total} objects not yet migrated");
        }
        Some((_, total)) if total > 0 => {
            message = format!("{message}, {total} objects verified migrated");
        }
        _ => {}
    }
    if let Some(error) = transient {
        message = format!("{message}; transient error: {error}");
    }
    message
}

/// Whether an object at `version` was last written no later than `checkpoint`; none if
/// either is not a number.
fn written_by(version: &str, checkpoint: &str) -> Option<bool> {
    Some(version.parse::<u64>().ok()? <= checkpoint.parse::<u64>().ok()?)
}

/// Whether the same write may succeed when made again.
fn is_retriable(status: &Status) -> bool {
    status.is_server_timeout()
        || status.is_too_many_requests()
        || status.is_service_unavailable()
        || status.is_internal_error()
        || status.is_timeout()
}

fn api_version(gvr: &GroupVersionResource) -> String {
    if gvr.group.is_empty() {
        gvr.version.to_string()
    } else {
        format!("{}/{}", gvr.group, gvr.version)
    }
}

/// The group and resource a migration names.
fn target(migration: &Value) -> (&str, &str) {
    let resource = &migration["spec"]["resource"];
    (
        resource["group"].as_str().unwrap_or_default(),
        resource["resource"].as_str().unwrap_or_default(),
    )
}

fn status_of(migration: &Value) -> Value {
    match migration.get("status") {
        Some(status @ Value::Object(_)) => status.clone(),
        _ => json!({}),
    }
}

pub struct StorageVersionMigrationController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    discovery: Arc<dyn Discovery>,
    migrations: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
}

impl StorageVersionMigrationController {
    #[must_use]
    pub fn new(ctx: &Context, discovery: Arc<dyn Discovery>) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("storage-version-migrator-controller"),
            clock: ctx.clock.clone(),
            discovery,
            migrations: ctx.informers.informer(&MIGRATIONS),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.migrations.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.queue.add(change.key().clone());
            }
        });
        controller
    }

    fn now(&self) -> String {
        self.clock.now().strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
    }

    /// Whether a migration of the same resource is ahead of `object`: one that runs, or
    /// an older one that has not finished.
    fn has_to_wait(&self, object: &Object, migration: &Value) -> bool {
        let rank = |other: &Object| {
            let created = other.meta.creation_timestamp.map(v8s_api::time::Time::unix);
            (created, other.meta.name.clone())
        };
        self.migrations.list().iter().any(|other| {
            if other.meta.name == object.meta.name {
                return false;
            }
            let Ok(decoded) = other.decode::<Value>() else {
                return false;
            };
            let status = status_of(&decoded);
            target(&decoded) == target(migration)
                && !is_terminal(&status)
                && (is_true(&status, RUNNING) || rank(other) < rank(object))
        })
    }

    fn resource(&self, group: &str, resource: &str) -> Option<ApiResource> {
        let discovered = self.discovery.preferred_resources();
        discovered
            .resources
            .into_iter()
            .find(|found| found.gvr.group == *group && found.gvr.resource == *resource)
    }

    async fn write(&self, object: &Object, status: &Value) -> Result<(), Error> {
        update_status(&*self.client, &MIGRATIONS, object, status).await?;
        Ok(())
    }

    /// The CustomResourceDefinition of the resource a migration names, if it has one.
    async fn definition(&self, migration: &Value) -> Result<Option<Object>, Error> {
        let (group, resource) = target(migration);
        let target = ResourceRef::cluster(DEFINITIONS, format!("{resource}.{group}"));
        match self.client.get(&target).await {
            Ok(definition) => Ok(Some(definition)),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(status.into()),
        }
    }

    /// Replaces the status of a definition as it was read, by a patch, which is all the
    /// role of the migrator allows on definitions.
    async fn write_definition(&self, definition: &Object, status: &Value) -> Result<(), Error> {
        let target =
            ResourceRef::cluster(DEFINITIONS, &*definition.meta.name).subresource("status");
        let patch = json!({
            "metadata": {"resourceVersion": &*definition.meta.resource_version},
            "status": status,
        });
        self.client
            .patch(
                &target,
                Patch::merge(Bytes::from(patch.to_string())),
                &WriteOptions::default(),
            )
            .await?;
        Ok(())
    }

    /// Marks the definition of a custom resource as being migrated.
    async fn start_definition(&self, object: &Object, migration: &Value) -> Result<(), Error> {
        let Some(definition) = self.definition(migration).await? else {
            return Ok(());
        };
        let mut status = status_of(&definition.decode()?);
        let message = format!("Migration {} is running", object.meta.name);
        let migrating = Condition {
            kind: STORAGE_MIGRATING,
            status: "True",
            reason: RUNNING_REASON,
            message: &message,
            observed_generation: Some(definition.meta.generation),
        };
        if set_condition(&mut status, &migrating, &self.now()) {
            self.write_definition(&definition, &status).await?;
        }
        Ok(())
    }

    /// Ends the migration of a custom resource on its definition. After a success the
    /// definition lists only its storage version as stored, unless it changed while the
    /// migration ran.
    async fn finish_definition(&self, migration: &Value, succeeded: bool) -> Result<(), Error> {
        let Some(definition) = self.definition(migration).await? else {
            return Ok(());
        };
        let decoded: Value = definition.decode()?;
        let mut status = status_of(&decoded);
        let generation = definition.meta.generation;
        let unchanged = conditions(&status).iter().any(|condition| {
            condition["type"] == STORAGE_MIGRATING && condition["observedGeneration"] == generation
        });
        let (reason, message) = match (succeeded, unchanged) {
            (true, true) => (
                "MigrationSucceeded",
                "The migration has succeeded and the stored versions have been updated",
            ),
            (true, false) => (
                "MigrationSucceeded",
                "The migration has succeeded but the stored versions have not been updated \
                 due to a generation mismatch",
            ),
            (false, _) => ("MigrationFailed", "The migration has failed"),
        };
        let done = Condition {
            kind: STORAGE_MIGRATING,
            status: "False",
            reason,
            message,
            observed_generation: Some(generation),
        };
        let mut changed = set_condition(&mut status, &done, &self.now());
        let storage = list_of(&decoded["spec"]["versions"])
            .iter()
            .find(|version| version["storage"] == true)
            .and_then(|version| version["name"].as_str());
        if let Some(storage) = storage.filter(|_| succeeded && unchanged) {
            let stored = json!([storage]);
            changed |= status["storedVersions"] != stored;
            status["storedVersions"] = stored;
        }
        if changed {
            self.write_definition(&definition, &status).await?;
        }
        Ok(())
    }

    async fn fail(&self, object: &Object, mut status: Value, message: &str) -> Result<(), Error> {
        if set_condition(&mut status, &failed(message), &self.now()) {
            self.write(object, &status).await?;
        }
        Ok(())
    }

    /// Records the resource version the migration starts from.
    async fn checkpoint(
        &self,
        object: &Object,
        mut status: Value,
        found: &ApiResource,
    ) -> Result<(), Error> {
        let needed = Verbs::UPDATE.union(Verbs::PATCH).union(Verbs::LIST);
        if !found.verbs.contains(needed) {
            let message = format!(
                "resource \"{}\" does not support discovery operations: [update patch list]",
                found.gvr
            );
            return self.fail(object, status, &message).await;
        }
        let scope = if found.namespaced {
            ResourceScope::namespaced(found.gvr.clone(), EMPTY_NAMESPACE)
        } else {
            ResourceScope::all(found.gvr.clone())
        };
        let options = ListOptions {
            limit: Some(1),
            ..ListOptions::default()
        };
        let latest = self.client.list_metadata(&scope, &options).await?;
        if latest.resource_version.parse::<u64>().is_err() {
            let message = format!(
                "latest resourceVersion for {} is not valid: {:?}",
                found.gvr, latest.resource_version
            );
            return self.fail(object, status, &message).await;
        }
        status["resourceVersion"] = latest.resource_version.into();
        self.write(object, &status).await
    }

    /// Writes one object again as it is, unless someone else wrote it since it was listed.
    async fn rewrite(&self, found: &ApiResource, item: &Object) -> Result<(), Status> {
        let body = json!({
            "apiVersion": api_version(&found.gvr),
            "kind": &*found.kind,
            "metadata": {"resourceVersion": &*item.meta.resource_version},
        });
        let name = &*item.meta.name;
        let target = if found.namespaced {
            ResourceScope::namespaced(found.gvr.clone(), &*item.meta.namespace).object(name)
        } else {
            ResourceRef::cluster(found.gvr.clone(), name)
        };
        let options = WriteOptions {
            field_manager: Some(NAME.to_owned()),
            ..WriteOptions::default()
        };
        let patch = Patch::merge(Bytes::from(body.to_string()));
        self.client.patch(&target, patch, &options).await?;
        Ok(())
    }

    async fn migrate(
        &self,
        object: &Object,
        mut status: Value,
        found: &ApiResource,
        checkpoint: &str,
    ) -> Result<(), Error> {
        let scope = ResourceScope::all(found.gvr.clone());
        let all = self
            .client
            .list_metadata(&scope, &ListOptions::default())
            .await?;
        let total = all.items.len();
        let mut candidates = Vec::new();
        for item in &all.items {
            match written_by(&item.meta.resource_version, checkpoint) {
                Some(true) => candidates.push(item),
                Some(false) => {}
                None => {
                    let message = format!(
                        "migration encountered unhandled error: resource version {:?} of {} \
                         does not compare with {checkpoint:?}",
                        item.meta.resource_version, item.meta.name
                    );
                    return self.fail(object, status, &message).await;
                }
            }
        }

        let now = self.now();
        let mut pending = candidates.len();
        for item in candidates {
            match self.rewrite(found, item).await {
                Ok(()) => pending -= 1,
                // Written or deleted by someone else since: in the current form, or gone.
                Err(error) if error.is_conflict() || error.is_not_found() => pending -= 1,
                Err(error) if is_retriable(&error) => {
                    let message = running_message(Some((pending, total)), Some(&error.message));
                    if set_condition(&mut status, &running(&message), &now)
                        && let Err(unwritten) = self.write(object, &status).await
                    {
                        tracing::debug!(%unwritten, "progress of the migration not recorded");
                    }
                    return Err(error.into());
                }
                Err(error) => {
                    let message = running_message(Some((pending, total)), None);
                    set_condition(&mut status, &running(&message), &now);
                    let message = format!(
                        "{pending}/{total} not yet migrated. migration encountered unhandled \
                         error: {}",
                        error.message
                    );
                    return self.fail(object, status, &message).await;
                }
            }
        }

        let message = running_message(Some((pending, total)), None);
        let progressed = set_condition(&mut status, &running(&message), &now);
        let succeeded = Condition {
            kind: SUCCEEDED,
            status: "True",
            reason: SUCCEEDED_REASON,
            message: COMPLETED_MESSAGE,
            observed_generation: None,
        };
        let succeeded = set_condition(&mut status, &succeeded, &now);
        if progressed || succeeded {
            self.write(object, &status).await?;
        }
        Ok(())
    }

    async fn reconcile(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.migrations.get_key(key) else {
            return Ok(());
        };
        let migration: Value = object.decode()?;
        let mut status = status_of(&migration);
        let now = self.now();
        if is_terminal(&status) {
            // A finished migration no longer runs; the next one of its resource may.
            if is_true(&status, RUNNING) {
                self.finish_definition(&migration, is_true(&status, SUCCEEDED))
                    .await?;
                let stopped = Condition {
                    kind: RUNNING,
                    status: "False",
                    reason: COMPLETED_REASON,
                    message: COMPLETED_MESSAGE,
                    observed_generation: Some(object.meta.generation),
                };
                set_condition(&mut status, &stopped, &now);
                self.write(&object, &status).await?;
            }
            return Ok(());
        }
        if !is_true(&status, RUNNING) {
            if self.has_to_wait(&object, &migration) {
                self.queue.add_after(key.clone(), TURN_INTERVAL);
                return Ok(());
            }
            self.start_definition(&object, &migration).await?;
            let message = running_message(None, None);
            set_condition(&mut status, &running(&message), &now);
            return self.write(&object, &status).await;
        }

        let (group, resource) = target(&migration);
        let Some(found) = self.resource(group, resource) else {
            let created = object.meta.creation_timestamp;
            let age = created.map_or(i64::MAX, |created| {
                self.clock.now().as_second() - created.unix()
            });
            if age < DISCOVERY_PATIENCE {
                return Err(Error::Invalid(format!(
                    "resource {resource}.{group} does not exist in discovery, trying again"
                )));
            }
            let message = "resource does not exist in discovery";
            return self.fail(&object, status, message).await;
        };
        let checkpoint = status["resourceVersion"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if checkpoint.is_empty() {
            return self.checkpoint(&object, status, &found).await;
        }
        self.migrate(&object, status, &found, &checkpoint).await
    }
}

impl Reconciler for StorageVersionMigrationController {
    fn name(&self) -> &'static str {
        NAME
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.migrations]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.reconcile(key))
    }

    fn is_passing(&self, _: &Error) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
