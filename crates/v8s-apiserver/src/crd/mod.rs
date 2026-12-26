//! CustomResourceDefinitions: the definition resource, the upkeep of its status, and
//! the registration of what it defines in the registry's catalog, where custom
//! resources are served by the code that serves built-in ones.

mod cel_schema;
mod conditions;
mod definition;
mod field_path;
mod jsonpath;
mod publish;
mod resource;
mod retry;
mod rules;
mod structural;
#[cfg(test)]
mod tests;
mod types;
mod validation;
mod warnings;
pub mod webhook;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use serde_json::Value;
use v8s_api::client::DeleteOptions;
use v8s_api::contain::contained;
use v8s_api::ident::{GroupResource, GroupVersionKind, GroupVersionResource, ResourceScope};
use v8s_api::schema::OwnedSchema;
use v8s_api::status::Status;
use v8s_api::time::Time;

pub use self::cel_schema::Place;
pub use self::definition::CustomResourceDefinition;
pub use self::publish::{
    Flavor, OpenApiParts, Published, PublishedGroup, PublishedVersion, document_v3, model_name,
};
pub use self::resource::Converter;
pub use self::validation::{RuleChecker, RuleInfo};

use self::conditions::NamesInUse;
use self::resource::{CustomResource, Versions};
use self::retry::{ALL, Retries};
use self::types::{CLEANUP_FINALIZER, Condition, Definition, GROUP, Outline, Skipped, Version};
use crate::deprecation::Deprecation;
use crate::health::StartHook;
use crate::registry::{
    ConvertFuture, ListOptions, Registry, ResourceInfo, UserInfo, WatchEvent, WriteOptions, now,
    system_user,
};

const VERBS: [&str; 8] = [
    "create",
    "delete",
    "deletecollection",
    "get",
    "list",
    "patch",
    "update",
    "watch",
];
const USER: &str = "system:apiextensions-apiserver";

/// How often the instances of a definition that is being deleted are looked for.
const INSTANCE_POLL: Duration = Duration::from_secs(5);
/// After this many seconds the definition says that its instances do not go away.
const INSTANCES_OVERDUE: i64 = 60;

fn definitions() -> GroupVersionResource {
    GroupVersionResource::new(GROUP, "v1", "customresourcedefinitions")
}

/// What became of the instances of a definition that is being deleted.
enum Instances {
    Gone,
    /// Finalizers keep some of them.
    Held,
    /// They are those of a built-in resource, which stay.
    BuiltIn,
}

fn terminating(status: &str, reason: &str, message: &str) -> Condition {
    conditions::condition("Terminating", status, reason, message)
}

async fn until(due: Option<tokio::time::Instant>) {
    match due {
        Some(due) => tokio::time::sleep_until(due).await,
        None => std::future::pending().await,
    }
}

/// What is registered in the catalog for one definition.
struct Served {
    resource_version: String,
    resource: GroupResource,
}

/// Keeps the status of every CustomResourceDefinition and the set of served custom
/// resources in step with the stored definitions.
pub struct CustomResources {
    registry: Registry,
    user: UserInfo,
    served: Mutex<HashMap<String, Served>>,
    retries: Mutex<Retries>,
    converters: Option<Arc<dyn Converters>>,
    published: RwLock<Arc<Published>>,
    served_changed: Option<Box<dyn Fn() + Send + Sync>>,
    catalog_touched: AtomicBool,
    loaded: StartHook,
}

/// Whether what a definition defines is announced to clients.
fn publishes<S>(crd: &Definition<S>) -> bool {
    let cleaning_up = crd.metadata.deletion_timestamp.is_some()
        && crd
            .metadata
            .finalizers
            .iter()
            .any(|f| f == CLEANUP_FINALIZER);
    crd.condition_is_true("Established") && !cleaning_up
}

/// The group of a stored definition, without reading the rest of it.
fn group_of(bytes: &[u8]) -> String {
    #[derive(serde::Deserialize)]
    struct Spec {
        group: String,
    }
    #[derive(serde::Deserialize)]
    struct Peek {
        spec: Spec,
    }
    serde_json::from_slice::<Peek>(bytes)
        .map(|peek| peek.spec.group)
        .unwrap_or_default()
}

/// Makes the converter of a definition whose conversion strategy is `Webhook`.
pub trait Converters: Send + Sync {
    /// `conversion` is the definition's `spec.conversion`.
    fn converter(&self, definition: &str, conversion: &Value) -> Arc<dyn Converter>;
}

/// A stored definition. Its schemas, most of what it weighs, are read only where they
/// are needed: a pass over all definitions holds every one of these at once.
struct Loaded {
    bytes: Bytes,
    crd: Outline,
}

impl Loaded {
    fn parse(bytes: &Bytes) -> Result<Self, Status> {
        let crd = serde_json::from_slice(bytes).map_err(Status::internal_error)?;
        Ok(Self {
            bytes: bytes.clone(),
            crd,
        })
    }

    fn raw(&self) -> Result<Value, Status> {
        serde_json::from_slice(&self.bytes).map_err(Status::internal_error)
    }
}

impl CustomResources {
    #[must_use]
    pub fn new(registry: Registry) -> Self {
        Self {
            registry,
            user: system_user(USER),
            served: Mutex::default(),
            retries: Mutex::default(),
            converters: None,
            published: RwLock::default(),
            served_changed: None,
            catalog_touched: AtomicBool::new(false),
            loaded: StartHook::default(),
        }
    }

    /// Finished once every definition stored before the start is served.
    #[must_use]
    pub fn loaded(&self) -> StartHook {
        self.loaded.clone()
    }

    /// What discovery says about custom resources, as of the last pass.
    #[must_use]
    pub fn published(&self) -> Arc<Published> {
        Arc::clone(
            &self
                .published
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// The paths and schemas that served definitions add to an OpenAPI document: those
    /// of one group version, or all of them.
    ///
    /// # Errors
    /// The definitions could not be read.
    pub fn openapi(
        &self,
        only: Option<(&str, &str)>,
        flavor: Flavor,
    ) -> Result<OpenApiParts, Status> {
        let scope = ResourceScope::all(definitions());
        let listed = self.registry.list(&scope, &ListOptions::default())?;
        let mut parts = OpenApiParts::default();
        for bytes in &listed.items {
            if only.is_some_and(|(group, _)| group_of(bytes) != group) {
                continue;
            }
            let item = Loaded::parse(bytes)?;
            if !publishes(&item.crd) {
                continue;
            }
            let raw = item.raw()?;
            for (i, version) in item.crd.spec.versions.iter().enumerate() {
                if !version.served || only.is_some_and(|(_, name)| name != version.name) {
                    continue;
                }
                let schema = raw.pointer(&format!("/spec/versions/{i}/schema/openAPIV3Schema"));
                parts
                    .paths
                    .extend(publish::paths(&item.crd, version, flavor));
                parts
                    .schemas
                    .extend(publish::schemas(&item.crd, version, schema, flavor));
            }
        }
        Ok(parts)
    }

    /// Calls conversion webhooks through `converters`.
    #[must_use]
    pub fn with_converters(mut self, converters: Arc<dyn Converters>) -> Self {
        self.converters = Some(converters);
        self
    }

    /// Calls `listener` after the first pass and each one that changed what the catalog
    /// serves.
    #[must_use]
    pub fn on_served_change(mut self, listener: impl Fn() + Send + Sync + 'static) -> Self {
        self.served_changed = Some(Box::new(listener));
        self
    }

    fn served(&self) -> MutexGuard<'_, HashMap<String, Served>> {
        self.served.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn retries(&self) -> MutexGuard<'_, Retries> {
        self.retries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Follows the definitions until the registry goes away. What fails is tried again,
    /// less and less often, without holding up the other definitions.
    pub async fn run(&self) {
        loop {
            let scope = ResourceScope::all(definitions());
            // Read before the pass: what changes meanwhile is an event after it.
            let revision = self.registry.revision();
            let options = ListOptions {
                resource_version: Some(revision.to_string()),
                ..ListOptions::default()
            };
            self.logged_pass().await;
            let Ok(mut watch) = self.registry.watch(&scope, &options).await else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            };
            // A pass covers every definition, so one pass answers any number of events,
            // including those its own status writes cause.
            loop {
                let due = self.retries().next();
                let event = tokio::select! {
                    event = watch.next() => event,
                    () = until(due) => {
                        self.logged_pass().await;
                        continue;
                    }
                };
                match event {
                    None | Some(WatchEvent::Error(_)) => break,
                    Some(WatchEvent::Bookmark { .. }) => {}
                    Some(_) => self.logged_pass().await,
                }
            }
        }
    }

    async fn logged_pass(&self) {
        for (definition, status) in self.pass().await {
            tracing::warn!(
                %definition,
                error = %status.message,
                "custom resource definitions: sync failed"
            );
        }
    }

    /// One pass over all definitions: accept names, establish, clean up after deleted
    /// definitions, and register what is served.
    ///
    /// # Errors
    /// The first failure reading or writing a definition; the pass is safe to repeat.
    pub async fn sync(&self) -> Result<(), Status> {
        match self.pass().await.into_iter().next() {
            Some((_, status)) => Err(status),
            None => Ok(()),
        }
    }

    fn load(&self) -> Result<Vec<Loaded>, Status> {
        let scope = ResourceScope::all(definitions());
        let listed = self.registry.list(&scope, &ListOptions::default())?;
        listed.items.iter().map(Loaded::parse).collect()
    }

    /// A pass; returns the definitions that failed and why. A definition whose handling
    /// panics is one that failed: the others are served all the same.
    async fn pass(&self) -> Vec<(String, Status)> {
        let mut loaded = match self.load() {
            Ok(loaded) => loaded,
            Err(status) => {
                self.retries().failed(ALL, "");
                return vec![(ALL.to_owned(), status)];
            }
        };
        self.retries().settled(ALL);
        loaded.sort_by(|a, b| {
            let key = |item: &'_ Loaded| {
                (
                    item.crd.metadata.creation_timestamp.clone(),
                    item.crd.metadata.name.clone(),
                )
            };
            key(a).cmp(&key(b))
        });

        let mut used: HashMap<String, NamesInUse> = HashMap::new();
        for item in &loaded {
            used.entry(item.crd.spec.group.clone())
                .or_default()
                .add(&item.crd.status.accepted_names);
        }

        let mut present = Vec::with_capacity(loaded.len());
        let mut kept = Vec::with_capacity(loaded.len());
        let mut failed = Vec::new();
        for mut item in loaded {
            let name = item.crd.metadata.name.clone();
            present.push(name.clone());
            let deleting = item.crd.metadata.deletion_timestamp.is_some();
            let waits = self
                .retries()
                .waits(&name, &item.crd.metadata.resource_version);
            if deleting
                && item
                    .crd
                    .metadata
                    .finalizers
                    .iter()
                    .any(|f| f == CLEANUP_FINALIZER)
            {
                let registered = self.try_register(&item).await;
                if waits {
                    continue;
                }
                // Instances that no catalog entry leads to would stay behind.
                let done = match registered {
                    Ok(()) => contained(self.finalize(&mut item))
                        .await
                        .unwrap_or_else(|panicked| Err(Status::internal_error(panicked))),
                    Err(status) => Err(status),
                };
                let revision = &item.crd.metadata.resource_version;
                match done {
                    Ok(true) => self.retries().settled(&name),
                    Ok(false) => self.retries().look_again(&name, revision, INSTANCE_POLL),
                    Err(status) => {
                        self.retries().failed(&name, revision);
                        failed.push((name, status));
                    }
                }
                continue;
            }
            let mut outcome = Ok(());
            if !deleting && !waits {
                let names = used.entry(item.crd.spec.group.clone()).or_default();
                match contained(self.update_status(&item, names))
                    .await
                    .unwrap_or_else(|panicked| Err(Status::internal_error(panicked)))
                {
                    Ok(updated) => item = updated.unwrap_or(item),
                    Err(status) => outcome = Err(status),
                }
            }
            let outcome = outcome.and(self.try_register(&item).await);
            if deleting || !waits {
                match outcome {
                    Ok(()) => self.retries().settled(&name),
                    Err(status) => {
                        self.retries()
                            .failed(&name, &item.crd.metadata.resource_version);
                        failed.push((name, status));
                    }
                }
            }
            // What could not be registered is not announced either.
            if self.served().contains_key(&item.crd.metadata.name) {
                kept.push(item);
            }
        }
        self.retain(&present);
        self.retries().retain(&present);

        let mut publisher = publish::Publisher::default();
        for item in kept.iter().filter(|item| publishes(&item.crd)) {
            if let Err(panicked) = contained(async { publisher.add(&item.crd) }).await {
                let name = item.crd.metadata.name.clone();
                failed.push((name, Status::internal_error(panicked)));
            }
        }
        let published = publisher.finish();
        let mut current = self
            .published
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if **current != published {
            *current = Arc::new(published);
        }
        drop(current);
        // One that failed is served as it is stored: it holds up nobody's start.
        let first = self.loaded.check().is_err();
        self.loaded.finish();
        if (self.catalog_touched.swap(false, Ordering::Relaxed) || first)
            && let Some(listener) = &self.served_changed
        {
            listener();
        }
        failed
    }

    /// Writes the status the definition should have, if it differs from what it has.
    async fn update_status(
        &self,
        item: &Loaded,
        used: &mut NamesInUse,
    ) -> Result<Option<Loaded>, Status> {
        let crd = &item.crd;
        let mut names = None;
        let mut wanted = Vec::new();

        let settled =
            crd.spec.names == crd.status.accepted_names && crd.condition_is_true("NamesAccepted");
        let mut names_accepted = crd.condition_is_true("NamesAccepted");
        if !settled {
            let (accepted_names, accepted, established) = conditions::accept_names(crd, used);
            names_accepted = accepted.status == "True";
            used.add(&accepted_names);
            if accepted_names != crd.status.accepted_names {
                names = Some(accepted_names);
            }
            wanted.push(accepted);
            wanted.push(established);
        }
        if names_accepted && !crd.condition_is_true("Established") {
            wanted.push(conditions::establish(crd));
        }
        wanted.extend(conditions::api_approval(crd));
        // A later condition of a type replaces an earlier one, as writing them in order
        // would.
        let last_of_type = |i: usize| !wanted[i + 1..].iter().any(|c| c.kind == wanted[i].kind);
        let changed =
            (0..wanted.len()).any(|i| last_of_type(i) && conditions::differs(crd, &wanted[i]));
        if names.is_none() && !changed {
            return Ok(None);
        }

        let mut raw = item.raw()?;
        let now = now().to_string();
        if let Some(names) = names {
            raw["status"]["acceptedNames"] =
                serde_json::to_value(&names).map_err(Status::internal_error)?;
        }
        for condition in &wanted {
            conditions::set(&mut raw, condition, &now);
        }
        self.write_status(&crd.metadata.name, &raw).await
    }

    /// `None` when the definition changed or vanished meanwhile; the event that tells of
    /// it brings the next pass.
    async fn write_status(&self, name: &str, raw: &Value) -> Result<Option<Loaded>, Status> {
        let target = ResourceScope::all(definitions())
            .object(name)
            .subresource("status");
        let body = serde_json::to_vec(raw).map_err(Status::internal_error)?;
        match self
            .registry
            .update(&self.user, &target, &body, &WriteOptions::default())
            .await
        {
            Ok(written) => Loaded::parse(&written.object).map(Some),
            Err(status) if status.is_not_found() || status.is_conflict() => Ok(None),
            Err(status) => Err(status),
        }
    }

    /// Sets a condition of a definition and reads it again. False when the definition
    /// changed or vanished meanwhile.
    async fn set_condition(&self, item: &mut Loaded, new: &Condition) -> Result<bool, Status> {
        if !conditions::differs(&item.crd, new) {
            return Ok(true);
        }
        let mut raw = item.raw()?;
        conditions::set(&mut raw, new, &now().to_string());
        let written = self.write_status(&item.crd.metadata.name, &raw).await?;
        Ok(match written {
            Some(current) => {
                *item = current;
                true
            }
            None => false,
        })
    }

    /// Deletes the instances of a definition that is being deleted, then lets it go.
    /// False while there are instances left. A failure stays in the condition until it
    /// is overcome, so that trying again writes nothing.
    async fn finalize(&self, item: &mut Loaded) -> Result<bool, Status> {
        let started = item.crd.condition("Terminating").is_some_and(|c| {
            matches!(
                c.reason.as_str(),
                "InstanceDeletionFailed" | "InstanceDeletionCheck"
            )
        });
        let progress = terminating(
            "True",
            "InstanceDeletionInProgress",
            "CustomResource deletion is in progress",
        );
        if !started && !self.set_condition(item, &progress).await? {
            return Ok(true);
        }

        let outcome = match self.delete_instances(&item.crd).await {
            Ok(Instances::BuiltIn) => terminating(
                "False",
                "OverlappingBuiltInResource",
                "instances overlap with built-in resources in storage",
            ),
            Ok(Instances::Gone) if item.crd.condition_is_true("Established") => terminating(
                "False",
                "InstanceDeletionCompleted",
                "removed all instances",
            ),
            Ok(Instances::Gone) => terminating(
                "False",
                "NeverEstablished",
                "resource was never established",
            ),
            Ok(Instances::Held) => {
                let since = item.crd.metadata.deletion_timestamp.as_deref();
                let since = since.and_then(|text| text.parse::<Time>().ok());
                if since.is_some_and(|since| now().unix() - since.unix() >= INSTANCES_OVERDUE) {
                    let overdue = terminating(
                        "True",
                        "InstanceDeletionCheck",
                        "could not confirm zero CustomResources remaining: context deadline \
                         exceeded",
                    );
                    self.set_condition(item, &overdue).await?;
                }
                return Ok(false);
            }
            Err(status) => {
                let message = format!("could not issue all deletes: {}", status.message);
                let failure = terminating("True", "InstanceDeletionFailed", &message);
                self.set_condition(item, &failure).await?;
                return Err(status);
            }
        };
        let mut raw = item.raw()?;
        conditions::set(&mut raw, &outcome, &now().to_string());
        if let Some(finalizers) = raw
            .pointer_mut("/metadata/finalizers")
            .and_then(Value::as_array_mut)
        {
            finalizers.retain(|f| f != CLEANUP_FINALIZER);
        }
        self.write_status(&item.crd.metadata.name, &raw).await?;
        Ok(true)
    }

    async fn delete_instances(&self, crd: &Outline) -> Result<Instances, Status> {
        let (group, plural) = (crd.spec.group.as_str(), crd.spec.names.plural.as_str());
        let found = crd.spec.versions.iter().find_map(|version| {
            let gvr = GroupVersionResource::new(group, version.name.as_str(), plural);
            let info = self.registry.resource(&gvr).ok()?;
            Some((ResourceScope::all(gvr), info))
        });
        let Some((scope, info)) = found else {
            return Ok(Instances::Gone);
        };
        if !info.is_custom() {
            return Ok(Instances::BuiltIn);
        }
        if !crd.condition_is_true("Established") {
            return Ok(Instances::Gone);
        }
        let everything = ListOptions::default();
        self.registry
            .delete_collection(&self.user, &scope, &everything, &DeleteOptions::default())
            .await?;
        let left = self.registry.list(&scope, &everything)?;
        Ok(if left.items.is_empty() {
            Instances::Gone
        } else {
            Instances::Held
        })
    }

    /// Registers what the definition defines. On an error what was registered for it
    /// before is served on.
    async fn try_register(&self, item: &Loaded) -> Result<(), Status> {
        contained(async { self.register(item) })
            .await
            .map_err(Status::internal_error)
    }

    fn register(&self, item: &Loaded) {
        let crd = &item.crd;
        let name = &crd.metadata.name;
        let mut served = self.served();
        if served
            .get(name)
            .is_some_and(|s| s.resource_version == crd.metadata.resource_version)
        {
            return;
        }
        let resource = GroupResource::new(
            crd.spec.group.as_str(),
            crd.status.accepted_names.plural.as_str(),
        );
        let versions = match item.raw() {
            Ok(raw) if crd.condition_is_true("Established") => {
                versions(crd, &raw, self.converters.as_deref())
            }
            _ => Vec::new(),
        };
        if let Some(old) = served.get(name)
            && old.resource != resource
        {
            self.registry
                .catalog()
                .set_dynamic(&old.resource, Vec::new());
        }
        self.catalog_touched.store(true, Ordering::Relaxed);
        if !self.registry.catalog().set_dynamic(&resource, versions) {
            tracing::warn!(definition = %name, "custom resource overlaps a built-in resource");
        }
        served.insert(
            name.clone(),
            Served {
                resource_version: crd.metadata.resource_version.clone(),
                resource,
            },
        );
    }

    /// Stops serving what no longer has a definition.
    fn retain(&self, present: &[String]) {
        let mut served = self.served();
        served.retain(|name, entry| {
            let keep = present.contains(name);
            if !keep {
                self.catalog_touched.store(true, Ordering::Relaxed);
                self.registry
                    .catalog()
                    .set_dynamic(&entry.resource, Vec::new());
            }
            keep
        });
    }
}

/// The deprecation of a version. Unless the definition words the warning, it names the
/// best version that ranks above this one and is not deprecated itself.
fn deprecation_of(crd: &Outline, version: &Version<Skipped>) -> Option<Deprecation> {
    if !version.deprecated {
        return None;
    }
    if let Some(warning) = &version.deprecation_warning {
        return Some(Deprecation::new(warning.clone()));
    }
    let (group, kind) = (&crd.spec.group, &crd.spec.names.kind);
    let current = crd
        .spec
        .versions
        .iter()
        .filter(|v| v.served && !v.deprecated);
    let instead = current
        .map(|v| v.name.as_str())
        .filter(|name| publish::by_priority(name, &version.name).is_lt())
        .min_by(|a, b| publish::by_priority(a, b))
        .map(|name| format!("; use {group}/{name} {kind}"));
    Some(Deprecation::new(format!(
        "{group}/{} {kind} is deprecated{}",
        version.name,
        instead.unwrap_or_default()
    )))
}

/// The catalog entries for the served versions of an established definition.
fn versions(
    crd: &Outline,
    raw: &Value,
    converters: Option<&dyn Converters>,
) -> Vec<Arc<ResourceInfo>> {
    let names = &crd.status.accepted_names;
    let group = crd.spec.group.as_str();
    let Some(storage) = crd.storage_version() else {
        return Vec::new();
    };
    let webhook = crd
        .spec
        .conversion
        .as_ref()
        .is_some_and(|c| c.strategy == "Webhook");
    let converter: Option<Arc<dyn Converter>> = webhook.then(|| {
        let config = raw.pointer("/spec/conversion").unwrap_or(&Value::Null);
        match converters {
            Some(converters) => converters.converter(&crd.metadata.name, config),
            None => Arc::new(NoConverter),
        }
    });
    let schemas: Vec<(Option<&Value>, Option<Arc<OwnedSchema>>)> = (0..crd.spec.versions.len())
        .map(|i| {
            let raw = raw.pointer(&format!("/spec/versions/{i}/schema/openAPIV3Schema"));
            let schema = raw.and_then(|raw| OwnedSchema::from_openapi(raw).ok());
            (raw, schema.map(Arc::new))
        })
        .collect();
    let storage_schema = crd
        .spec
        .versions
        .iter()
        .position(|v| v.storage)
        .and_then(|i| schemas[i].1.clone());
    let Some(storage_schema) = storage_schema else {
        tracing::warn!(
            definition = %crd.metadata.name,
            "the storage version has no usable schema: the custom resource is not served"
        );
        return Vec::new();
    };
    // The instances of a definition that serves no version go with it all the same.
    let cleaning_up =
        crd.metadata.deletion_timestamp.is_some() && !crd.spec.versions.iter().any(|v| v.served);
    let verbs: &[&'static str] = if cleaning_up {
        &["delete", "deletecollection"]
    } else {
        &VERBS
    };
    let mut infos = Vec::new();
    for (version, (raw_schema, schema)) in crd.spec.versions.iter().zip(&schemas) {
        if !(version.served || cleaning_up && version.storage) {
            continue;
        }
        let Some(schema) = schema.clone() else {
            tracing::warn!(
                definition = %crd.metadata.name,
                version = %version.name,
                "custom resource version has no usable schema and is not served"
            );
            continue;
        };
        let stored = &crd.status.stored_versions;
        let strategy = CustomResource::new(
            crd,
            version,
            raw_schema.unwrap_or(&Value::Null),
            Arc::clone(&schema),
            Versions {
                api_version: format!("{group}/{}", version.name),
                storage: format!("{group}/{}", storage.name),
                storage_schema: Arc::clone(&storage_schema),
                only_stored: version.storage && stored.iter().all(|v| *v == version.name),
                converter: converter.clone(),
            },
        );
        let subresources = strategy.subresources();
        let info = ResourceInfo::dynamic(
            GroupVersionResource::new(group, version.name.as_str(), names.plural.as_str()),
            GroupVersionKind::new(group, version.name.as_str(), names.kind.as_str()),
            crd.spec.scope == "Namespaced",
            schema,
            Arc::new(strategy),
            &subresources,
            verbs,
        );
        let info = info
            .with_list_kind(&names.list_kind)
            .with_deprecation(deprecation_of(crd, version));
        infos.push(Arc::new(info));
    }
    infos
}

/// Answers for a definition that converts by webhook when the server has no way to call
/// one.
struct NoConverter;

impl Converter for NoConverter {
    fn convert<'a>(&'a self, _objects: Vec<Value>, _api_version: &'a str) -> ConvertFuture<'a> {
        Box::pin(async {
            Err(Status::internal_error(
                "conversion webhooks cannot be called by this server",
            ))
        })
    }
}
