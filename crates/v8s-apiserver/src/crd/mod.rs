//! CustomResourceDefinitions: the definition resource, the upkeep of its status, and
//! the registration of what it defines in the registry's catalog, where custom
//! resources are served by the code that serves built-in ones.

mod conditions;
mod definition;
mod jsonpath;
mod publish;
mod resource;
mod rules;
mod structural;
#[cfg(test)]
mod tests;
mod types;
mod validation;
pub mod webhook;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use bytes::Bytes;
use serde_json::Value;
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupResource, GroupVersionKind, GroupVersionResource, ResourceScope};
use v8s_api::schema::OwnedSchema;
use v8s_api::status::Status;

pub use self::definition::CustomResourceDefinition;
pub use self::publish::{
    Flavor, OpenApiParts, Published, PublishedGroup, PublishedVersion, document_v3, model_name,
};
pub use self::resource::Converter;
pub use self::validation::{RuleChecker, RuleInfo};

use self::conditions::NamesInUse;
use self::resource::{CustomResource, Versions};
use self::types::{CLEANUP_FINALIZER, Definition, GROUP, Outline};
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

fn definitions() -> GroupVersionResource {
    GroupVersionResource::new(GROUP, "v1", "customresourcedefinitions")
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

    /// Calls `listener` after a pass that changed what the catalog serves.
    #[must_use]
    pub fn on_served_change(mut self, listener: impl Fn() + Send + Sync + 'static) -> Self {
        self.served_changed = Some(Box::new(listener));
        self
    }

    /// Follows the definitions until the registry goes away.
    pub async fn run(&self) {
        loop {
            let scope = ResourceScope::all(definitions());
            // Read before the pass: what changes meanwhile is an event after it.
            let revision = self.registry.revision();
            if let Err(status) = self.sync().await {
                tracing::warn!(error = %status.message, "custom resource definitions: sync failed");
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
            self.loaded.finish();
            let options = ListOptions {
                resource_version: Some(revision.to_string()),
                ..ListOptions::default()
            };
            let Ok(mut watch) = self.registry.watch(&scope, &options) else {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            };
            // A pass covers every definition, so one pass answers any number of events,
            // including those its own status writes cause.
            while let Some(event) = watch.next().await {
                match event {
                    WatchEvent::Bookmark { .. } => {}
                    WatchEvent::Error(_) => break,
                    _ => {
                        if let Err(status) = self.sync().await {
                            tracing::warn!(
                                error = %status.message,
                                "custom resource definitions: sync failed"
                            );
                        }
                    }
                }
            }
        }
    }

    /// One pass over all definitions: accept names, establish, clean up after deleted
    /// definitions, and register what is served.
    ///
    /// # Errors
    /// The first failure reading or writing a definition; the pass is safe to repeat.
    pub async fn sync(&self) -> Result<(), Status> {
        let scope = ResourceScope::all(definitions());
        let listed = self.registry.list(&scope, &ListOptions::default())?;
        let mut loaded = listed
            .items
            .iter()
            .map(Loaded::parse)
            .collect::<Result<Vec<_>, _>>()?;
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
        for mut item in loaded {
            let deleting = item.crd.metadata.deletion_timestamp.is_some();
            if deleting
                && item
                    .crd
                    .metadata
                    .finalizers
                    .iter()
                    .any(|f| f == CLEANUP_FINALIZER)
            {
                self.register(&item);
                present.push(item.crd.metadata.name.clone());
                self.finalize(item).await?;
                continue;
            }
            if !deleting {
                let names = used.entry(item.crd.spec.group.clone()).or_default();
                if let Some(updated) = self.update_status(&item, names).await? {
                    item = updated;
                }
            }
            self.register(&item);
            present.push(item.crd.metadata.name.clone());
            kept.push(item);
        }
        self.retain(&present);

        let mut publisher = publish::Publisher::default();
        for item in kept.iter().filter(|item| publishes(&item.crd)) {
            publisher.add(&item.crd);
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
        if self.catalog_touched.swap(false, Ordering::Relaxed)
            && let Some(listener) = &self.served_changed
        {
            listener();
        }
        Ok(())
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

    /// Deletes the instances of a definition that is being deleted, then lets it go.
    async fn finalize(&self, item: Loaded) -> Result<(), Status> {
        let now = now().to_string();
        let name = item.crd.metadata.name.clone();
        let mut raw = item.raw()?;
        conditions::set(
            &mut raw,
            &conditions::condition(
                "Terminating",
                "True",
                "InstanceDeletionInProgress",
                "CustomResource deletion is in progress",
            ),
            &now,
        );
        let Some(current) = self.write_status(&name, &raw).await? else {
            return Ok(());
        };
        let mut raw = current.raw()?;
        let crd = current.crd;

        let outcome = if crd.condition_is_true("Established") {
            match self.delete_instances(&crd).await {
                Ok(true) => conditions::condition(
                    "Terminating",
                    "False",
                    "InstanceDeletionCompleted",
                    "removed all instances",
                ),
                // Instances held by finalizers: the definition waits for them.
                Ok(false) => return Ok(()),
                Err(status) => {
                    let failed = conditions::condition(
                        "Terminating",
                        "True",
                        "InstanceDeletionFailed",
                        &format!("could not issue all deletes: {}", status.message),
                    );
                    conditions::set(&mut raw, &failed, &now);
                    self.write_status(&name, &raw).await?;
                    return Err(status);
                }
            }
        } else {
            conditions::condition(
                "Terminating",
                "False",
                "NeverEstablished",
                "resource was never established",
            )
        };
        conditions::set(&mut raw, &outcome, &now);
        if let Some(finalizers) = raw
            .pointer_mut("/metadata/finalizers")
            .and_then(Value::as_array_mut)
        {
            finalizers.retain(|f| f != CLEANUP_FINALIZER);
        }
        self.write_status(&name, &raw).await?;
        Ok(())
    }

    /// Whether no instance is left.
    async fn delete_instances(&self, crd: &Outline) -> Result<bool, Status> {
        let Some(version) = crd.storage_version() else {
            return Ok(true);
        };
        let gvr = GroupVersionResource::new(
            crd.spec.group.as_str(),
            version.name.as_str(),
            crd.status.accepted_names.plural.as_str(),
        );
        let scope = ResourceScope::all(gvr);
        if self.registry.resource(&scope.gvr).is_err() {
            return Ok(true);
        }
        self.registry
            .delete_collection(
                &self.user,
                &scope,
                &ListOptions::default(),
                &DeleteOptions::default(),
            )
            .await?;
        let left = self.registry.list(&scope, &ListOptions::default())?;
        Ok(left.items.is_empty())
    }

    fn register(&self, item: &Loaded) {
        let crd = &item.crd;
        let name = &crd.metadata.name;
        let mut served = self.served.lock().unwrap_or_else(PoisonError::into_inner);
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
        let mut served = self.served.lock().unwrap_or_else(PoisonError::into_inner);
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
    let mut infos = Vec::new();
    for (version, (raw_schema, schema)) in crd.spec.versions.iter().zip(&schemas) {
        if !version.served {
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
            &VERBS,
        );
        infos.push(Arc::new(info.with_list_kind(&names.list_kind)));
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
