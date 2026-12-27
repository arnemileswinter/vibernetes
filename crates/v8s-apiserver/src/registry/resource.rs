//! The resources the registry serves and where their objects live in the store.

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, PoisonError, RwLock};

use bytes::Bytes;
use v8s_api::ident::{GroupKind, GroupResource, GroupVersionKind, GroupVersionResource};
use v8s_api::schema::{OwnedSchema, Schema, Tables};
use v8s_store::{Limit, Volatile};

use super::strategy::{self, Strategy};
use crate::deprecation::Deprecation;

/// How the store treats the objects of a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageClass {
    /// On disk before the write is acknowledged.
    Durable,
    /// Durable and encrypted at rest.
    Sealed,
    /// Durable, within the limit.
    Bounded(Limit),
    /// In memory only, within the limit; gone after a restart.
    Volatile(Limit),
}

/// Where the schema table of a resource lives: in the static built-in tables, or in a
/// table built at run time from a CustomResourceDefinition.
#[derive(Clone)]
enum SchemaSource {
    Builtin(Option<Schema<'static>>),
    Owned(Arc<OwnedSchema>),
}

/// The behaviour of a resource: one of the built-in strategies, or one built at run time.
#[derive(Clone)]
pub enum StrategyRef {
    Static(&'static dyn Strategy),
    Shared(Arc<dyn Strategy>),
}

impl Deref for StrategyRef {
    type Target = dyn Strategy;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Static(strategy) => *strategy,
            Self::Shared(strategy) => &**strategy,
        }
    }
}

/// What a request to a resource or to one of its subresources holds.
#[derive(Clone, Copy)]
pub(crate) struct Form<'a> {
    pub kind: &'a GroupVersionKind,
    pub schema: Option<Schema<'a>>,
    /// Whether the schema comes from a definition: see [`ResourceInfo::is_custom`].
    pub custom: bool,
}

/// The form of a subresource that is a kind of its own.
struct Foreign {
    subresource: &'static str,
    kind: GroupVersionKind,
    schema: Option<Schema<'static>>,
}

impl Foreign {
    /// The `scale` of a resource that is not built in.
    fn scale() -> Self {
        Self {
            subresource: "scale",
            kind: GroupVersionKind::from_static("autoscaling", "v1", "Scale"),
            schema: Tables::builtin().kind("autoscaling", "v1", "Scale"),
        }
    }
}

/// One served resource: its identity, schema, behaviour and storage.
pub struct ResourceInfo {
    pub gvr: GroupVersionResource,
    pub gvk: GroupVersionKind,
    pub namespaced: bool,
    schema: SchemaSource,
    pub strategy: StrategyRef,
    /// Subresource names from the schema tables (`status`, `scale`, ...).
    pub subresources: Box<[&'static str]>,
    /// What can be done with the subresources of a built-in resource.
    subresource_verbs: Box<[(&'static str, &'static str)]>,
    foreign: Box<[Foreign]>,
    pub verbs: Box<[&'static str]>,
    prefix: Box<str>,
    list_kind: Option<Box<str>>,
    pub(crate) deprecation: Option<Deprecation>,
}

impl ResourceInfo {
    /// A resource that is not in the built-in tables. All versions of one group and
    /// resource share their stored objects.
    #[must_use]
    pub fn dynamic(
        gvr: GroupVersionResource,
        gvk: GroupVersionKind,
        namespaced: bool,
        schema: Arc<OwnedSchema>,
        strategy: Arc<dyn Strategy>,
        subresources: &[&'static str],
        verbs: &[&'static str],
    ) -> Self {
        let prefix = prefix_of(&gvr.group, &gvr.resource);
        Self {
            gvr,
            gvk,
            namespaced,
            schema: SchemaSource::Owned(schema),
            strategy: StrategyRef::Shared(strategy),
            subresources: subresources.into(),
            subresource_verbs: Box::default(),
            foreign: subresources
                .contains(&"scale")
                .then(Foreign::scale)
                .into_iter()
                .collect(),
            verbs: verbs.into(),
            prefix,
            list_kind: None,
            deprecation: None,
        }
    }

    #[must_use]
    pub fn schema(&self) -> Option<Schema<'_>> {
        match &self.schema {
            SchemaSource::Builtin(schema) => *schema,
            SchemaSource::Owned(schema) => Some(schema.root()),
        }
    }

    /// Whether the resource was registered at run time: its schema describes only what
    /// the definition's author wrote, not type and object metadata.
    #[must_use]
    pub fn is_custom(&self) -> bool {
        matches!(self.schema, SchemaSource::Owned(_))
    }

    /// What a request to `subresource`, or without one to the resource itself, holds. It
    /// is the server that knows: what a body calls itself is only compared with it.
    #[must_use]
    pub(crate) fn form(&self, subresource: Option<&str>) -> Form<'_> {
        let foreign =
            subresource.and_then(|name| self.foreign.iter().find(|form| form.subresource == name));
        match foreign {
            Some(foreign) => Form {
                kind: &foreign.kind,
                schema: foreign.schema,
                custom: false,
            },
            None => Form {
                kind: &self.gvk,
                schema: self.schema(),
                custom: self.is_custom(),
            },
        }
    }

    #[must_use]
    pub fn group_resource(&self) -> GroupResource {
        self.gvr.group_resource()
    }

    #[must_use]
    pub fn group_kind(&self) -> GroupKind {
        self.gvk.group_kind()
    }

    /// The kind of a list of this resource's objects.
    #[must_use]
    pub fn list_kind(&self) -> String {
        match &self.list_kind {
            Some(kind) => kind.to_string(),
            None => format!("{}List", self.gvk.kind),
        }
    }

    /// Names the list kind, where it is not the kind with `List` appended.
    #[must_use]
    pub fn with_list_kind(mut self, kind: &str) -> Self {
        self.list_kind = Some(kind.into());
        self
    }

    #[must_use]
    pub(crate) fn with_deprecation(mut self, deprecation: Option<Deprecation>) -> Self {
        self.deprecation = deprecation;
        self
    }

    #[must_use]
    pub fn has_status(&self) -> bool {
        self.subresources.contains(&"status")
    }

    #[must_use]
    pub fn has_verb(&self, verb: &str) -> bool {
        self.verbs.contains(&verb)
    }

    /// Whether `verb` can be asked of `subresource`: one that is only created, as an
    /// eviction is, has nothing to read.
    #[must_use]
    pub fn has_subresource_verb(&self, subresource: &str, verb: &str) -> bool {
        if self.is_custom() {
            return self.subresources.contains(&subresource)
                && matches!(verb, "get" | "patch" | "update");
        }
        self.subresource_verbs.contains(&(subresource, verb))
    }

    /// The store key of an object. `namespace` is None exactly for cluster-scoped
    /// resources.
    #[must_use]
    pub fn key(&self, namespace: Option<&str>, name: &str) -> Bytes {
        let mut key = self.collection(namespace);
        key.push_str(name);
        Bytes::from(key)
    }

    /// The prefix of every key in a namespace, or of the whole resource.
    #[must_use]
    pub fn prefix(&self, namespace: Option<&str>) -> Bytes {
        Bytes::from(self.collection(namespace))
    }

    fn collection(&self, namespace: Option<&str>) -> String {
        let mut key = String::with_capacity(self.prefix.len() + 80);
        key.push_str(&self.prefix);
        if let Some(namespace) = namespace {
            key.push_str(namespace);
            key.push('/');
        }
        key
    }

    /// The part of a store key after the resource prefix: `namespace/name` or `name`.
    #[must_use]
    pub fn relative<'a>(&self, key: &'a [u8]) -> &'a [u8] {
        key.get(self.prefix.len()..).unwrap_or_default()
    }

    #[must_use]
    pub fn resource_prefix(&self) -> &str {
        &self.prefix
    }
}

/// Whether a version is served: stable versions only, as upstream does by default.
fn served(version: &str) -> bool {
    version
        .strip_prefix('v')
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn prefix_of(group: &str, resource: &str) -> Box<str> {
    let group = if group.is_empty() { "core" } else { group };
    format!("/{group}/{resource}/").into()
}

/// Every served resource. The versions of a built-in resource share one stored form, that
/// of the group's preferred version, which comes first. Resources registered at run time
/// may serve several versions too.
pub struct Catalog {
    builtin: HashMap<GroupResource, Vec<Arc<ResourceInfo>>>,
    dynamic: RwLock<HashMap<GroupResource, Vec<Arc<ResourceInfo>>>>,
}

impl Catalog {
    #[must_use]
    pub fn builtin() -> Self {
        let mut resources: HashMap<GroupResource, Vec<Arc<ResourceInfo>>> = HashMap::new();
        for group in Tables::builtin().groups() {
            let preferred = group.preferred_version();
            if !served(preferred.version()) {
                continue;
            }
            let others = group
                .versions()
                .filter(|v| served(v.version()) && v.version() != preferred.version());
            for (version, resource) in std::iter::once(preferred)
                .chain(others)
                .flat_map(|v| v.resources().map(move |r| (v, r)))
                .filter(|(_, r)| !r.is_subresource())
            {
                let (kind_group, kind_version, kind) = resource.kind();
                let gvr =
                    GroupVersionResource::new(group.name(), version.version(), resource.name());
                let info = ResourceInfo {
                    deprecation: Deprecation::of_built_in(&gvr, kind),
                    gvr,
                    gvk: GroupVersionKind::new(kind_group, kind_version, kind),
                    namespaced: resource.namespaced(),
                    schema: SchemaSource::Builtin(resource.schema()),
                    strategy: StrategyRef::Static(strategy::for_version(
                        group.name(),
                        version.version(),
                        resource.name(),
                    )),
                    subresources: resource
                        .subresources()
                        .filter_map(|s| s.name().split_once('/').map(|(_, sub)| sub))
                        .collect(),
                    subresource_verbs: resource
                        .subresources()
                        .filter_map(|s| Some((s, s.name().split_once('/')?.1)))
                        .flat_map(|(s, name)| s.verbs().map(move |verb| (name, verb)))
                        .collect(),
                    foreign: resource
                        .subresources()
                        .filter(|s| s.kind() != resource.kind())
                        .filter_map(|s| {
                            let (group, version, kind) = s.kind();
                            Some(Foreign {
                                subresource: s.name().split_once('/')?.1,
                                kind: GroupVersionKind::new(group, version, kind),
                                schema: s.schema(),
                            })
                        })
                        .collect(),
                    verbs: resource.verbs().collect(),
                    prefix: prefix_of(group.name(), resource.name()),
                    list_kind: None,
                };
                resources
                    .entry(info.group_resource())
                    .or_default()
                    .push(Arc::new(info));
            }
        }
        Self {
            builtin: resources,
            dynamic: RwLock::default(),
        }
    }

    /// The resource, if it exists and is served at the version asked for.
    #[must_use]
    pub fn get(&self, gvr: &GroupVersionResource) -> Option<Arc<ResourceInfo>> {
        let resource = gvr.group_resource();
        if let Some(versions) = self.builtin.get(&resource) {
            return versions
                .iter()
                .find(|info| info.gvr.version == gvr.version)
                .cloned();
        }
        let dynamic = self.dynamic.read().unwrap_or_else(PoisonError::into_inner);
        dynamic
            .get(&resource)?
            .iter()
            .find(|info| info.gvr.version == gvr.version)
            .cloned()
    }

    /// The resource at whatever version it is served.
    #[must_use]
    pub fn served(&self, group: &str, resource: &str) -> Option<Arc<ResourceInfo>> {
        let resource = GroupResource::new(group, resource);
        if let Some(versions) = self.builtin.get(&resource) {
            return versions.first().cloned();
        }
        let dynamic = self.dynamic.read().unwrap_or_else(PoisonError::into_inner);
        dynamic.get(&resource)?.first().cloned()
    }

    /// The other forms a resource is served in: its other versions, and the built-in
    /// resources that show its objects in another shape.
    #[must_use]
    pub fn equivalents(&self, gvr: &GroupVersionResource) -> Vec<Arc<ResourceInfo>> {
        let resource = gvr.group_resource();
        let mut found: Vec<Arc<ResourceInfo>> = Vec::new();
        {
            let dynamic = self.dynamic.read().unwrap_or_else(PoisonError::into_inner);
            let versions = self
                .builtin
                .get(&resource)
                .or_else(|| dynamic.get(&resource));
            found.extend(
                versions
                    .into_iter()
                    .flatten()
                    .filter(|info| info.gvr.version != gvr.version)
                    .cloned(),
            );
        }
        let version = |gvr: &GroupVersionResource| {
            let versions = self.builtin.get(&gvr.group_resource())?;
            versions.iter().find(|info| info.gvr == *gvr)
        };
        let shown = version(gvr)
            .and_then(|info| info.strategy.alias())
            .map(super::strategy::Alias::target);
        if let Some(target) = shown.as_ref().and_then(version) {
            found.push(Arc::clone(target));
        }
        for info in self.builtin.values().flatten() {
            let shows = info.gvr.group_resource() != resource
                && info
                    .strategy
                    .alias()
                    .is_some_and(|alias| alias.target().group_resource() == resource);
            if shows {
                found.push(Arc::clone(info));
            }
        }
        found
    }

    /// Replaces the served versions of a resource that is not built in. An empty set
    /// stops serving it. Returns false, and changes nothing, for a built-in resource.
    pub fn set_dynamic(&self, resource: &GroupResource, versions: Vec<Arc<ResourceInfo>>) -> bool {
        if self.builtin.contains_key(resource) {
            return false;
        }
        let mut dynamic = self.dynamic.write().unwrap_or_else(PoisonError::into_inner);
        if versions.is_empty() {
            dynamic.remove(resource);
            return true;
        }
        for old in dynamic.get(resource).into_iter().flatten() {
            let new = versions.iter().find(|new| new.gvr == old.gvr);
            if let (Some(old), Some(new)) = (
                &old.deprecation,
                new.and_then(|new| new.deprecation.as_ref()),
            ) {
                new.succeed(old);
            }
        }
        dynamic.insert(resource.clone(), versions);
        true
    }

    /// Every served resource version, as of now.
    pub fn iter(&self) -> impl Iterator<Item = Arc<ResourceInfo>> {
        let dynamic = self.dynamic.read().unwrap_or_else(PoisonError::into_inner);
        let all: Vec<_> = self
            .builtin
            .values()
            .chain(dynamic.values())
            .flatten()
            .cloned()
            .collect();
        all.into_iter()
    }

    /// Store prefixes of the built-in resources by class, for the store configuration.
    #[must_use]
    pub fn prefixes(&self, class: StorageClass) -> Vec<Bytes> {
        self.builtin
            .values()
            .filter_map(|versions| versions.first())
            .filter(|info| info.strategy.storage_class() == class)
            .map(|info| Bytes::copy_from_slice(info.prefix.as_bytes()))
            .collect()
    }

    /// What the built-in resources have that is volatile or bounded, for the store
    /// configuration.
    #[must_use]
    pub fn volatile(&self) -> Vec<Volatile> {
        self.builtin
            .values()
            .filter_map(|versions| versions.first())
            .filter_map(|info| {
                let (limit, on_disk) = match info.strategy.storage_class() {
                    StorageClass::Volatile(limit) => (limit, false),
                    StorageClass::Bounded(limit) => (limit, true),
                    StorageClass::Durable | StorageClass::Sealed => return None,
                };
                Some(Volatile {
                    prefix: Bytes::copy_from_slice(info.prefix.as_bytes()),
                    limit,
                    on_disk,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strategy_and_the_tables_agree_which_subresources_are_a_kind_of_their_own() {
        for info in Catalog::builtin().iter() {
            for subresource in info.strategy.foreign_subresources() {
                let form = info.form(Some(subresource));
                assert_eq!(
                    form.kind.kind, "Scale",
                    "{} {subresource}",
                    info.gvr.resource
                );
                assert!(form.schema.is_some(), "{} {subresource}", info.gvr.resource);
            }
        }
        let catalog = Catalog::builtin();
        for (group, resource, subresource, kind) in [
            ("", "pods", "binding", ("", "v1", "Binding")),
            ("", "pods", "eviction", ("policy", "v1", "Eviction")),
            (
                "",
                "serviceaccounts",
                "token",
                ("authentication.k8s.io", "v1", "TokenRequest"),
            ),
            (
                "",
                "replicationcontrollers",
                "scale",
                ("autoscaling", "v1", "Scale"),
            ),
            (
                "apps",
                "deployments",
                "scale",
                ("autoscaling", "v1", "Scale"),
            ),
            (
                "apps",
                "replicasets",
                "scale",
                ("autoscaling", "v1", "Scale"),
            ),
            (
                "apps",
                "statefulsets",
                "scale",
                ("autoscaling", "v1", "Scale"),
            ),
            ("", "pods", "status", ("", "v1", "Pod")),
            ("", "pods", "resize", ("", "v1", "Pod")),
            ("", "pods", "ephemeralcontainers", ("", "v1", "Pod")),
            ("", "namespaces", "finalize", ("", "v1", "Namespace")),
        ] {
            let info = catalog.served(group, resource).unwrap();
            assert!(
                info.subresources.contains(&subresource),
                "{resource}/{subresource}"
            );
            let form = info.form(Some(subresource));
            assert_eq!(*form.kind, GroupVersionKind::new(kind.0, kind.1, kind.2));
            assert!(form.schema.is_some(), "{resource}/{subresource}");
        }
    }
}
