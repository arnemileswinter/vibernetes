//! The resources the registry serves and where their objects live in the store.

use std::collections::HashMap;

use bytes::Bytes;
use v8s_api::ident::{GroupKind, GroupResource, GroupVersionKind, GroupVersionResource};
use v8s_api::schema::{Schema, Tables};

use super::strategy::{self, Strategy};

/// How the store treats the objects of a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageClass {
    /// On disk before the write is acknowledged.
    Durable,
    /// Durable and encrypted at rest.
    Sealed,
    /// In memory only; gone after a restart.
    Volatile,
}

/// One served resource: its identity, schema, behaviour and storage.
pub struct ResourceInfo {
    pub gvr: GroupVersionResource,
    pub gvk: GroupVersionKind,
    pub namespaced: bool,
    pub schema: Option<Schema<'static>>,
    pub strategy: &'static dyn Strategy,
    /// Subresource names from the schema tables (`status`, `scale`, ...).
    pub subresources: Box<[&'static str]>,
    pub verbs: Box<[&'static str]>,
    prefix: Box<str>,
}

impl ResourceInfo {
    #[must_use]
    pub fn group_resource(&self) -> GroupResource {
        self.gvr.group_resource()
    }

    #[must_use]
    pub fn group_kind(&self) -> GroupKind {
        self.gvk.group_kind()
    }

    #[must_use]
    pub fn has_status(&self) -> bool {
        self.subresources.contains(&"status")
    }

    #[must_use]
    pub fn has_verb(&self, verb: &str) -> bool {
        self.verbs.contains(&verb)
    }

    /// The store key of an object. `namespace` is ignored for cluster-scoped resources.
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
        if let (true, Some(namespace)) = (self.namespaced, namespace) {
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

/// Every served resource, by group and resource name. All versions of a group share one
/// stored form, that of the group's preferred version, which is the only one served.
pub struct Catalog {
    resources: HashMap<GroupResource, ResourceInfo>,
}

impl Catalog {
    #[must_use]
    pub fn builtin() -> Self {
        let mut resources = HashMap::new();
        for group in Tables::builtin().groups() {
            let version = group.preferred_version();
            if !served(version.version()) {
                continue;
            }
            for resource in version.resources().filter(|r| !r.is_subresource()) {
                let (kind_group, kind_version, kind) = resource.kind();
                let info = ResourceInfo {
                    gvr: GroupVersionResource::new(
                        group.name(),
                        version.version(),
                        resource.name(),
                    ),
                    gvk: GroupVersionKind::new(kind_group, kind_version, kind),
                    namespaced: resource.namespaced(),
                    schema: resource.schema(),
                    strategy: strategy::for_resource(group.name(), resource.name()),
                    subresources: resource
                        .subresources()
                        .filter_map(|s| s.name().split_once('/').map(|(_, sub)| sub))
                        .collect(),
                    verbs: resource.verbs().collect(),
                    prefix: prefix_of(group.name(), resource.name()),
                };
                resources.insert(info.group_resource(), info);
            }
        }
        Self { resources }
    }

    /// The resource, if it exists and is served at the version asked for.
    #[must_use]
    pub fn get(&self, gvr: &GroupVersionResource) -> Option<&ResourceInfo> {
        self.resources
            .get(&gvr.group_resource())
            .filter(|info| info.gvr.version == gvr.version)
    }

    /// The resource at whatever version it is served.
    #[must_use]
    pub fn served(&self, group: &str, resource: &str) -> Option<&ResourceInfo> {
        self.resources.get(&GroupResource::new(group, resource))
    }

    pub fn iter(&self) -> impl Iterator<Item = &ResourceInfo> {
        self.resources.values()
    }

    /// Store prefixes by class, for the store configuration.
    #[must_use]
    pub fn prefixes(&self, class: StorageClass) -> Vec<Bytes> {
        self.iter()
            .filter(|info| info.strategy.storage_class() == class)
            .map(|info| Bytes::copy_from_slice(info.prefix.as_bytes()))
            .collect()
    }
}
