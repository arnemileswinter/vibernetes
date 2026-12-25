//! Identifiers of API types, resources and objects.
//!
//! Built-in identifiers come from static tables and never allocate; identifiers of custom
//! resources are reference counted. Either way a clone costs at most one atomic increment per
//! component and no allocation.

use std::borrow::Borrow;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// User name of the API server towards kubelets.
pub const KUBELET_CLIENT: &str = "system:kube-apiserver";

/// An immutable string that is either static or shared.
#[derive(Clone)]
pub struct Name(Repr);

#[derive(Clone)]
enum Repr {
    Static(&'static str),
    Shared(Arc<str>),
}

impl Name {
    #[must_use]
    pub const fn from_static(s: &'static str) -> Self {
        Self(Repr::Static(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            Repr::Static(s) => s,
            Repr::Shared(s) => s,
        }
    }
}

impl Deref for Name {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for Name {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for Name {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for Name {
    fn from(s: &str) -> Self {
        Self(Repr::Shared(Arc::from(s)))
    }
}

impl From<String> for Name {
    fn from(s: String) -> Self {
        Self(Repr::Shared(Arc::from(s)))
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Name {}

impl PartialEq<str> for Name {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Name {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialOrd for Name {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Name {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Name {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Name {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}

/// The `apiVersion` string of a group and version: `v1` or `apps/v1`.
#[must_use]
pub fn api_version(group: &str, version: &str) -> String {
    if group.is_empty() {
        version.to_owned()
    } else {
        format!("{group}/{version}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unexpected GroupVersion string: {0}")]
pub struct ParseGroupVersionError(String);

/// Splits an `apiVersion` string into group and version.
///
/// # Errors
/// When the string has more than one `/`.
pub fn parse_api_version(s: &str) -> Result<(&str, &str), ParseGroupVersionError> {
    if s.is_empty() || s == "/" {
        return Ok(("", ""));
    }
    match s.split_once('/') {
        None => Ok(("", s)),
        Some((group, version)) if !version.contains('/') => Ok((group, version)),
        Some(_) => Err(ParseGroupVersionError(s.to_owned())),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupVersionKind {
    pub group: Name,
    pub version: Name,
    pub kind: Name,
}

impl GroupVersionKind {
    #[must_use]
    pub const fn from_static(
        group: &'static str,
        version: &'static str,
        kind: &'static str,
    ) -> Self {
        Self {
            group: Name::from_static(group),
            version: Name::from_static(version),
            kind: Name::from_static(kind),
        }
    }

    #[must_use]
    pub fn new(group: impl Into<Name>, version: impl Into<Name>, kind: impl Into<Name>) -> Self {
        Self {
            group: group.into(),
            version: version.into(),
            kind: kind.into(),
        }
    }

    #[must_use]
    pub fn api_version(&self) -> String {
        api_version(&self.group, &self.version)
    }

    #[must_use]
    pub fn group_kind(&self) -> GroupKind {
        GroupKind {
            group: self.group.clone(),
            kind: self.kind.clone(),
        }
    }
}

impl fmt::Display for GroupVersionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}, Kind={}", self.group, self.version, self.kind)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupVersionResource {
    pub group: Name,
    pub version: Name,
    pub resource: Name,
}

impl GroupVersionResource {
    #[must_use]
    pub const fn from_static(
        group: &'static str,
        version: &'static str,
        resource: &'static str,
    ) -> Self {
        Self {
            group: Name::from_static(group),
            version: Name::from_static(version),
            resource: Name::from_static(resource),
        }
    }

    #[must_use]
    pub fn new(
        group: impl Into<Name>,
        version: impl Into<Name>,
        resource: impl Into<Name>,
    ) -> Self {
        Self {
            group: group.into(),
            version: version.into(),
            resource: resource.into(),
        }
    }

    #[must_use]
    pub fn api_version(&self) -> String {
        api_version(&self.group, &self.version)
    }

    #[must_use]
    pub fn group_resource(&self) -> GroupResource {
        GroupResource {
            group: self.group.clone(),
            resource: self.resource.clone(),
        }
    }
}

impl fmt::Display for GroupVersionResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}, Resource={}",
            self.group, self.version, self.resource
        )
    }
}

/// Displays as `resource.group`, or just `resource` in the core group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupResource {
    pub group: Name,
    pub resource: Name,
}

impl GroupResource {
    #[must_use]
    pub const fn from_static(group: &'static str, resource: &'static str) -> Self {
        Self {
            group: Name::from_static(group),
            resource: Name::from_static(resource),
        }
    }

    #[must_use]
    pub fn new(group: impl Into<Name>, resource: impl Into<Name>) -> Self {
        Self {
            group: group.into(),
            resource: resource.into(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.group.is_empty() && self.resource.is_empty()
    }
}

impl fmt::Display for GroupResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            f.write_str(&self.resource)
        } else {
            write!(f, "{}.{}", self.resource, self.group)
        }
    }
}

/// Displays as `Kind.group`, or just `Kind` in the core group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupKind {
    pub group: Name,
    pub kind: Name,
}

impl GroupKind {
    #[must_use]
    pub const fn from_static(group: &'static str, kind: &'static str) -> Self {
        Self {
            group: Name::from_static(group),
            kind: Name::from_static(kind),
        }
    }

    #[must_use]
    pub fn new(group: impl Into<Name>, kind: impl Into<Name>) -> Self {
        Self {
            group: group.into(),
            kind: kind.into(),
        }
    }
}

impl fmt::Display for GroupKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.group.is_empty() {
            f.write_str(&self.kind)
        } else {
            write!(f, "{}.{}", self.kind, self.group)
        }
    }
}

/// A collection of objects: every object of a resource, or those in one namespace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceScope {
    pub gvr: GroupVersionResource,
    pub namespace: Option<Name>,
}

impl ResourceScope {
    /// All objects of the resource, across namespaces for a namespaced resource.
    #[must_use]
    pub const fn all(gvr: GroupVersionResource) -> Self {
        Self {
            gvr,
            namespace: None,
        }
    }

    #[must_use]
    pub fn namespaced(gvr: GroupVersionResource, namespace: impl Into<Name>) -> Self {
        Self {
            gvr,
            namespace: Some(namespace.into()),
        }
    }

    /// The object called `name` in this collection.
    #[must_use]
    pub fn object(&self, name: impl Into<Name>) -> ResourceRef {
        ResourceRef {
            gvr: self.gvr.clone(),
            namespace: self.namespace.clone(),
            name: name.into(),
            subresource: None,
        }
    }
}

/// One object, or one subresource of one object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceRef {
    pub gvr: GroupVersionResource,
    pub namespace: Option<Name>,
    pub name: Name,
    pub subresource: Option<Name>,
}

impl ResourceRef {
    #[must_use]
    pub fn cluster(gvr: GroupVersionResource, name: impl Into<Name>) -> Self {
        Self {
            gvr,
            namespace: None,
            name: name.into(),
            subresource: None,
        }
    }

    #[must_use]
    pub fn namespaced(
        gvr: GroupVersionResource,
        namespace: impl Into<Name>,
        name: impl Into<Name>,
    ) -> Self {
        Self {
            gvr,
            namespace: Some(namespace.into()),
            name: name.into(),
            subresource: None,
        }
    }

    #[must_use]
    pub fn subresource(mut self, subresource: impl Into<Name>) -> Self {
        self.subresource = Some(subresource.into());
        self
    }

    /// The collection this object belongs to.
    #[must_use]
    pub fn scope(&self) -> ResourceScope {
        ResourceScope {
            gvr: self.gvr.clone(),
            namespace: self.namespace.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
    const DEPLOYMENTS: GroupVersionResource =
        GroupVersionResource::from_static("apps", "v1", "deployments");

    #[test]
    fn static_and_shared_names_are_interchangeable() {
        let a = Name::from_static("pods");
        let b = Name::from("pods");
        assert_eq!(a, b);
        assert_eq!(a, "pods");
        let mut set = std::collections::HashSet::new();
        set.insert(a);
        assert!(set.contains(&b));
        assert!(set.contains("pods"));
    }

    #[test]
    fn display_matches_upstream() {
        assert_eq!(PODS.group_resource().to_string(), "pods");
        assert_eq!(DEPLOYMENTS.group_resource().to_string(), "deployments.apps");
        assert_eq!(
            GroupKind::from_static("apps", "Deployment").to_string(),
            "Deployment.apps"
        );
        assert_eq!(GroupKind::from_static("", "Pod").to_string(), "Pod");
        assert_eq!(DEPLOYMENTS.to_string(), "apps/v1, Resource=deployments");
        assert_eq!(
            GroupVersionKind::from_static("", "v1", "Pod").to_string(),
            "/v1, Kind=Pod"
        );
    }

    #[test]
    fn api_version_round_trip() {
        assert_eq!(PODS.api_version(), "v1");
        assert_eq!(DEPLOYMENTS.api_version(), "apps/v1");
        assert_eq!(parse_api_version("v1"), Ok(("", "v1")));
        assert_eq!(parse_api_version("apps/v1"), Ok(("apps", "v1")));
        assert_eq!(parse_api_version(""), Ok(("", "")));
        assert_eq!(parse_api_version("/"), Ok(("", "")));
        assert_eq!(parse_api_version("/v1"), Ok(("", "v1")));
        assert_eq!(
            parse_api_version("a/b/c").unwrap_err().to_string(),
            "unexpected GroupVersion string: a/b/c"
        );
    }

    #[test]
    fn references() {
        let r = ResourceRef::namespaced(PODS, "default", "web").subresource("status");
        assert_eq!(r.subresource.as_deref(), Some("status"));
        assert_eq!(r.scope(), ResourceScope::namespaced(PODS, "default"));
        assert_eq!(r.scope().object("web").name, "web");
        assert!(ResourceRef::cluster(PODS, "x").namespace.is_none());
    }

    #[test]
    fn name_serde() {
        let n: Name = serde_json::from_str("\"pods\"").unwrap();
        assert_eq!(serde_json::to_string(&n).unwrap(), "\"pods\"");
    }
}
