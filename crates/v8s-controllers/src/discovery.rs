//! What the server tells controllers about the resources it serves.
//!
//! Controllers that work on arbitrary resources (namespace deletion, garbage collection,
//! quota) ask here which resources exist instead of fetching discovery documents.

use v8s_api::ident::{GroupVersionResource, Name};

/// The verbs a resource supports, as discovery lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Verbs(u16);

impl Verbs {
    pub const CREATE: Self = Self(1);
    pub const DELETE: Self = Self(1 << 1);
    pub const DELETE_COLLECTION: Self = Self(1 << 2);
    pub const GET: Self = Self(1 << 3);
    pub const LIST: Self = Self(1 << 4);
    pub const PATCH: Self = Self(1 << 5);
    pub const UPDATE: Self = Self(1 << 6);
    pub const WATCH: Self = Self(1 << 7);
    pub const ALL: Self = Self(0xff);

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The set named by discovery verb strings; unknown verbs are ignored.
    #[must_use]
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        names.into_iter().fold(Self::default(), |verbs, name| {
            verbs.union(match name {
                "create" => Self::CREATE,
                "delete" => Self::DELETE,
                "deletecollection" => Self::DELETE_COLLECTION,
                "get" => Self::GET,
                "list" => Self::LIST,
                "patch" => Self::PATCH,
                "update" => Self::UPDATE,
                "watch" => Self::WATCH,
                _ => Self::default(),
            })
        })
    }
}

/// One resource at the version the server prefers for its group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiResource {
    pub gvr: GroupVersionResource,
    pub kind: Name,
    pub namespaced: bool,
    pub verbs: Verbs,
}

/// Why the resources of a group version are not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Undiscovered {
    /// The server has not loaded yet what is stored of them.
    Loading,
    /// Their extension API server does not answer. What it served when it last did, if it
    /// ever has.
    Remote(Option<Vec<ApiResource>>),
}

/// A group version whose resources could not be determined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryFailure {
    pub group_version: String,
    pub message: String,
    pub cause: Undiscovered,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Discovered {
    pub resources: Vec<ApiResource>,
    pub failures: Vec<DiscoveryFailure>,
}

impl Discovered {
    /// The message upstream clients give for a partially failed discovery, or `None` when
    /// nothing failed.
    #[must_use]
    pub fn failure_message(&self) -> Option<String> {
        if self.failures.is_empty() {
            return None;
        }
        let mut groups: Vec<String> = self
            .failures
            .iter()
            .map(|f| format!("{}: {}", f.group_version, f.message))
            .collect();
        groups.sort();
        Some(format!(
            "unable to retrieve the complete list of server APIs: {}",
            groups.join(", ")
        ))
    }
}

/// Implemented by the server over its registry and aggregation layer.
pub trait Discovery: Send + Sync {
    /// Every served resource, subresources excluded, each once at its group's preferred
    /// version.
    fn preferred_resources(&self) -> Discovered;

    /// Whether an extension API server serves the resource. Such a resource is reached
    /// only by a controller as its own service account, not through the shared informers.
    fn is_remote(&self, _resource: &GroupVersionResource) -> bool {
        false
    }
}
