//! The one interface through which controllers, the scheduler, the node agent and the service
//! proxy reach the API.
//!
//! The server implements [`Client`] in-process on top of the registry; agents implement it
//! over HTTP/2. Callers hold an `Arc<dyn Client>` and cannot tell which one they have.
//!
//! The trait is dynamic on purpose: it deals in resource identifiers and JSON bytes, so one
//! implementation serves every resource, and it is object safe, so consumer code is compiled
//! once however many implementations exist. Typed access is a layer on top ([`Typed`]) that
//! decodes on demand.

pub mod cache;
pub mod conformance;
pub mod fake;
mod listwatch;
pub mod queue;
mod typed;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use serde::de::DeserializeOwned;

pub use self::listwatch::{ListWatch, ListWatchEvent, ListWatchOptions};
pub use self::typed::{Typed, TypedList};
use crate::ident::{ResourceRef, ResourceScope};
use crate::meta::{MetaError, ObjectMeta};
use crate::status::Status;

pub type Result<T, E = Status> = std::result::Result<T, E>;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Events of one watch, in revision order. The stream ends after an `Err`, and may end
/// without one when the server closes the watch; either way the consumer resumes from the
/// last revision it saw, or lists again if the error says that revision is gone
/// ([`Status::requires_relist`]).
pub type WatchStream = Pin<Box<dyn Stream<Item = Result<WatchEvent>> + Send>>;

/// An object as served: its JSON and the metadata extracted from it. Both parts are shared,
/// so a clone is two reference count increments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub bytes: Bytes,
    pub meta: Arc<ObjectMeta>,
}

impl Object {
    /// Wraps served bytes, extracting their metadata.
    ///
    /// # Errors
    /// When the bytes are not a JSON object with well-formed metadata.
    pub fn from_bytes(bytes: Bytes) -> Result<Self, MetaError> {
        let meta = Arc::new(ObjectMeta::from_json(&bytes)?);
        Ok(Self { bytes, meta })
    }

    /// Decodes the typed view a caller needs.
    ///
    /// # Errors
    /// When the object does not have the shape of `T`.
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.bytes)
    }

    /// The object as `PartialObjectMetadata`: its metadata without spec and status.
    ///
    /// # Errors
    /// When the bytes are not a JSON object.
    pub fn metadata_only(&self) -> Result<Self, MetaError> {
        Self::from_bytes(crate::meta::partial_object_metadata(&self.bytes)?)
    }
}

struct MetadataOnly(WatchStream);

impl Stream for MetadataOnly {
    type Item = Result<WatchEvent>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let reduce = |object: Object| object.metadata_only().map_err(Status::internal_error);
        self.0.as_mut().poll_next(cx).map(|event| {
            Some(match event? {
                Ok(WatchEvent::Added(object)) => reduce(object).map(WatchEvent::Added),
                Ok(WatchEvent::Modified(object)) => reduce(object).map(WatchEvent::Modified),
                Ok(WatchEvent::Deleted(object)) => reduce(object).map(WatchEvent::Deleted),
                other => other,
            })
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectList {
    /// The revision the list is consistent at; a watch from it misses nothing.
    pub resource_version: String,
    /// Set when the list was cut at `limit`; pass it back to get the next page.
    pub continue_token: Option<String>,
    pub remaining_item_count: Option<u64>,
    pub items: Vec<Object>,
}

/// How `resource_version` constrains a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceVersionMatch {
    /// State at least as new as the given revision.
    NotOlderThan,
    /// State exactly at the given revision.
    Exact,
}

impl ResourceVersionMatch {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotOlderThan => "NotOlderThan",
            Self::Exact => "Exact",
        }
    }
}

/// Selectors are in their wire syntax; the implementation parses and validates them exactly
/// as it does for any other request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListOptions {
    pub label_selector: Option<String>,
    pub field_selector: Option<String>,
    /// Page size. The response carries a continue token when more items exist.
    pub limit: Option<u32>,
    pub continue_token: Option<String>,
    /// Unset or `"0"`: the current state. Otherwise interpreted by `resource_version_match`,
    /// which defaults to [`ResourceVersionMatch::NotOlderThan`].
    pub resource_version: Option<String>,
    pub resource_version_match: Option<ResourceVersionMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WatchOptions {
    pub label_selector: Option<String>,
    pub field_selector: Option<String>,
    /// Events after this revision. Unset or `"0"`: the current objects as `Added` events,
    /// then changes.
    pub resource_version: Option<String>,
    /// Ask for periodic [`WatchEvent::Bookmark`]s that advance the resume point while
    /// nothing matching changes.
    pub allow_bookmarks: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchEvent {
    Added(Object),
    Modified(Object),
    /// The object's last state, with the revision of its deletion.
    Deleted(Object),
    /// No change; every event up to this revision has been delivered.
    Bookmark {
        resource_version: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WriteOptions {
    /// Run admission and validation but persist nothing.
    pub dry_run: bool,
    /// The name recorded as owner of the fields this write sets. Required for apply patches.
    pub field_manager: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchType {
    /// RFC 6902.
    Json,
    /// RFC 7386.
    Merge,
    StrategicMerge,
    /// Server-side apply.
    Apply,
}

impl PatchType {
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Json => "application/json-patch+json",
            Self::Merge => "application/merge-patch+json",
            Self::StrategicMerge => "application/strategic-merge-patch+json",
            Self::Apply => "application/apply-patch+yaml",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Patch {
    pub patch_type: PatchType,
    pub body: Bytes,
    /// For apply patches: take over fields owned by other managers instead of failing.
    pub force: bool,
}

impl Patch {
    #[must_use]
    pub fn merge(body: impl Into<Bytes>) -> Self {
        Self {
            patch_type: PatchType::Merge,
            body: body.into(),
            force: false,
        }
    }

    #[must_use]
    pub fn apply(body: impl Into<Bytes>, force: bool) -> Self {
        Self {
            patch_type: PatchType::Apply,
            body: body.into(),
            force,
        }
    }
}

/// What happens to the objects owned by a deleted object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PropagationPolicy {
    Orphan,
    /// Delete the owner now, its dependents afterwards.
    Background,
    /// Keep the owner, marked as deleting, until its blocking dependents are gone.
    Foreground,
}

impl PropagationPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Orphan => "Orphan",
            Self::Background => "Background",
            Self::Foreground => "Foreground",
        }
    }
}

/// The delete happens only if the object still is what the caller thinks it is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Preconditions {
    pub uid: Option<String>,
    pub resource_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeleteOptions {
    pub grace_period_seconds: Option<i64>,
    pub preconditions: Preconditions,
    pub propagation_policy: Option<PropagationPolicy>,
    pub dry_run: bool,
}

tokio::task_local! {
    static ANSWER_LIMIT: Duration;
}

/// Runs `calls` with a limit on how long a server may take to begin its answer to each
/// request made in them. A client that reaches the API over a network then asks another
/// server as well and goes on with the one that answers first. A read has that answer; a
/// write fails if that is another server than the one that has it. Other clients take no notice.
///
/// For the few calls that must not wait for a server that is gone, such as a heartbeat.
/// The limit does not reach into tasks spawned by `calls`.
pub async fn answered_within<F: Future>(limit: Duration, calls: F) -> F::Output {
    ANSWER_LIMIT.scope(limit, calls).await
}

/// The limit [`answered_within`] has set around the caller.
#[must_use]
pub fn answer_limit() -> Option<Duration> {
    ANSWER_LIMIT.try_with(|limit| *limit).ok()
}

/// The API as its consumers see it.
///
/// Every operation fails with the [`Status`] an HTTP client would receive. A [`ResourceRef`]
/// with a subresource addresses that subresource: `get`, `update` and `patch` work on
/// `status` and `scale` that way.
pub trait Client: Send + Sync {
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>>;

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>>;

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>>;

    /// Asks for a [`WatchEvent::Bookmark`] on every watch opened with this client that allows
    /// them, each once it has delivered what happened until now. For a consumer that has to
    /// know how far its watches are. A request can be lost while a watch is being opened, and
    /// clients that cannot pass it on ignore it.
    fn request_bookmarks(&self) {}

    /// [`Client::list`] for consumers that need only metadata: every item is the
    /// `PartialObjectMetadata` of its object. An implementation that can ask the server for
    /// this form overrides it so that the full objects are never transferred.
    fn list_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        Box::pin(async move {
            let mut list = self.list(scope, options).await?;
            for item in &mut list.items {
                *item = item.metadata_only().map_err(Status::internal_error)?;
            }
            Ok(list)
        })
    }

    /// [`Client::watch`] delivering `PartialObjectMetadata`, as [`Client::list_metadata`].
    fn watch_metadata<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        Box::pin(async move {
            let events = self.watch(scope, options).await?;
            Ok(Box::pin(MetadataOnly(events)) as WatchStream)
        })
    }

    /// Creates the object in `body`, whose name or `generateName` is in its metadata.
    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>>;

    /// Posts to a subresource of an existing object: `binding`, `eviction`, `token` and the
    /// like. The response is whatever that subresource answers, often a `Status`.
    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes>>;

    /// Replaces the object. A `metadata.resourceVersion` in `body` makes the update
    /// conditional: it fails with a conflict unless that is still the current revision.
    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>>;

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>>;

    /// Deletes the object. Returns its state when it still exists afterwards, waiting for
    /// finalizers or a grace period, and `None` when it is gone.
    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>>>;

    /// Deletes every object in `scope` that `selection` matches.
    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<()>>;
}

#[cfg(test)]
mod tests;
