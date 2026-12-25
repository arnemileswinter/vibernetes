//! Watch: initial state, live changes seen through a selector, bookmarks.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, timeout_at};
use v8s_api::ident::ResourceScope;
use v8s_api::meta::StoreEncoding;
use v8s_api::status::Status;
use v8s_store::{Event, WatchError};

use super::alias::Aliased;
use super::list::{ListOptions, NOT_OLDER_THAN, Selection, validate};
use super::{Registry, convert, parse_resource_version};

/// How often an idle watch that asked for bookmarks gets one.
const BOOKMARK_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchEvent {
    /// Stored bytes, shared with the store and every other watcher.
    Added(Bytes),
    Modified(Bytes),
    /// The object's last state with the revision of its deletion.
    Deleted(Bytes),
    Bookmark {
        revision: u64,
        /// This bookmark ends the initial events of a watch that asked for them.
        initial_events_end: bool,
    },
    /// The watch cannot continue; the stream ends after this.
    Error(Status),
}

/// The events of one watch, in revision order.
pub struct Watch {
    initial: std::vec::IntoIter<Bytes>,
    initial_end: Option<u64>,
    failed: Option<Status>,
    live: Option<v8s_store::Watch>,
    selection: Selection,
    next_bookmark: Option<Instant>,
    /// Set when the objects are watched through an alias of their resource.
    alias: Option<Aliased>,
    /// What the client is shown of each object instead of the object.
    view: Option<fn(&Bytes) -> Bytes>,
}

/// `bytes` with `revision` as its resource version.
fn restamp(bytes: &Bytes, revision: u64) -> Bytes {
    serde_json::from_slice(bytes)
        .ok()
        .and_then(|object| StoreEncoding::new(&object).ok())
        .map_or_else(
            || bytes.clone(),
            |encoding| encoding.with_revision(revision),
        )
}

impl Watch {
    /// Shows the client `view` of every object from here on.
    pub fn view_through(&mut self, view: fn(&Bytes) -> Bytes) {
        self.view = Some(view);
    }

    /// The next event; `None` when the watch is over and the client should watch again
    /// from the last revision it saw.
    pub async fn next(&mut self) -> Option<WatchEvent> {
        let event = self.next_stored().await?;
        let (alias, view) = (self.alias, self.view);
        let outward = |object: Bytes| {
            let object = match alias {
                Some(alias) => alias.outward(&object),
                None => object,
            };
            match view {
                Some(view) => view(&object),
                None => object,
            }
        };
        Some(match event {
            WatchEvent::Added(object) => WatchEvent::Added(outward(object)),
            WatchEvent::Modified(object) => WatchEvent::Modified(outward(object)),
            WatchEvent::Deleted(object) => WatchEvent::Deleted(outward(object)),
            other => other,
        })
    }

    async fn next_stored(&mut self) -> Option<WatchEvent> {
        while let Some(object) = self.initial.next() {
            let event = self.served(WatchEvent::Added(object)).await;
            if let WatchEvent::Added(served) = &event
                && self.selection.defers()
                && !self.selection.matches_served(served)
            {
                continue;
            }
            return Some(event);
        }
        if let Some(revision) = self.initial_end.take() {
            return Some(WatchEvent::Bookmark {
                revision,
                initial_events_end: true,
            });
        }
        if let Some(status) = self.failed.take() {
            self.live = None;
            return Some(WatchEvent::Error(status));
        }
        loop {
            let live = self.live.as_mut()?;
            let event = match self.next_bookmark {
                None => live.recv().await,
                Some(at) => match timeout_at(at, live.recv()).await {
                    Ok(event) => event,
                    Err(_) => {
                        self.next_bookmark = Some(Instant::now() + BOOKMARK_INTERVAL);
                        match live.progress() {
                            Some(revision) => {
                                return Some(WatchEvent::Bookmark {
                                    revision,
                                    initial_events_end: false,
                                });
                            }
                            None => continue,
                        }
                    }
                },
            };
            let Ok(event) = event else {
                self.live = None;
                return None;
            };
            if self.selection.defers() {
                if let Some(event) = self.translate_served(&event).await {
                    return Some(event);
                }
            } else if let Some(event) = self.translate(&event) {
                return Some(self.served(event).await);
            }
        }
    }

    /// The event with its object in the served version.
    async fn served(&self, event: WatchEvent) -> WatchEvent {
        let strategy = self.selection.strategy();
        if strategy.conversion().is_none() {
            return event;
        }
        let (stored, wrap): (_, fn(Bytes) -> WatchEvent) = match event {
            WatchEvent::Added(bytes) => (bytes, WatchEvent::Added),
            WatchEvent::Modified(bytes) => (bytes, WatchEvent::Modified),
            WatchEvent::Deleted(bytes) => (bytes, WatchEvent::Deleted),
            other => return other,
        };
        match convert::finish_one(strategy, stored).await {
            Ok(bytes) => wrap(bytes),
            Err(status) => WatchEvent::Error(status),
        }
    }

    /// [`Watch::translate`] for a selector that is judged on the served version: both
    /// states of the object are converted before they are compared with it.
    async fn translate_served(&self, event: &Arc<Event>) -> Option<WatchEvent> {
        let strategy = self.selection.strategy();
        let mut forms = [None, None];
        for (form, stored) in forms.iter_mut().zip([&event.previous, &event.current]) {
            if let Some(stored) = stored {
                match convert::finish_one(strategy, stored.bytes.clone()).await {
                    Ok(served) => *form = Some(served),
                    Err(status) => return Some(WatchEvent::Error(status)),
                }
            }
        }
        let [previous, current] = forms;
        let matches = |bytes: &Bytes| self.selection.matches_served(bytes);
        match (previous, current) {
            (None, Some(current)) => matches(&current).then_some(WatchEvent::Added(current)),
            (Some(previous), Some(current)) => match (matches(&previous), matches(&current)) {
                (true, true) => Some(WatchEvent::Modified(current)),
                (false, true) => Some(WatchEvent::Added(current)),
                (true, false) => Some(WatchEvent::Deleted(restamp(&previous, event.revision))),
                (false, false) => None,
            },
            (Some(previous), None) => {
                matches(&previous).then(|| WatchEvent::Deleted(restamp(&previous, event.revision)))
            }
            (None, None) => None,
        }
    }

    /// What a change means to this watcher: an object that starts or stops matching the
    /// selector appears or disappears.
    fn translate(&self, event: &Arc<Event>) -> Option<WatchEvent> {
        let matches = |bytes: &Bytes| self.selection.matches(bytes);
        let current = event.current.as_ref().map(|v| &v.bytes);
        let previous = event.previous.as_ref().map(|v| &v.bytes);
        match (previous, current) {
            (None, Some(current)) => matches(current).then(|| WatchEvent::Added(current.clone())),
            (Some(previous), Some(current)) => {
                if self.selection.is_everything() {
                    return Some(WatchEvent::Modified(current.clone()));
                }
                match (matches(previous), matches(current)) {
                    (true, true) => Some(WatchEvent::Modified(current.clone())),
                    (false, true) => Some(WatchEvent::Added(current.clone())),
                    (true, false) => Some(WatchEvent::Deleted(restamp(previous, event.revision))),
                    (false, false) => None,
                }
            }
            (Some(previous), None) => matches(previous).then(|| {
                WatchEvent::Deleted(
                    event
                        .last
                        .clone()
                        .unwrap_or_else(|| restamp(previous, event.revision)),
                )
            }),
            (None, None) => None,
        }
    }
}

impl Registry {
    /// Watches the objects in `scope`.
    ///
    /// # Errors
    /// The `Status` an HTTP client would receive before any event. A resource version
    /// that is too old is not such an error: it arrives as the stream's only event.
    pub fn watch(&self, scope: &ResourceScope, options: &ListOptions) -> Result<Watch, Status> {
        if let Some(alias) = self.aliased(&scope.gvr) {
            let mut watch = self.watch(&alias.scope(scope), options)?;
            watch.alias = Some(alias);
            return Ok(watch);
        }
        let info = self.resource(&scope.gvr)?;
        validate(options, true)?;
        let mut selection = Selection::parse(&info, options)?;
        selection.defer_converted_fields();
        let namespace = scope.namespace.as_deref().filter(|_| info.namespaced);
        let version = options.resource_version.as_deref().unwrap_or_default();
        let watch_list = options.send_initial_events == Some(true)
            && options.resource_version_match.as_deref() == Some(NOT_OLDER_THAN);

        let mut initial = Vec::new();
        let mut initial_end = None;
        let from = if watch_list || version.is_empty() || version == "0" {
            if watch_list && !version.is_empty() {
                let requested = parse_resource_version(version)?;
                let current = self.revision();
                if requested > current {
                    return Err(Status::timeout(
                        &format!("Too large resource version: {requested}, current: {current}"),
                        1,
                    ));
                }
            }
            let list = self.select(&info, namespace, &selection, &ListOptions::default())?;
            initial = list.items;
            initial_end = watch_list.then_some(list.revision);
            list.revision
        } else {
            parse_resource_version(version)?
        };

        let mut failed = None;
        let live = match self.store().watch(info.prefix(namespace), from) {
            Ok(live) => Some(live),
            Err(WatchError::Compacted { compacted, .. }) => {
                failed = Some(Status::resource_expired(format!(
                    "too old resource version: {from} ({compacted})"
                )));
                None
            }
            Err(WatchError::FutureRevision { current }) => {
                return Err(Status::timeout(
                    &format!("Too large resource version: {from}, current: {current}"),
                    1,
                ));
            }
            Err(WatchError::TooManyWatchers) => {
                return Err(Status::too_many_requests("too many watches", 1));
            }
        };
        Ok(Watch {
            initial: initial.into_iter(),
            initial_end,
            failed,
            live,
            selection,
            next_bookmark: options
                .allow_watch_bookmarks
                .then(|| Instant::now() + BOOKMARK_INTERVAL),
            alias: None,
            view: None,
        })
    }
}
