use std::future::poll_fn;
use std::sync::Arc;

use super::{Client, ListOptions, Object, Result, WatchEvent, WatchOptions, WatchStream};
use crate::ident::ResourceScope;

/// Page size of the initial list unless configured otherwise.
const DEFAULT_PAGE_SIZE: u32 = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListWatchOptions {
    pub label_selector: Option<String>,
    pub field_selector: Option<String>,
    pub page_size: u32,
    /// Deliver `PartialObjectMetadata` instead of full objects.
    pub metadata_only: bool,
}

impl Default for ListWatchOptions {
    fn default() -> Self {
        Self {
            label_selector: None,
            field_selector: None,
            page_size: DEFAULT_PAGE_SIZE,
            metadata_only: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListWatchEvent {
    /// The complete state of the collection. It replaces everything delivered before: sent
    /// first, and again whenever the watch could not be resumed and the collection was listed
    /// anew.
    Replace(Vec<Object>),
    /// The object was created or changed.
    Apply(Object),
    Delete(Object),
}

// A free function: borrowing the whole `ListWatch` across an await would make its futures
// depend on the watch stream being `Sync`.
async fn list(
    client: &dyn Client,
    scope: &ResourceScope,
    options: &ListWatchOptions,
) -> Result<(Vec<Object>, String)> {
    let mut page_options = ListOptions {
        label_selector: options.label_selector.clone(),
        field_selector: options.field_selector.clone(),
        limit: Some(options.page_size),
        ..ListOptions::default()
    };
    let mut items = Vec::new();
    loop {
        let page = if options.metadata_only {
            client.list_metadata(scope, &page_options).await?
        } else {
            client.list(scope, &page_options).await?
        };
        items.extend(page.items);
        match page.continue_token {
            Some(token) if !token.is_empty() => page_options.continue_token = Some(token),
            _ => return Ok((items, page.resource_version)),
        }
    }
}

enum Phase {
    List,
    Watch {
        resource_version: String,
        stream: Option<WatchStream>,
    },
}

/// A consistent, gap-free view of one collection: its state, then every change after that
/// state, resuming or listing again as needed.
///
/// Errors are returned, not retried: after an `Err` the caller waits as long as it sees fit
/// and calls [`ListWatch::next`] again, which continues from where the stream left off.
pub struct ListWatch {
    client: Arc<dyn Client>,
    scope: ResourceScope,
    options: ListWatchOptions,
    phase: Phase,
}

impl ListWatch {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, scope: ResourceScope, options: ListWatchOptions) -> Self {
        Self {
            client,
            scope,
            options,
            phase: Phase::List,
        }
    }

    #[must_use]
    pub fn scope(&self) -> &ResourceScope {
        &self.scope
    }

    /// The revision up to which every event has been returned.
    #[must_use]
    pub fn position(&self) -> Option<&str> {
        match &self.phase {
            Phase::List => None,
            Phase::Watch {
                resource_version, ..
            } => Some(resource_version),
        }
    }

    /// The next event.
    ///
    /// # Errors
    /// The `Status` of a failed list or watch request, or one delivered in the watch, unless
    /// it only means "list again", which is handled here.
    pub async fn next(&mut self) -> Result<ListWatchEvent> {
        loop {
            if let Some(event) = self.advance().await? {
                return Ok(event);
            }
        }
    }

    /// As [`ListWatch::next`], but also returns, with `None`, when a bookmark moved only the
    /// [position](ListWatch::position).
    ///
    /// # Errors
    /// As [`ListWatch::next`].
    pub async fn advance(&mut self) -> Result<Option<ListWatchEvent>> {
        loop {
            let (resource_version, stream) = match &mut self.phase {
                Phase::List => {
                    let (items, resource_version) =
                        list(&*self.client, &self.scope, &self.options).await?;
                    self.phase = Phase::Watch {
                        resource_version,
                        stream: None,
                    };
                    return Ok(Some(ListWatchEvent::Replace(items)));
                }
                Phase::Watch {
                    resource_version,
                    stream,
                } => (resource_version, stream),
            };
            let events = match stream {
                Some(events) => events,
                None => {
                    let options = WatchOptions {
                        label_selector: self.options.label_selector.clone(),
                        field_selector: self.options.field_selector.clone(),
                        resource_version: Some(resource_version.clone()),
                        allow_bookmarks: true,
                    };
                    let watch = if self.options.metadata_only {
                        self.client.watch_metadata(&self.scope, &options)
                    } else {
                        self.client.watch(&self.scope, &options)
                    };
                    match watch.await {
                        Ok(events) => stream.insert(events),
                        Err(status) if status.requires_relist() => {
                            self.phase = Phase::List;
                            continue;
                        }
                        Err(status) => return Err(status),
                    }
                }
            };
            match poll_fn(|cx| events.as_mut().poll_next(cx)).await {
                None => *stream = None,
                Some(Err(status)) if status.requires_relist() => self.phase = Phase::List,
                Some(Err(status)) => {
                    *stream = None;
                    return Err(status);
                }
                Some(Ok(WatchEvent::Bookmark {
                    resource_version: bookmark,
                })) => {
                    *resource_version = bookmark;
                    return Ok(None);
                }
                Some(Ok(WatchEvent::Added(object) | WatchEvent::Modified(object))) => {
                    *resource_version = object.meta.resource_version.to_string();
                    return Ok(Some(ListWatchEvent::Apply(object)));
                }
                Some(Ok(WatchEvent::Deleted(object))) => {
                    *resource_version = object.meta.resource_version.to_string();
                    return Ok(Some(ListWatchEvent::Delete(object)));
                }
            }
        }
    }
}
