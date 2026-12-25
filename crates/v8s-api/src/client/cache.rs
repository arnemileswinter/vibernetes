//! A local, always-current copy of one collection for consumers that read far more often
//! than the collection changes.
//!
//! A [`Store`] holds each object as served, shared bytes plus extracted metadata, and
//! decodes nothing; callers decode the typed view they need when they need it. In the server
//! process the bytes are the very buffers the API server holds, so a store costs a map entry
//! per object.
//!
//! [`reflect`] keeps a store current from a [`ListWatch`] and reports each change on a
//! bounded channel. There is no periodic resync: the store is correct after every event, and
//! a consumer that wants to revisit a key on a timer says so with
//! [`WorkQueue::add_after`](super::queue::WorkQueue::add_after).

use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::ops::RangeBounds;
use std::pin::pin;
use std::sync::{PoisonError, RwLock, RwLockReadGuard};
use std::task::Poll;
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use super::{ListWatch, ListWatchEvent, Object};

/// The usual key: namespace, empty for cluster-scoped objects, then name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey {
    pub namespace: Box<str>,
    pub name: Box<str>,
}

impl ObjectKey {
    #[must_use]
    pub fn new(namespace: &str, name: &str) -> Self {
        Self {
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    #[must_use]
    pub fn of(object: &Object) -> Self {
        Self {
            namespace: object.meta.namespace.clone(),
            name: object.meta.name.clone(),
        }
    }
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.namespace.is_empty() {
            f.write_str(&self.name)
        } else {
            write!(f, "{}/{}", self.namespace, self.name)
        }
    }
}

/// What happened to the object under one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change<K> {
    Added { key: K, new: Object },
    Updated { key: K, old: Object, new: Object },
    Deleted { key: K, old: Object },
}

impl<K> Change<K> {
    pub fn key(&self) -> &K {
        match self {
            Self::Added { key, .. } | Self::Updated { key, .. } | Self::Deleted { key, .. } => key,
        }
    }
}

/// The objects of one collection by key. Its size is that of the collection it mirrors;
/// narrow the collection with selectors to narrow the store.
pub struct Store<K> {
    objects: RwLock<BTreeMap<K, Object>>,
    key_of: fn(&Object) -> K,
    synced: watch::Sender<bool>,
}

impl Default for Store<ObjectKey> {
    fn default() -> Self {
        Self::new(ObjectKey::of)
    }
}

impl<K: Ord + Clone> Store<K> {
    /// A store keyed by `key_of`, which must give distinct keys to distinct objects of the
    /// collection.
    #[must_use]
    pub fn new(key_of: fn(&Object) -> K) -> Self {
        Self {
            objects: RwLock::default(),
            key_of,
            synced: watch::Sender::new(false),
        }
    }

    // Each write is a single map operation, so the map is consistent even if a holder of the
    // lock panicked.
    fn read(&self) -> RwLockReadGuard<'_, BTreeMap<K, Object>> {
        self.objects.read().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn get<Q: Ord + ?Sized>(&self, key: &Q) -> Option<Object>
    where
        K: Borrow<Q>,
    {
        self.read().get(key).cloned()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.read().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }

    /// All objects in key order.
    #[must_use]
    pub fn list(&self) -> Vec<Object> {
        self.read().values().cloned().collect()
    }

    /// The objects whose keys lie in `range`, in key order.
    #[must_use]
    pub fn range(&self, range: impl RangeBounds<K>) -> Vec<Object> {
        self.read()
            .range(range)
            .map(|(_, object)| object.clone())
            .collect()
    }

    /// The objects `predicate` accepts, in key order. The predicate runs under the store's
    /// lock and should only look at metadata.
    #[must_use]
    pub fn select(&self, predicate: impl Fn(&Object) -> bool) -> Vec<Object> {
        self.read()
            .values()
            .filter(|object| predicate(object))
            .cloned()
            .collect()
    }

    /// Whether the store has held the complete collection at least once.
    #[must_use]
    pub fn has_synced(&self) -> bool {
        *self.synced.borrow()
    }

    /// Waits until the store has held the complete collection at least once.
    pub async fn wait_synced(&self) {
        let mut synced = self.synced.subscribe();
        // The sender lives in self, so waiting cannot fail while the caller borrows self.
        let _ = synced.wait_for(|synced| *synced).await;
    }

    /// Inserts or replaces one object.
    pub fn apply(&self, new: Object) -> Change<K> {
        let key = (self.key_of)(&new);
        let old = self
            .objects
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), new.clone());
        match old {
            Some(old) => Change::Updated { key, old, new },
            None => Change::Added { key, new },
        }
    }

    /// Removes the object; `last` is its final state. `None` if it was not in the store.
    pub fn delete(&self, last: &Object) -> Option<Change<K>> {
        let key = (self.key_of)(last);
        self.objects
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key)
            .map(|_| Change::Deleted {
                key,
                old: last.clone(),
            })
    }

    /// Makes the store hold exactly `objects` and returns what that changed: deletions first,
    /// then additions and updates in key order. Objects whose resource version is unchanged
    /// are not reported.
    pub fn replace(&self, objects: Vec<Object>) -> Vec<Change<K>> {
        let new: BTreeMap<K, Object> = objects
            .into_iter()
            .map(|object| ((self.key_of)(&object), object))
            .collect();
        let old = {
            let mut current = self.objects.write().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *current, new.clone())
        };
        self.synced.send_replace(true);
        let mut changes = Vec::new();
        for (key, object) in &old {
            if !new.contains_key(key) {
                changes.push(Change::Deleted {
                    key: key.clone(),
                    old: object.clone(),
                });
            }
        }
        for (key, object) in new {
            match old.get(&key) {
                None => changes.push(Change::Added { key, new: object }),
                Some(previous)
                    if previous.meta.resource_version != object.meta.resource_version =>
                {
                    changes.push(Change::Updated {
                        key,
                        old: previous.clone(),
                        new: object,
                    });
                }
                Some(_) => {}
            }
        }
        changes
    }
}

/// First and longest wait between attempts while the API cannot be reached.
const RETRY_MIN: Duration = Duration::from_millis(800);
const RETRY_MAX: Duration = Duration::from_secs(30);

/// Keeps `store` current from `source` and sends every change to `changes` after the store
/// reflects it, so a receiver that looks a key up sees that change or a later one.
///
/// The channel's capacity is the bound on undelivered changes. When it is full the reflector
/// waits, stops reading its watch, and the server eventually closes the watch; the reflector
/// then catches up by listing. Failures are logged and retried with exponential backoff, so
/// that a list that is refused is not waited for in silence.
///
/// Returns when the receiver is dropped.
pub async fn reflect<K: Ord + Clone>(
    mut source: ListWatch,
    store: &Store<K>,
    changes: mpsc::Sender<Change<K>>,
) {
    let mut retry = RETRY_MIN;
    loop {
        let event = {
            let mut next = pin!(source.next());
            let mut closed = pin!(changes.closed());
            let raced = poll_fn(|cx| match closed.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(None),
                Poll::Pending => next.as_mut().poll(cx).map(Some),
            });
            match raced.await {
                Some(event) => event,
                None => return,
            }
        };
        let batch = match event {
            Ok(ListWatchEvent::Replace(objects)) => store.replace(objects),
            Ok(ListWatchEvent::Apply(object)) => vec![store.apply(object)],
            Ok(ListWatchEvent::Delete(object)) => store.delete(&object).into_iter().collect(),
            Err(status) => {
                tracing::warn!(
                    resource = %source.scope().gvr,
                    error = %status,
                    "list-watch failed"
                );
                if tokio::time::timeout(retry, changes.closed()).await.is_ok() {
                    return;
                }
                retry = (retry * 2).min(RETRY_MAX);
                continue;
            }
        };
        retry = RETRY_MIN;
        for change in batch {
            if changes.send(change).await.is_err() {
                return;
            }
        }
    }
}
