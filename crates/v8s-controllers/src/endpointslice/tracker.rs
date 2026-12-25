//! Remembers what a controller wrote until its cache shows it, so that it never decides on a
//! cache that is behind its own writes.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use v8s_api::client::cache::ObjectKey;

/// A write the cache has not shown yet is given up on after this long: something else has
/// changed the object since and the cache went straight to that.
const PATIENCE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expected {
    Version(Box<str>),
    Gone,
}

/// By owner, such as the Service a slice belongs to, then by object name.
type Pending = HashMap<ObjectKey, HashMap<Box<str>, (Expected, Instant)>>;

/// At most one entry per object written and not yet observed.
#[derive(Default)]
pub(crate) struct WriteTracker {
    pending: Mutex<Pending>,
}

impl WriteTracker {
    fn expect(&self, owner: &ObjectKey, name: &str, expected: Expected) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(owner.clone())
            .or_default()
            .insert(name.into(), (expected, Instant::now()));
    }

    pub(crate) fn wrote(&self, owner: &ObjectKey, name: &str, resource_version: &str) {
        self.expect(owner, name, Expected::Version(resource_version.into()));
    }

    pub(crate) fn deleted(&self, owner: &ObjectKey, name: &str) {
        self.expect(owner, name, Expected::Gone);
    }

    /// Tells the tracker what the cache shows now: `None` for a deleted object. Returns
    /// whether this is the controller's own write arriving.
    pub(crate) fn observe(
        &self,
        owner: &ObjectKey,
        name: &str,
        resource_version: Option<&str>,
    ) -> bool {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(objects) = pending.get_mut(owner) else {
            return false;
        };
        let own = match (objects.get(name), resource_version) {
            (Some((Expected::Version(expected), _)), Some(seen)) => **expected == *seen,
            (Some((Expected::Gone, _)), None) => true,
            _ => false,
        };
        // A deletion also ends the wait for a version of the object.
        if own || resource_version.is_none() {
            objects.remove(name);
            if objects.is_empty() {
                pending.remove(owner);
            }
        }
        own
    }

    /// Whether the cache still lacks a recent write for `owner`. `cached` gives the resource
    /// version the cache holds for an object name.
    pub(crate) fn is_behind(
        &self,
        owner: &ObjectKey,
        cached: impl Fn(&str) -> Option<Box<str>>,
    ) -> bool {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(objects) = pending.get_mut(owner) else {
            return false;
        };
        let now = Instant::now();
        objects.retain(|name, (expected, since)| {
            let shown = match (&*expected, cached(name)) {
                (Expected::Version(version), Some(seen)) => *version == seen,
                (Expected::Gone, None) => true,
                _ => false,
            };
            !shown && now.duration_since(*since) < PATIENCE
        });
        if objects.is_empty() {
            pending.remove(owner);
            return false;
        }
        true
    }

    pub(crate) fn forget(&self, owner: &ObjectKey) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(owner);
    }
}
