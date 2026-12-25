//! What a controller has asked for and not yet seen in its cache.
//!
//! A controller that creates or deletes pods records how many; the pod informer's handlers
//! count them down. Until the count is met, or [`TIMEOUT`] has passed, the controller does not
//! act on its cache again, because the cache does not yet show what it already did.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use k8s_openapi::jiff::{SignedDuration, Timestamp};

use super::Clock;

pub const TIMEOUT: SignedDuration = SignedDuration::from_mins(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Expectation {
    add: i64,
    del: i64,
    since: Timestamp,
}

/// Outstanding creations and deletions per controller key. One entry per controller object.
pub struct Expectations {
    clock: Arc<dyn Clock>,
    entries: Mutex<HashMap<String, Expectation>>,
}

impl Expectations {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            entries: Mutex::default(),
        }
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<String, Expectation>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the controller may act: nothing is outstanding, the expectations expired, or
    /// none were ever recorded.
    #[must_use]
    pub fn satisfied(&self, key: &str) -> bool {
        match self.entries().get(key) {
            Some(e) => {
                (e.add <= 0 && e.del <= 0) || self.clock.now().duration_since(e.since) > TIMEOUT
            }
            None => true,
        }
    }

    pub fn set(&self, key: &str, add: i64, del: i64) {
        let since = self.clock.now();
        self.entries()
            .insert(key.to_owned(), Expectation { add, del, since });
    }

    pub fn expect_creations(&self, key: &str, adds: i64) {
        self.set(key, adds, 0);
    }

    pub fn expect_deletions(&self, key: &str, dels: i64) {
        self.set(key, 0, dels);
    }

    pub fn lower(&self, key: &str, add: i64, del: i64) {
        if let Some(e) = self.entries().get_mut(key) {
            e.add -= add;
            e.del -= del;
        }
    }

    pub fn raise(&self, key: &str, add: i64, del: i64) {
        self.lower(key, -add, -del);
    }

    pub fn creation_observed(&self, key: &str) {
        self.lower(key, 1, 0);
    }

    pub fn deletion_observed(&self, key: &str) {
        self.lower(key, 0, 1);
    }

    pub fn delete(&self, key: &str) {
        self.entries().remove(key);
    }

    /// Outstanding creations and deletions, if any were recorded.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<(i64, i64)> {
        self.entries().get(key).map(|e| (e.add, e.del))
    }
}

/// [`Expectations`] that also remember which pods are to be deleted, so that a deletion is
/// counted once however many events report it (the deletion timestamp, then the removal).
pub struct UidTrackingExpectations {
    expectations: Expectations,
    deleting: Mutex<HashMap<String, BTreeSet<String>>>,
}

impl UidTrackingExpectations {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            expectations: Expectations::new(clock),
            deleting: Mutex::default(),
        }
    }

    fn deleting(&self) -> MutexGuard<'_, HashMap<String, BTreeSet<String>>> {
        self.deleting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub fn satisfied(&self, key: &str) -> bool {
        self.expectations.satisfied(key)
    }

    pub fn expect_creations(&self, key: &str, adds: i64) {
        self.expectations.expect_creations(key, adds);
    }

    pub fn creation_observed(&self, key: &str) {
        self.expectations.creation_observed(key);
    }

    /// Lowers the expected creations after a create call failed.
    pub fn creation_failed(&self, key: &str, count: i64) {
        self.expectations.lower(key, count, 0);
    }

    /// Expects the deletion of the pods named by `pod_keys` (`namespace/name`).
    pub fn expect_deletions(&self, key: &str, pod_keys: impl IntoIterator<Item = String>) {
        let pod_keys: BTreeSet<String> = pod_keys.into_iter().collect();
        let mut deleting = self.deleting();
        self.expectations
            .expect_deletions(key, i64::try_from(pod_keys.len()).unwrap_or(i64::MAX));
        deleting.insert(key.to_owned(), pod_keys);
    }

    /// Counts the deletion of `pod_key` unless it was counted before or never expected.
    pub fn deletion_observed(&self, key: &str, pod_key: &str) {
        let mut deleting = self.deleting();
        if deleting
            .get_mut(key)
            .is_some_and(|keys| keys.remove(pod_key))
        {
            self.expectations.deletion_observed(key);
        }
    }

    pub fn delete(&self, key: &str) {
        let mut deleting = self.deleting();
        self.expectations.delete(key);
        deleting.remove(key);
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<(i64, i64)> {
        self.expectations.get(key)
    }

    /// The pods whose deletion is still awaited.
    #[must_use]
    pub fn pending_deletions(&self, key: &str) -> BTreeSet<String> {
        self.deleting().get(key).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::framework::testing::FakeClock;

    #[tokio::test(start_paused = true)]
    async fn fulfilled_expired_and_unknown_expectations_are_satisfied() {
        let e = Expectations::new(Arc::new(FakeClock::new()));
        assert!(e.satisfied("ns/rc"), "never recorded");

        e.set("ns/rc", 2, 1);
        assert!(!e.satisfied("ns/rc"));
        e.creation_observed("ns/rc");
        e.creation_observed("ns/rc");
        assert!(!e.satisfied("ns/rc"), "a deletion is outstanding");
        e.deletion_observed("ns/rc");
        assert!(e.satisfied("ns/rc"));
        assert_eq!(e.get("ns/rc"), Some((0, 0)));

        // More observed than expected still counts as fulfilled.
        e.creation_observed("ns/rc");
        assert_eq!(e.get("ns/rc"), Some((-1, 0)));
        assert!(e.satisfied("ns/rc"));

        e.expect_creations("ns/rc", 3);
        assert!(!e.satisfied("ns/rc"));
        tokio::time::advance(Duration::from_secs(5 * 60)).await;
        assert!(!e.satisfied("ns/rc"), "not yet past the timeout");
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(e.satisfied("ns/rc"), "expired");

        e.raise("ns/rc", 1, 1);
        assert_eq!(e.get("ns/rc"), Some((4, 1)));
        e.delete("ns/rc");
        assert_eq!(e.get("ns/rc"), None);
        assert!(e.satisfied("ns/rc"));
    }

    #[tokio::test(start_paused = true)]
    async fn setting_expectations_forgets_earlier_ones() {
        let e = Expectations::new(Arc::new(FakeClock::new()));
        e.expect_creations("k", 5);
        e.expect_deletions("k", 2);
        assert_eq!(e.get("k"), Some((0, 2)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_tracked_deletion_is_counted_once() {
        let e = UidTrackingExpectations::new(Arc::new(FakeClock::new()));
        e.expect_deletions("ns/rs", ["ns/a".to_owned(), "ns/b".to_owned()]);
        assert!(!e.satisfied("ns/rs"));
        assert_eq!(e.get("ns/rs"), Some((0, 2)));

        e.deletion_observed("ns/rs", "ns/a");
        e.deletion_observed("ns/rs", "ns/a");
        e.deletion_observed("ns/rs", "ns/unexpected");
        assert_eq!(e.get("ns/rs"), Some((0, 1)));
        assert_eq!(
            e.pending_deletions("ns/rs"),
            BTreeSet::from(["ns/b".to_owned()])
        );

        e.deletion_observed("ns/rs", "ns/b");
        assert!(e.satisfied("ns/rs"));

        e.expect_deletions("ns/rs", ["ns/c".to_owned()]);
        e.delete("ns/rs");
        assert!(e.pending_deletions("ns/rs").is_empty());
        assert_eq!(e.get("ns/rs"), None);
    }
}
