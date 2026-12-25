//! Pods whose tracking finalizer the controller has asked to remove and whose update it has
//! not seen yet. Until then the cache shows them with the finalizer, and counting them again
//! would count them twice.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Pod UIDs per job key. One entry per job that had a finalizer removed, until the job is
/// gone.
#[derive(Default)]
pub(super) struct FinalizerExpectations {
    uids: Mutex<HashMap<String, BTreeSet<String>>>,
}

impl FinalizerExpectations {
    fn uids(&self) -> MutexGuard<'_, HashMap<String, BTreeSet<String>>> {
        self.uids.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn expected(&self, job_key: &str) -> BTreeSet<String> {
        self.uids().get(job_key).cloned().unwrap_or_default()
    }

    pub(super) fn expect_removed<'a>(
        &self,
        job_key: &str,
        pod_uids: impl IntoIterator<Item = &'a str>,
    ) {
        self.uids()
            .entry(job_key.to_owned())
            .or_default()
            .extend(pod_uids.into_iter().map(str::to_owned));
    }

    pub(super) fn removal_observed(&self, job_key: &str, pod_uid: &str) {
        if let Some(uids) = self.uids().get_mut(job_key) {
            uids.remove(pod_uid);
        }
    }

    pub(super) fn delete(&self, job_key: &str) {
        self.uids().remove(job_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removals_are_expected_until_observed() {
        let expectations = FinalizerExpectations::default();
        assert!(expectations.expected("ns/a").is_empty());
        expectations.expect_removed("ns/a", ["a", "b", "c"]);
        expectations.expect_removed("ns/b", ["x"]);
        expectations.expect_removed("ns/a", ["c", "d"]);
        let uids = |key: &str| -> Vec<String> { expectations.expected(key).into_iter().collect() };
        assert_eq!(uids("ns/a"), ["a", "b", "c", "d"]);
        expectations.removal_observed("ns/a", "b");
        expectations.removal_observed("ns/a", "unknown");
        expectations.removal_observed("ns/other", "a");
        assert_eq!(uids("ns/a"), ["a", "c", "d"]);
        assert_eq!(uids("ns/b"), ["x"]);
        expectations.delete("ns/a");
        assert!(uids("ns/a").is_empty());
        assert_eq!(uids("ns/b"), ["x"]);
    }
}
