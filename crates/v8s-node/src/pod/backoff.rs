//! Exponential back-off per key, as restarts and image pulls account for it.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// Entries kept at most; beyond it, entries whose back-off has long passed are dropped.
const MAX_ENTRIES: usize = 4096;

struct Entry {
    delay: Duration,
    last_update: Instant,
}

pub(crate) struct Backoff {
    initial: Duration,
    max: Duration,
    entries: Mutex<HashMap<String, Entry>>,
}

impl Backoff {
    pub(crate) fn new(initial: Duration, max: Duration) -> Self {
        Self {
            initial,
            max,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// An entry untouched for twice the maximum delay starts over.
    fn expired(&self, event: Instant, entry: &Entry) -> bool {
        event.saturating_duration_since(entry.last_update) > self.max * 2
    }

    /// Whether `key` is still backing off for something that happened at `event`.
    pub(crate) fn is_in_backoff_since(&self, key: &str, event: Instant) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get(key) else {
            return false;
        };
        !self.expired(event, entry) && Instant::now().saturating_duration_since(event) < entry.delay
    }

    /// Records another failure of `key` at `event`: the delay doubles up to the maximum, or
    /// starts at the initial value.
    /// Whether `event` falls into the delay that started with the last `next`.
    pub(crate) fn is_in_backoff_since_update(&self, key: &str, event: Instant) -> bool {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = entries.get(key) else {
            return false;
        };
        !self.expired(event, entry)
            && event.saturating_duration_since(entry.last_update) < entry.delay
    }

    pub(crate) fn next(&self, key: &str, event: Instant) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if entries.len() >= MAX_ENTRIES {
            let max = self.max;
            entries.retain(|_, e| now.saturating_duration_since(e.last_update) <= max * 2);
        }
        let delay = match entries.get(key) {
            Some(entry) if !self.expired(event, entry) => (entry.delay * 2).min(self.max),
            _ => self.initial,
        };
        entries.insert(
            key.to_owned(),
            Entry {
                delay,
                last_update: now,
            },
        );
    }

    /// The current delay of `key`; zero when it has none.
    pub(crate) fn get(&self, key: &str) -> Duration {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(key).map_or(Duration::ZERO, |e| e.delay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INITIAL: Duration = Duration::from_secs(10);
    const MAX: Duration = Duration::from_secs(300);

    #[tokio::test(start_paused = true)]
    async fn doubles_to_the_maximum() {
        let backoff = Backoff::new(INITIAL, MAX);
        let mut delays = Vec::new();
        for _ in 0..7 {
            let now = Instant::now();
            backoff.next("k", now);
            delays.push(backoff.get("k").as_secs());
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        assert_eq!(delays, [10, 20, 40, 80, 160, 300, 300]);
        assert_eq!(backoff.get("other"), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn in_backoff_until_the_delay_has_passed_since_the_event() {
        let backoff = Backoff::new(INITIAL, MAX);
        let exited = Instant::now();
        assert!(!backoff.is_in_backoff_since("k", exited));
        backoff.next("k", exited);
        assert!(backoff.is_in_backoff_since("k", exited));
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(backoff.is_in_backoff_since("k", exited));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!backoff.is_in_backoff_since("k", exited));
    }

    #[tokio::test(start_paused = true)]
    async fn resets_after_twice_the_maximum_without_failures() {
        let backoff = Backoff::new(INITIAL, MAX);
        for _ in 0..4 {
            backoff.next("k", Instant::now());
        }
        assert_eq!(backoff.get("k"), Duration::from_secs(80));
        tokio::time::advance(Duration::from_secs(600)).await;
        backoff.next("k", Instant::now());
        assert_eq!(backoff.get("k"), Duration::from_secs(160));
        tokio::time::advance(Duration::from_secs(601)).await;
        let event = Instant::now();
        assert!(!backoff.is_in_backoff_since("k", event));
        backoff.next("k", event);
        assert_eq!(backoff.get("k"), INITIAL);
    }
}
