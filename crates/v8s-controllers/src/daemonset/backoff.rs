//! How long to leave a failed daemon pod alone before replacing it: a kubelet that rejects
//! the pod would otherwise be answered with a new one at once, forever.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use k8s_openapi::jiff::{SignedDuration, Timestamp};

const INITIAL: SignedDuration = SignedDuration::from_secs(1);
const MAX: SignedDuration = SignedDuration::from_mins(15);
/// An entry not touched for this long starts over, and is dropped.
const EXPIRY: SignedDuration = SignedDuration::from_mins(30);
const SWEEP_INTERVAL: SignedDuration = SignedDuration::from_mins(1);

struct Entry {
    backoff: SignedDuration,
    last_update: Timestamp,
}

impl Entry {
    fn has_expired(&self, at: Timestamp) -> bool {
        at.duration_since(self.last_update) > EXPIRY
    }
}

#[derive(Default)]
struct State {
    entries: HashMap<String, Entry>,
    last_sweep: Option<Timestamp>,
}

/// A doubling delay per key, from one second to fifteen minutes. Expired entries are swept
/// once a minute, which bounds the map by the keys in use within half an hour.
#[derive(Default)]
pub(super) struct Backoff {
    state: Mutex<State>,
}

impl Backoff {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the key's delay has not yet passed since it was last stepped.
    pub(super) fn is_in_backoff(&self, key: &str, now: Timestamp) -> bool {
        self.lock().entries.get(key).is_some_and(|entry| {
            !entry.has_expired(now) && now.duration_since(entry.last_update) < entry.backoff
        })
    }

    /// Starts the key's delay, or doubles it.
    pub(super) fn next(&self, key: &str, now: Timestamp) {
        let mut state = self.lock();
        if state
            .last_sweep
            .is_none_or(|last| now.duration_since(last) >= SWEEP_INTERVAL)
        {
            state.entries.retain(|_, entry| !entry.has_expired(now));
            state.last_sweep = Some(now);
        }
        let backoff = match state.entries.get(key) {
            Some(entry) if !entry.has_expired(now) => (entry.backoff * 2).min(MAX),
            _ => INITIAL,
        };
        state.entries.insert(
            key.to_owned(),
            Entry {
                backoff,
                last_update: now,
            },
        );
    }

    pub(super) fn delay(&self, key: &str) -> Duration {
        self.lock()
            .entries
            .get(key)
            .and_then(|entry| Duration::try_from(entry.backoff).ok())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_second(seconds).unwrap()
    }

    #[test]
    fn the_delay_doubles_up_to_the_maximum() {
        let backoff = Backoff::default();
        assert!(!backoff.is_in_backoff("a", at(0)));
        assert_eq!(backoff.delay("a"), Duration::ZERO);
        let mut now = 0;
        let mut delays = Vec::new();
        for _ in 0..12 {
            backoff.next("a", at(now));
            let delay = backoff.delay("a").as_secs();
            delays.push(delay);
            let delay = i64::try_from(delay).unwrap();
            assert!(backoff.is_in_backoff("a", at(now)));
            assert!(backoff.is_in_backoff("a", at(now + delay - 1)) || delay == 1);
            assert!(!backoff.is_in_backoff("a", at(now + delay)));
            now += delay;
        }
        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 900, 900]);
        assert!(!backoff.is_in_backoff("b", at(now)));
    }

    #[test]
    fn a_key_left_alone_for_twice_the_maximum_starts_over() {
        let backoff = Backoff::default();
        for _ in 0..5 {
            backoff.next("a", at(0));
        }
        assert_eq!(backoff.delay("a"), Duration::from_secs(16));
        backoff.next("a", at(1800));
        assert_eq!(backoff.delay("a"), Duration::from_secs(32));
        backoff.next("a", at(3601));
        assert_eq!(backoff.delay("a"), Duration::from_secs(1));
    }

    #[test]
    fn expired_entries_are_swept() {
        let backoff = Backoff::default();
        backoff.next("a", at(0));
        backoff.next("b", at(1700));
        backoff.next("c", at(1801));
        let state = backoff.lock();
        assert!(!state.entries.contains_key("a"));
        assert!(state.entries.contains_key("b") && state.entries.contains_key("c"));
    }
}
