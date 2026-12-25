//! When the definitions that could not be brought up to date are tried again.

use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;

const FIRST_DELAY: Duration = Duration::from_millis(5);
const LONGEST_DELAY: Duration = Duration::from_secs(1000);

/// The name that stands for a failure to read the definitions at all.
pub(super) const ALL: &str = "";

struct Entry {
    failures: u32,
    due: Instant,
    /// The revision the attempt left the definition at. Another one is a change by
    /// someone else, which is acted on at once.
    revision: String,
}

/// Failed attempts by definition. Each failure in a row doubles the wait for the next
/// attempt.
#[derive(Default)]
pub(super) struct Retries {
    entries: HashMap<String, Entry>,
}

fn delay(failures: u32) -> Duration {
    FIRST_DELAY
        .saturating_mul(1 << failures.min(20))
        .min(LONGEST_DELAY)
}

impl Retries {
    /// Whether the definition is left alone for now.
    pub fn waits(&self, name: &str, revision: &str) -> bool {
        self.entries
            .get(name)
            .is_some_and(|entry| entry.revision == revision && entry.due > Instant::now())
    }

    pub fn failed(&mut self, name: &str, revision: &str) {
        let failures = self.entries.get(name).map_or(0, |entry| entry.failures);
        self.put(name, revision, failures + 1, delay(failures));
    }

    /// The definition waits for something that brings no event.
    pub fn look_again(&mut self, name: &str, revision: &str, after: Duration) {
        self.put(name, revision, 0, after);
    }

    fn put(&mut self, name: &str, revision: &str, failures: u32, after: Duration) {
        let entry = Entry {
            failures,
            due: Instant::now() + after,
            revision: revision.to_owned(),
        };
        self.entries.insert(name.to_owned(), entry);
    }

    pub fn settled(&mut self, name: &str) {
        self.entries.remove(name);
    }

    pub fn retain(&mut self, present: &[String]) {
        self.entries
            .retain(|name, _| name == ALL || present.contains(name));
    }

    /// When the next attempt is due.
    pub fn next(&self) -> Option<Instant> {
        match self.entries.get(ALL) {
            Some(entry) => Some(entry.due),
            None => self.entries.values().map(|entry| entry.due).min(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn failures_in_a_row_wait_twice_as_long_each() {
        let mut retries = Retries::default();
        assert!(!retries.waits("a", "1"));
        for expected in [5, 10, 20, 40] {
            retries.failed("a", "1");
            assert!(retries.waits("a", "1"));
            // Someone else's change is not kept waiting.
            assert!(!retries.waits("a", "2"));
            let due = retries.next().unwrap();
            assert_eq!(due - Instant::now(), Duration::from_millis(expected));
            tokio::time::advance(Duration::from_millis(expected)).await;
            assert!(!retries.waits("a", "1"));
        }
        for _ in 0..40 {
            retries.failed("a", "1");
        }
        let longest = retries.next().unwrap() - Instant::now();
        assert_eq!(longest, LONGEST_DELAY);

        retries.settled("a");
        assert!(retries.next().is_none());
        retries.failed("a", "1");
        assert_eq!(retries.next().unwrap() - Instant::now(), FIRST_DELAY);
        retries.retain(&[]);
        assert!(retries.next().is_none());
    }
}
