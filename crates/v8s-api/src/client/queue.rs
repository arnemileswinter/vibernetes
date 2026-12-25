//! A work queue of keys for a controller's workers.
//!
//! Guarantees, for any number of producers and workers:
//! - a key is queued at most once however often it is added, so the queue is bounded by the
//!   number of distinct keys;
//! - a key is never handed to two workers at once: added while being processed, it is queued
//!   again when the worker calls [`WorkQueue::done`];
//! - keys come out in the order they were first added.
//!
//! Failed keys are retried with per-key exponential backoff under an overall rate limit.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

/// Retry pacing: `base * 2^failures` per key, capped at `max`, and no more than `qps` retries
/// per second overall after a burst of `burst`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RateLimit {
    pub base: Duration,
    pub max: Duration,
    pub qps: f64,
    pub burst: u32,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            base: Duration::from_millis(5),
            max: Duration::from_secs(1000),
            qps: 10.0,
            burst: 100,
        }
    }
}

struct RateLimiter<K> {
    limit: RateLimit,
    failures: HashMap<K, u32>,
    tokens: f64,
    refilled: Instant,
}

impl<K: Hash + Eq + Clone> RateLimiter<K> {
    fn new(limit: RateLimit, now: Instant) -> Self {
        Self {
            limit,
            failures: HashMap::new(),
            tokens: f64::from(limit.burst),
            refilled: now,
        }
    }

    fn item_delay(&mut self, key: &K) -> Duration {
        let failures = self.failures.entry(key.clone()).or_insert(0);
        let exponent = *failures;
        *failures = failures.saturating_add(1);
        let factor = 2f64.powi(i32::try_from(exponent).unwrap_or(i32::MAX));
        let delay = self.limit.base.as_secs_f64() * factor;
        if delay >= self.limit.max.as_secs_f64() {
            return self.limit.max;
        }
        2u32.checked_pow(exponent)
            .and_then(|factor| self.limit.base.checked_mul(factor))
            .unwrap_or_else(|| Duration::from_secs_f64(delay))
    }

    // A token bucket that hands out reservations: each call takes a token, going into debt
    // when none is left, and the debt is the wait.
    fn bucket_delay(&mut self, now: Instant) -> Duration {
        let elapsed = now.saturating_duration_since(self.refilled).as_secs_f64();
        self.refilled = now;
        self.tokens = (self.tokens + elapsed * self.limit.qps).min(f64::from(self.limit.burst));
        self.tokens -= 1.0;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.limit.qps)
        }
    }

    fn when(&mut self, key: &K, now: Instant) -> Duration {
        self.item_delay(key).max(self.bucket_delay(now))
    }
}

struct Waiting<K> {
    ready_at: Instant,
    sequence: u64,
    key: K,
}

impl<K> PartialEq for Waiting<K> {
    fn eq(&self, other: &Self) -> bool {
        (self.ready_at, self.sequence) == (other.ready_at, other.sequence)
    }
}

impl<K> Eq for Waiting<K> {}

impl<K> PartialOrd for Waiting<K> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<K> Ord for Waiting<K> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.ready_at, self.sequence).cmp(&(other.ready_at, other.sequence))
    }
}

struct State<K> {
    /// Keys with the time each was queued.
    queue: VecDeque<(K, Instant)>,
    /// Keys that need processing: queued, or added while being processed.
    dirty: HashSet<K>,
    processing: HashSet<K>,
    /// Earliest due time per delayed key; heap entries that disagree with it are stale.
    due: HashMap<K, Instant>,
    waiting: BinaryHeap<Reverse<Waiting<K>>>,
    sequence: u64,
    limiter: RateLimiter<K>,
    shut_down: bool,
}

impl<K: Hash + Eq + Clone> State<K> {
    fn add(&mut self, key: K) -> bool {
        if self.shut_down || !self.dirty.insert(key.clone()) {
            return false;
        }
        if self.processing.contains(&key) {
            return false;
        }
        self.queue.push_back((key, Instant::now()));
        true
    }

    /// Moves delayed keys that are due into the queue and returns when the next one is.
    fn promote(&mut self, now: Instant) -> Option<Instant> {
        while let Some(Reverse(next)) = self.waiting.peek() {
            if self.due.get(&next.key) != Some(&next.ready_at) {
                self.waiting.pop();
                continue;
            }
            if next.ready_at > now {
                return Some(next.ready_at);
            }
            if let Some(Reverse(ready)) = self.waiting.pop() {
                self.due.remove(&ready.key);
                self.add(ready.key);
            }
        }
        None
    }
}

pub struct WorkQueue<K> {
    state: Mutex<State<K>>,
    changed: Notify,
}

impl<K: Hash + Eq + Clone> Default for WorkQueue<K> {
    fn default() -> Self {
        Self::new(RateLimit::default())
    }
}

impl<K: Hash + Eq + Clone> WorkQueue<K> {
    #[must_use]
    pub fn new(limit: RateLimit) -> Self {
        Self {
            state: Mutex::new(State {
                queue: VecDeque::new(),
                dirty: HashSet::new(),
                processing: HashSet::new(),
                due: HashMap::new(),
                waiting: BinaryHeap::new(),
                sequence: 0,
                limiter: RateLimiter::new(limit, Instant::now()),
                shut_down: false,
            }),
            changed: Notify::new(),
        }
    }

    // The state is consistent between any two statements under the lock, so a panic in
    // another holder does not invalidate it.
    fn lock(&self) -> MutexGuard<'_, State<K>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Marks the key as needing processing.
    pub fn add(&self, key: K) {
        if self.lock().add(key) {
            self.changed.notify_one();
        }
    }

    /// Adds the key once `delay` has passed. If it is already waiting, the earlier of the two
    /// times wins.
    pub fn add_after(&self, key: K, delay: Duration) {
        if delay.is_zero() {
            return self.add(key);
        }
        let ready_at = Instant::now() + delay;
        {
            let mut state = self.lock();
            if state.shut_down || state.due.get(&key).is_some_and(|due| *due <= ready_at) {
                return;
            }
            state.due.insert(key.clone(), ready_at);
            state.sequence += 1;
            let sequence = state.sequence;
            state.waiting.push(Reverse(Waiting {
                ready_at,
                sequence,
                key,
            }));
        }
        // A worker may be sleeping until a later deadline.
        self.changed.notify_one();
    }

    /// Adds the key again after its backoff: call this when processing it failed.
    pub fn add_rate_limited(&self, key: K) {
        let delay = self.lock().limiter.when(&key, Instant::now());
        self.add_after(key, delay);
    }

    /// Resets the key's backoff: call this when processing it succeeded.
    pub fn forget(&self, key: &K) {
        self.lock().limiter.failures.remove(key);
    }

    /// How often the key was added with [`WorkQueue::add_rate_limited`] since it was last
    /// forgotten.
    #[must_use]
    pub fn num_requeues(&self, key: &K) -> u32 {
        self.lock().limiter.failures.get(key).copied().unwrap_or(0)
    }

    /// Waits for the next key. The caller must call [`WorkQueue::done`] with it when finished.
    /// Returns `None` once the queue is shut down and drained.
    pub async fn get(&self) -> Option<K> {
        self.take().await.map(|(key, _)| key)
    }

    /// [`WorkQueue::get`], with how long the key was queued.
    pub async fn take(&self) -> Option<(K, Duration)> {
        loop {
            let notified = self.changed.notified();
            let deadline = {
                let mut state = self.lock();
                let deadline = state.promote(Instant::now());
                if let Some((key, queued)) = state.queue.pop_front() {
                    state.dirty.remove(&key);
                    state.processing.insert(key.clone());
                    if !state.queue.is_empty() {
                        self.changed.notify_one();
                    }
                    return Some((key, queued.elapsed()));
                }
                if state.shut_down {
                    self.changed.notify_one();
                    return None;
                }
                deadline
            };
            match deadline {
                Some(deadline) => {
                    let _ = tokio::time::timeout_at(deadline, notified).await;
                }
                None => notified.await,
            }
        }
    }

    /// Marks processing of the key as finished. If it was added meanwhile it is queued again.
    pub fn done(&self, key: &K) {
        let mut state = self.lock();
        state.processing.remove(key);
        if state.dirty.contains(key) {
            state.queue.push_back((key.clone(), Instant::now()));
            drop(state);
            self.changed.notify_one();
        }
    }

    /// Keys ready to be handed out.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().queue.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Stops accepting keys and drops delayed ones. Workers drain what is queued and then get
    /// `None`.
    pub fn shut_down(&self) {
        {
            let mut state = self.lock();
            state.shut_down = true;
            state.due.clear();
            state.waiting.clear();
        }
        self.changed.notify_waiters();
        self.changed.notify_one();
    }

    /// Whether the queue was shut down: a sync that takes long ends early then.
    #[must_use]
    pub fn is_shut_down(&self) -> bool {
        self.lock().shut_down
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn no_bucket(base: Duration, max: Duration) -> RateLimit {
        RateLimit {
            base,
            max,
            qps: 1e9,
            burst: 1_000_000,
        }
    }

    async fn settle() {
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn keys_come_out_once_and_in_order() {
        let q = WorkQueue::default();
        q.add("a");
        q.add("b");
        q.add("a");
        assert_eq!(q.len(), 2);
        assert_eq!(q.get().await, Some("a"));
        assert_eq!(q.get().await, Some("b"));
        assert!(q.is_empty());
    }

    #[tokio::test]
    async fn key_added_while_processing_is_requeued_on_done_and_never_handed_out_twice() {
        let q = WorkQueue::default();
        q.add("a");
        assert_eq!(q.get().await, Some("a"));
        q.add("a");
        q.add("a");
        assert_eq!(q.len(), 0);
        q.done(&"a");
        assert_eq!(q.len(), 1);
        assert_eq!(q.get().await, Some("a"));
        q.done(&"a");
        assert_eq!(q.len(), 0);
    }

    #[tokio::test]
    async fn get_waits_for_an_add() {
        let q = Arc::new(WorkQueue::default());
        let worker = tokio::spawn({
            let q = Arc::clone(&q);
            async move { q.get().await }
        });
        settle().await;
        assert!(!worker.is_finished());
        q.add(7);
        assert_eq!(worker.await.unwrap(), Some(7));
    }

    #[tokio::test]
    async fn every_waiting_worker_is_served() {
        let q = Arc::new(WorkQueue::default());
        let workers: Vec<_> = (0..3)
            .map(|_| {
                let q = Arc::clone(&q);
                tokio::spawn(async move { q.get().await })
            })
            .collect();
        settle().await;
        for key in 0..3 {
            q.add(key);
        }
        let mut got = Vec::new();
        for worker in workers {
            got.push(worker.await.unwrap().unwrap());
        }
        got.sort_unstable();
        assert_eq!(got, [0, 1, 2]);
    }

    #[tokio::test]
    async fn shut_down_drains_then_ends() {
        let q = Arc::new(WorkQueue::default());
        q.add("a");
        q.add_after("late", Duration::from_secs(1));
        q.shut_down();
        q.add("ignored");
        assert_eq!(q.get().await, Some("a"));
        assert_eq!(q.get().await, None);
        assert_eq!(q.get().await, None);

        let idle = Arc::new(WorkQueue::<u8>::default());
        let workers: Vec<_> = (0..2)
            .map(|_| {
                let q = Arc::clone(&idle);
                tokio::spawn(async move { q.get().await })
            })
            .collect();
        settle().await;
        idle.shut_down();
        for worker in workers {
            assert_eq!(worker.await.unwrap(), None);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_keys_arrive_when_due_and_in_due_order() {
        let q = WorkQueue::default();
        let start = Instant::now();
        q.add_after("slow", 50 * MS);
        q.add_after("fast", 10 * MS);
        q.add_after("now", Duration::ZERO);
        assert_eq!(q.get().await, Some("now"));
        assert_eq!(q.get().await, Some("fast"));
        assert_eq!(start.elapsed(), 10 * MS);
        assert_eq!(q.get().await, Some("slow"));
        assert_eq!(start.elapsed(), 50 * MS);
    }

    #[tokio::test(start_paused = true)]
    async fn the_earlier_of_two_delays_wins() {
        let q = WorkQueue::default();
        let start = Instant::now();
        q.add_after("a", 50 * MS);
        q.add_after("a", 20 * MS);
        q.add_after("a", 80 * MS);
        assert_eq!(q.get().await, Some("a"));
        assert_eq!(start.elapsed(), 20 * MS);
        q.done(&"a");
        tokio::time::sleep(200 * MS).await;
        assert!(q.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_sleeping_worker_notices_an_earlier_deadline() {
        let q = Arc::new(WorkQueue::default());
        let start = Instant::now();
        q.add_after("slow", 500 * MS);
        let worker = tokio::spawn({
            let q = Arc::clone(&q);
            async move { q.get().await }
        });
        settle().await;
        q.add_after("fast", 5 * MS);
        assert_eq!(worker.await.unwrap(), Some("fast"));
        assert_eq!(start.elapsed(), 5 * MS);
    }

    #[tokio::test(start_paused = true)]
    async fn per_key_backoff_doubles_until_forgotten() {
        let q = WorkQueue::new(no_bucket(MS, Duration::from_secs(1)));
        let mut limiter_delays = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            q.add_rate_limited("one");
            assert_eq!(q.get().await, Some("one"));
            q.done(&"one");
            limiter_delays.push(start.elapsed());
        }
        assert_eq!(limiter_delays, [MS, 2 * MS, 4 * MS, 8 * MS, 16 * MS]);
        assert_eq!(q.num_requeues(&"one"), 5);

        let start = Instant::now();
        q.add_rate_limited("two");
        assert_eq!(q.get().await, Some("two"));
        assert_eq!(start.elapsed(), MS);
        assert_eq!(q.num_requeues(&"two"), 1);

        q.forget(&"one");
        assert_eq!(q.num_requeues(&"one"), 0);
        let start = Instant::now();
        q.add_rate_limited("one");
        assert_eq!(q.get().await, Some("one"));
        assert_eq!(start.elapsed(), MS);
    }

    #[tokio::test]
    async fn backoff_is_capped_and_does_not_overflow() {
        let now = Instant::now();
        let mut limiter = RateLimiter::new(no_bucket(MS, Duration::from_secs(1000)), now);
        for _ in 0..5 {
            limiter.when(&"one", now);
        }
        assert_eq!(limiter.when(&"one", now), 32 * MS);
        for _ in 0..1000 {
            limiter.when(&"overflow", now);
        }
        assert_eq!(limiter.when(&"overflow", now), Duration::from_secs(1000));

        let minute = Duration::from_secs(60);
        let mut limiter = RateLimiter::new(no_bucket(minute, 1000 * 60 * minute), now);
        limiter.when(&"two", now);
        limiter.when(&"two", now);
        assert_eq!(limiter.when(&"two", now), 4 * minute);
        for _ in 0..1000 {
            limiter.when(&"overflow", now);
        }
        assert_eq!(limiter.when(&"overflow", now), 1000 * 60 * minute);
    }

    #[tokio::test]
    async fn overall_rate_is_limited_after_the_burst() {
        let now = Instant::now();
        let limit = RateLimit {
            base: Duration::ZERO,
            max: Duration::ZERO,
            qps: 10.0,
            burst: 2,
        };
        let mut limiter = RateLimiter::new(limit, now);
        assert_eq!(limiter.when(&1, now), Duration::ZERO);
        assert_eq!(limiter.when(&2, now), Duration::ZERO);
        assert_eq!(limiter.when(&3, now), 100 * MS);
        assert_eq!(limiter.when(&4, now), 200 * MS);
        let later = now + Duration::from_secs(10);
        assert_eq!(limiter.when(&5, later), Duration::ZERO);
        assert_eq!(limiter.when(&6, later), Duration::ZERO);
        assert_eq!(limiter.when(&7, later), 100 * MS);
    }
}
