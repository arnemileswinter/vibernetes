//! A bounded cache whose entries are good until a point in time.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

struct Entry<V> {
    value: V,
    until: Instant,
    /// When it was last asked for, counted in lookups.
    used: u64,
}

struct Entries<K, V> {
    by_key: HashMap<K, Entry<V>>,
    lookups: u64,
}

pub(crate) struct Expiring<K, V> {
    entries: Mutex<Entries<K, V>>,
    capacity: usize,
}

impl<K: Eq + Hash, V: Clone> Expiring<K, V> {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(Entries {
                by_key: HashMap::new(),
                lookups: 0,
            }),
            capacity,
        }
    }

    pub fn get<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.lookups += 1;
        let lookups = entries.lookups;
        let entry = entries.by_key.get_mut(key)?;
        if entry.until <= Instant::now() {
            entries.by_key.remove(key);
            return None;
        }
        entry.used = lookups;
        Some(entry.value.clone())
    }

    /// Keeps `value` for `ttl`; nothing is kept for no time at all. A full cache drops
    /// the eighth of its entries that was not asked for the longest.
    pub fn put(&self, key: K, value: V, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Entries { by_key, lookups } = &mut *entries;
        if by_key.len() >= self.capacity {
            by_key.retain(|_, entry| entry.until > now);
        }
        if by_key.len() >= self.capacity {
            let mut used: Vec<u64> = by_key.values().map(|entry| entry.used).collect();
            used.sort_unstable();
            let oldest = used[used.len() / 8];
            by_key.retain(|_, entry| entry.used > oldest);
        }
        by_key.insert(
            key,
            Entry {
                value,
                until: now + ttl,
                used: *lookups,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn entries_end() {
        let cache = Expiring::new(8);
        cache.put("a", 1, Duration::from_secs(10));
        cache.put("never", 1, Duration::ZERO);
        tokio::time::advance(Duration::from_secs(9)).await;
        assert_eq!(cache.get("a"), Some(1));
        assert_eq!(cache.get("never"), None);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(cache.get("a"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_cache_keeps_what_is_used() {
        let cache = Expiring::new(8);
        for key in 0..8 {
            cache.put(key, key, Duration::from_secs(10));
            cache.get(&key);
        }
        cache.get(&0);
        cache.put(8, 8, Duration::from_secs(10));
        assert_eq!(cache.get(&0), Some(0));
        assert_eq!(cache.get(&8), Some(8));
        assert_eq!(cache.get(&1), None);
        let kept = (0..9).filter(|key| cache.get(key).is_some()).count();
        assert!(kept <= 8);
    }
}
