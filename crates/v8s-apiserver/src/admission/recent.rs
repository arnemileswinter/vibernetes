//! A map that keeps the entries used most recently.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

struct Entry<V> {
    used: u64,
    value: V,
}

pub(super) struct Recent<V> {
    capacity: usize,
    uses: u64,
    entries: HashMap<Arc<str>, Entry<V>>,
    by_use: BTreeMap<u64, Arc<str>>,
}

impl<V> Recent<V> {
    /// Holds at most `capacity` entries, and at least one.
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            uses: 0,
            entries: HashMap::new(),
            by_use: BTreeMap::new(),
        }
    }

    /// The entry of `key`, made anew if there is none.
    pub(super) fn entry(&mut self, key: &str, make: impl FnOnce() -> V) -> &mut V {
        self.uses += 1;
        let used = self.uses;
        let key: Arc<str> = match self.entries.get(key) {
            Some(entry) => self
                .by_use
                .remove(&entry.used)
                .unwrap_or_else(|| Arc::from(key)),
            None => {
                if self.entries.len() >= self.capacity
                    && let Some((_, oldest)) = self.by_use.pop_first()
                {
                    self.entries.remove(&oldest);
                }
                Arc::from(key)
            }
        };
        self.by_use.insert(used, Arc::clone(&key));
        let entry = self.entries.entry(key).or_insert_with(|| Entry {
            used,
            value: make(),
        });
        entry.used = used;
        &mut entry.value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_not_used_for_longest_goes_first() {
        let mut recent = Recent::new(2);
        *recent.entry("a", || 0) += 1;
        *recent.entry("b", || 0) += 1;
        *recent.entry("a", || 0) += 1;
        *recent.entry("c", || 0) += 1;
        assert_eq!(*recent.entry("a", || 0), 2);
        assert_eq!(*recent.entry("b", || 0), 0);
        assert_eq!(*recent.entry("c", || 0), 0);
        assert_eq!((recent.entries.len(), recent.by_use.len()), (2, 2));
    }
}
