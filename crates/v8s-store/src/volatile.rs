//! What volatile keys may take in memory, and which of them a restart forgets.
//!
//! Keys count together by group: the key up to its last `/`, for an object its resource and
//! namespace.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Included, Unbounded};

use bytes::Bytes;

use crate::{Revision, Value};

/// Keys that are bounded and may expire: see [`Config::volatile`](crate::Config::volatile).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volatile {
    /// Ends with a `/`.
    pub prefix: Bytes,
    pub limit: Limit,
    /// Written to disk before the write is acknowledged, like a durable key. Otherwise the
    /// keys are not worth a disk, and a store without a log forgets them at a restart.
    pub on_disk: bool,
}

impl Volatile {
    /// The class of `key` or of a group of keys: the first that fits.
    #[must_use]
    pub fn of<'a>(classes: &'a [Self], key: &[u8]) -> Option<&'a Self> {
        classes.iter().find(|class| key.starts_with(&class.prefix))
    }

    /// Whether a store without a log forgets `key` at a restart.
    #[must_use]
    pub fn forgets(classes: &[Self], key: &[u8]) -> bool {
        Self::of(classes, key).is_some_and(|class| !class.on_disk)
    }
}

/// Bound on the summed key and value sizes of volatile keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// For keys whose number is bounded by who may write them.
    None,
    /// For each group on its own. A write that makes a group outgrow it is refused as
    /// [`TxnError::GroupFull`](crate::TxnError::GroupFull).
    Group(usize),
    /// For all groups under the prefix together. No write is refused: the keys of the largest
    /// group that were written longest ago are deleted, in the batch that outgrows it.
    Shared(usize),
}

/// The group of `key`.
pub(crate) fn group(key: &Bytes) -> Bytes {
    let end = key.iter().rposition(|byte| *byte == b'/');
    key.slice(..end.map_or(0, |at| at + 1))
}

pub(crate) fn size(key: &Bytes, value: Option<&Value>) -> usize {
    value.map_or(0, |value| key.len() + value.bytes.len())
}

#[derive(Default)]
struct Group {
    bytes: usize,
    by_age: BTreeSet<(Revision, Bytes)>,
}

/// What the volatile keys of a state take. It follows from that state alone.
#[derive(Default)]
pub(crate) struct Usage(BTreeMap<Bytes, Group>);

impl Usage {
    pub fn change(&mut self, key: &Bytes, previous: Option<&Value>, current: Option<&Value>) {
        let name = group(key);
        let group = self.0.entry(name.clone()).or_default();
        if let Some(previous) = previous {
            group.by_age.remove(&(previous.mod_revision, key.clone()));
        }
        if let Some(current) = current {
            group.by_age.insert((current.mod_revision, key.clone()));
        }
        // What leaves was counted when it came: an underflow here is a count gone wrong
        // and is to stop the writer, not to be smoothed over.
        group.bytes = group.bytes - size(key, previous) + size(key, current);
        if group.by_age.is_empty() {
            self.0.remove(&name);
        }
    }

    pub fn bytes(&self, group: &Bytes) -> usize {
        self.0.get(group).map_or(0, |group| group.bytes)
    }

    /// The groups under `prefix` and what each takes.
    pub fn groups<'a>(&'a self, prefix: &'a [u8]) -> impl Iterator<Item = (&'a Bytes, usize)> {
        self.0
            .range::<[u8], _>((Included(prefix), Unbounded))
            .take_while(move |(name, _)| name.starts_with(prefix))
            .map(|(name, group)| (name, group.bytes))
    }

    /// The keys of `group`, those written longest ago first.
    pub fn oldest_first(&self, group: &Bytes) -> impl Iterator<Item = &Bytes> {
        let group = self.0.get(group);
        group
            .into_iter()
            .flat_map(|group| group.by_age.iter().map(|(_, key)| key))
    }
}
