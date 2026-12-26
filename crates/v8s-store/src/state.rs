use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::iter::Peekable;
use std::ops::Bound;
use std::sync::atomic::{self, AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::{Event, KeyValue, Revision, Value};

type Index = BTreeMap<Bytes, Value>;
/// What changed keys looked like at a snapshot's revision; `None` means absent.
type Overlay = BTreeMap<Bytes, Option<Value>>;

pub(crate) struct Limits {
    pub ring_max_events: usize,
    pub ring_max_bytes: usize,
    pub max_snapshots: usize,
    pub snapshot_ttl: Duration,
    pub watch_queue_bytes: usize,
}

/// Everything readers see. Mutated only by the writer thread, apart from
/// registering watchers and pinning snapshots.
pub(crate) struct State {
    pub index: Index,
    pub revision: Revision,
    /// Events after this revision are all in the ring.
    pub compacted: Revision,
    ring: VecDeque<Arc<Event>>,
    ring_bytes: usize,
    /// When each revision the ring reaches back to stopped being the current one.
    stamps: VecDeque<(Revision, Instant)>,
    snapshots: Mutex<Vec<Snapshot>>,
    pub watchers: Vec<Watcher>,
    pub closed: bool,
}

struct Snapshot {
    revision: Revision,
    pinned: Instant,
    overlay: Overlay,
}

pub(crate) struct Watcher {
    pub prefix: Bytes,
    /// Whether it takes one of the places for watches.
    pub counted: bool,
    pub queue: mpsc::Sender<Arc<Event>>,
    pub lagged: Arc<AtomicBool>,
    /// The size of the events in the queue; the receiver takes off what it receives.
    pub pending: Arc<AtomicUsize>,
}

pub(crate) enum ReadAt {
    Compacted,
    Future,
}

impl State {
    pub fn new(index: Index, revision: Revision) -> Self {
        Self {
            index,
            revision,
            compacted: revision,
            ring: VecDeque::new(),
            ring_bytes: 0,
            stamps: VecDeque::new(),
            snapshots: Mutex::new(Vec::new()),
            watchers: Vec::new(),
            closed: false,
        }
    }

    /// Makes one committed batch visible: index, snapshots, ring and watchers,
    /// then the revision. Watchers are fed before the revision moves, so a
    /// watcher with an empty queue has seen everything up to `self.revision`.
    pub fn publish(&mut self, events: &[Arc<Event>], revision: Revision, limits: &Limits) {
        let snapshots = self
            .snapshots
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        snapshots.retain(|s| s.pinned.elapsed() < limits.snapshot_ttl);
        self.watchers.retain(|w| !w.queue.is_closed());

        for event in events {
            match &event.current {
                Some(value) => self.index.insert(event.key.clone(), value.clone()),
                None => self.index.remove(&event.key),
            };
            for snapshot in snapshots.iter_mut() {
                snapshot
                    .overlay
                    .entry(event.key.clone())
                    .or_insert_with(|| event.previous.clone());
            }
            let size = cost(event);
            self.ring_bytes += size;
            self.ring.push_back(Arc::clone(event));
            self.watchers.retain(|w| {
                if !event.key.starts_with(&w.prefix) {
                    return true;
                }
                // An event larger than the bound still goes to a watcher that has
                // nothing pending, or it could never be watched.
                let pending = w.pending.fetch_add(size, atomic::Ordering::AcqRel);
                let fits = pending == 0 || pending.saturating_add(size) <= limits.watch_queue_bytes;
                let sent = fits
                    && match w.queue.try_send(Arc::clone(event)) {
                        Ok(()) => true,
                        Err(mpsc::error::TrySendError::Full(_)) => false,
                        Err(mpsc::error::TrySendError::Closed(_)) => return false,
                    };
                if !sent {
                    w.lagged.store(true, atomic::Ordering::Release);
                }
                sent
            });
        }
        if revision != self.revision && !events.is_empty() {
            self.stamps.push_back((self.revision, Instant::now()));
        }
        self.revision = revision;

        while self.ring.len() > limits.ring_max_events || self.ring_bytes > limits.ring_max_bytes {
            let Some(event) = self.ring.pop_front() else {
                break;
            };
            self.ring_bytes -= cost(&event);
            self.compacted = event.revision;
        }
        // A transaction is replayed whole or not at all.
        while self
            .ring
            .front()
            .is_some_and(|e| e.revision == self.compacted)
        {
            if let Some(event) = self.ring.pop_front() {
                self.ring_bytes -= cost(&event);
            }
        }
        while self
            .stamps
            .front()
            .is_some_and(|(stamped, _)| *stamped < self.compacted)
        {
            self.stamps.pop_front();
        }
    }

    /// Whether `revision` can be read from the ring: every change after it is still
    /// there, and it was the current revision not longer ago than a past revision
    /// stays readable.
    fn reaches(&self, revision: Revision, limits: &Limits) -> bool {
        let at = self
            .stamps
            .partition_point(|(stamped, _)| *stamped < revision);
        revision >= self.compacted
            && self
                .stamps
                .get(at)
                .is_some_and(|(_, since)| since.elapsed() < limits.snapshot_ttl)
    }

    /// What the keys changed after `revision` held at it, from the ring.
    fn undone(&self, revision: Revision) -> Overlay {
        let from = self
            .ring
            .partition_point(|event| event.revision <= revision);
        let mut overlay = Overlay::new();
        for event in self.ring.range(from..) {
            overlay
                .entry(event.key.clone())
                .or_insert_with(|| event.previous.clone());
        }
        overlay
    }

    /// Swaps in other state at `revision`. History and pins do not carry
    /// over, and watchers are closed as having missed events.
    pub fn replace(&mut self, index: Index, revision: Revision) {
        self.index = index;
        self.revision = revision;
        self.compacted = revision;
        self.ring.clear();
        self.ring_bytes = 0;
        self.stamps.clear();
        self.snapshots
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        for watcher in self.watchers.drain(..) {
            watcher.lagged.store(true, atomic::Ordering::Release);
        }
    }

    /// Ring events after `revision` under `prefix`, oldest first.
    pub fn replay(&self, prefix: &[u8], revision: Revision) -> Vec<Arc<Event>> {
        let start = self.ring.partition_point(|e| e.revision <= revision);
        self.ring
            .range(start..)
            .filter(|e| e.key.starts_with(prefix))
            .cloned()
            .collect()
    }

    pub fn ring_size(&self) -> (usize, usize) {
        (self.ring.len(), self.ring_bytes)
    }

    pub fn count(&self, prefix: &[u8]) -> u64 {
        let range = self
            .index
            .range::<[u8], _>((Bound::Included(prefix), Bound::Unbounded));
        range.take_while(|(key, _)| key.starts_with(prefix)).count() as u64
    }

    /// One page of keys under `prefix` after `after`, as of `revision` (latest
    /// if `None`), and the number of keys left after the page. The revision is
    /// pinned when keys are left, so the next page reads the same state.
    pub fn page(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        revision: Option<Revision>,
        limit: usize,
        limits: &Limits,
    ) -> Result<(Vec<KeyValue>, u64), ReadAt> {
        let revision = revision.unwrap_or(self.revision);
        if revision > self.revision {
            return Err(ReadAt::Future);
        }
        let mut snapshots = self
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        snapshots.retain(|s| s.pinned.elapsed() < limits.snapshot_ttl);
        let pinned = snapshots.iter().position(|s| s.revision == revision);
        // A past revision the ring reaches is read without a pin, so that no other
        // reader can take it away; a pin keeps one readable that the ring has left.
        let mut replayed = None;
        if pinned.is_none() && revision != self.revision {
            if !self.reaches(revision, limits) {
                return Err(ReadAt::Compacted);
            }
            replayed = Some(self.undone(revision));
        }

        let empty = Overlay::new();
        let overlay = match (pinned, &replayed) {
            (Some(i), _) => &snapshots[i].overlay,
            (None, Some(overlay)) => overlay,
            (None, None) => &empty,
        };
        let mut items = Vec::new();
        let mut remaining = 0;
        if let Some(bounds) = bounds(prefix, after) {
            let merged = Merged {
                live: self.index.range::<[u8], _>(bounds).peekable(),
                past: overlay.range::<[u8], _>(bounds).peekable(),
            };
            for (key, value) in merged.take_while(|(key, _)| key.starts_with(prefix)) {
                if limit == 0 || items.len() < limit {
                    items.push(KeyValue {
                        key: key.clone(),
                        value: value.clone(),
                    });
                } else {
                    remaining += 1;
                }
            }
        }

        if remaining > 0 && pinned.is_none() && limits.max_snapshots > 0 {
            if snapshots.len() >= limits.max_snapshots {
                snapshots.remove(0);
            }
            snapshots.push(Snapshot {
                revision,
                pinned: Instant::now(),
                overlay: replayed.unwrap_or_default(),
            });
        }
        Ok((items, remaining))
    }
}

pub(crate) fn cost(event: &Event) -> usize {
    let len = |v: &Option<Value>| v.as_ref().map_or(0, |v| v.bytes.len());
    let last = event.last.as_ref().map_or(0, Bytes::len);
    size_of::<Event>() + event.key.len() + len(&event.current) + len(&event.previous) + last
}

type Bounds<'a> = (Bound<&'a [u8]>, Bound<&'a [u8]>);

/// Where keys under `prefix` strictly after `after` start; `None` if there are none.
/// The caller stops at the first key outside the prefix.
fn bounds<'a>(prefix: &'a [u8], after: Option<&'a [u8]>) -> Option<Bounds<'a>> {
    match after {
        Some(after) if after >= prefix => after
            .starts_with(prefix)
            .then_some((Bound::Excluded(after), Bound::Unbounded)),
        _ => Some((Bound::Included(prefix), Bound::Unbounded)),
    }
}

/// The index as it was at a snapshot: live entries, replaced by the overlay
/// where a key has changed since.
struct Merged<'a> {
    live: Peekable<std::collections::btree_map::Range<'a, Bytes, Value>>,
    past: Peekable<std::collections::btree_map::Range<'a, Bytes, Option<Value>>>,
}

impl<'a> Iterator for Merged<'a> {
    type Item = (&'a Bytes, &'a Value);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let from_past = match (self.live.peek(), self.past.peek()) {
                (None, None) => return None,
                (Some(_), None) => false,
                (None, Some(_)) => true,
                (Some((live, _)), Some((past, _))) => match live.cmp(past) {
                    Ordering::Less => false,
                    Ordering::Greater => true,
                    Ordering::Equal => {
                        self.live.next();
                        true
                    }
                },
            };
            if !from_past {
                return self.live.next();
            }
            if let Some((key, Some(value))) = self.past.next() {
                return Some((key, value));
            }
        }
    }
}
