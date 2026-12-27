use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::iter::Peekable;
use std::ops::Bound;
use std::sync::atomic::{self, AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::{Event, KeyValue, Page, Range, Revision, Value};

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
    /// When the revision stopped being the current one, as its stamp has it;
    /// `None` while it is current.
    superseded: Option<Instant>,
    overlay: Overlay,
}

impl Snapshot {
    fn readable(&self, limits: &Limits) -> bool {
        self.superseded
            .is_none_or(|since| since.elapsed() < limits.snapshot_ttl)
    }
}

pub(crate) struct Watcher {
    pub prefix: Bytes,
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
        snapshots.retain(|s| s.readable(limits));
        self.watchers.retain(|w| !w.queue.is_closed());
        if revision != self.revision && !events.is_empty() {
            let now = Instant::now();
            self.stamps.push_back((self.revision, now));
            for snapshot in snapshots.iter_mut() {
                snapshot.superseded.get_or_insert(now);
            }
        }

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

    /// When `revision` stopped being the current one, if it can be read from the
    /// ring: every change after it is still there, and it was the current revision
    /// not longer ago than a past revision stays readable.
    fn reaches(&self, revision: Revision, limits: &Limits) -> Option<Instant> {
        if revision < self.compacted {
            return None;
        }
        let at = self
            .stamps
            .partition_point(|(stamped, _)| *stamped < revision);
        let (_, since) = self.stamps.get(at)?;
        (since.elapsed() < limits.snapshot_ttl).then_some(*since)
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

    /// The page of keys that `range` asks for. The revision is pinned when keys are
    /// left, so the next page reads the same state.
    pub fn page(&self, range: Range<'_>, limits: &Limits) -> Result<Page, ReadAt> {
        let prefix = range.prefix;
        let revision = range.revision.unwrap_or(self.revision);
        if revision > self.revision {
            return Err(ReadAt::Future);
        }
        let mut snapshots = self
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        snapshots.retain(|s| s.readable(limits));
        let pinned = snapshots.iter().position(|s| s.revision == revision);
        // A past revision the ring reaches is read without a pin, so that no other
        // reader can take it away; a pin keeps one readable that the ring has left.
        let mut superseded = None;
        let mut replayed = None;
        if pinned.is_none() && revision != self.revision {
            let since = self.reaches(revision, limits).ok_or(ReadAt::Compacted)?;
            superseded = Some(since);
            replayed = Some(self.undone(revision));
        }

        let empty = Overlay::new();
        let overlay = match (pinned, &replayed) {
            (Some(i), _) => &snapshots[i].overlay,
            (None, Some(overlay)) => overlay,
            (None, None) => &empty,
        };
        let entries = bounds(prefix, range.after)
            .map(|bounds| Merged {
                live: self.index.range::<[u8], _>(bounds).peekable(),
                past: overlay.range::<[u8], _>(bounds).peekable(),
            })
            .into_iter()
            .flatten()
            .take_while(|(key, _)| key.starts_with(prefix));
        let page = cut(entries, revision, range.limit, range.count);

        if page.more && pinned.is_none() && limits.max_snapshots > 0 {
            if snapshots.len() >= limits.max_snapshots {
                snapshots.remove(0);
            }
            snapshots.push(Snapshot {
                revision,
                superseded,
                overlay: replayed.unwrap_or_default(),
            });
        }
        Ok(page)
    }
}

/// The first `limit` of `entries`, or all if that is zero. Visits one more to tell whether
/// any are left, and the rest only to `count` them.
fn cut<'a>(
    mut entries: impl Iterator<Item = (&'a Bytes, &'a Value)>,
    revision: Revision,
    limit: usize,
    count: bool,
) -> Page {
    let most = if limit == 0 { usize::MAX } else { limit };
    let items = entries
        .by_ref()
        .take(most)
        .map(|(key, value)| KeyValue {
            key: key.clone(),
            value: value.clone(),
        })
        .collect();
    let more = entries.next().is_some();
    let remaining = count.then(|| u64::from(more) + entries.count() as u64);
    Page {
        items,
        revision,
        more,
        remaining,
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

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        ring_max_events: 100,
        ring_max_bytes: 1 << 20,
        max_snapshots: 1,
        snapshot_ttl: Duration::from_secs(300),
        watch_queue_bytes: 1 << 20,
    };

    fn put(state: &mut State, key: &'static str, limits: &Limits) {
        let revision = state.revision + 1;
        let key = Bytes::from_static(key.as_bytes());
        let previous = state.index.get(&key).cloned();
        let event = Event {
            revision,
            current: Some(Value {
                bytes: Bytes::from_static(b"x"),
                create_revision: previous.as_ref().map_or(revision, |v| v.create_revision),
                mod_revision: revision,
            }),
            key,
            previous,
            last: None,
        };
        state.publish(&[Arc::new(event)], revision, limits);
    }

    fn filled(limits: &Limits) -> State {
        let mut state = State::new(Index::new(), 0);
        for key in ["p/0", "p/1", "p/2"] {
            put(&mut state, key, limits);
        }
        state
    }

    /// Reads one key of three, so that the revision is pinned.
    fn readable(state: &State, revision: Revision, limits: &Limits) -> bool {
        let range = Range {
            prefix: b"p/",
            revision: Some(revision),
            limit: 1,
            ..Range::default()
        };
        state
            .page(range, limits)
            .is_ok_and(|page| page.items.len() == 1 && page.more)
    }

    #[test]
    fn a_page_visits_what_is_left_only_to_count_it() {
        let state = filled(&LIMITS);
        let visited = |limit, count| {
            let mut visited = 0;
            let entries = state.index.iter().inspect(|_| visited += 1);
            let page = cut(entries, state.revision, limit, count);
            (page.items.len(), page.more, page.remaining, visited)
        };
        assert_eq!(visited(1, false), (1, true, None, 2));
        assert_eq!(visited(1, true), (1, true, Some(2), 3));
        assert_eq!(visited(3, true), (3, false, Some(0), 3));
        assert_eq!(visited(0, false), (3, false, None, 3));
    }

    /// Lets time go by, by moving all that has happened into the past.
    fn pass(state: &mut State, seconds: u64) {
        let by = Duration::from_secs(seconds);
        for (_, since) in &mut state.stamps {
            *since -= by;
        }
        for snapshot in state.snapshots.get_mut().unwrap() {
            if let Some(since) = &mut snapshot.superseded {
                *since -= by;
            }
        }
    }

    #[test]
    fn reading_a_past_revision_again_does_not_keep_it() {
        let mut state = filled(&LIMITS);
        let first = state.revision;
        assert!(readable(&state, first, &LIMITS));
        pass(&mut state, 100);
        put(&mut state, "p/1", &LIMITS);
        // The ttl has gone by since the first read, but not since the change.
        pass(&mut state, 250);
        assert!(readable(&state, first, &LIMITS));
        pass(&mut state, 50);
        assert!(!readable(&state, first, &LIMITS));
    }

    #[test]
    fn a_pin_taken_away_and_made_again_does_not_start_anew() {
        let mut state = filled(&LIMITS);
        let first = state.revision;
        assert!(readable(&state, first, &LIMITS));
        put(&mut state, "p/1", &LIMITS);
        for _ in 0..2 {
            pass(&mut state, 100);
            assert!(readable(&state, state.revision, &LIMITS));
            assert!(readable(&state, first, &LIMITS));
        }
        pass(&mut state, 100);
        assert!(!readable(&state, first, &LIMITS));
    }

    #[test]
    fn a_pin_the_ring_has_left_ends_with_the_ttl() {
        let limits = Limits {
            ring_max_events: 0,
            ..LIMITS
        };
        let mut state = filled(&limits);
        let first = state.revision;
        assert!(readable(&state, first, &limits));
        // As long as the revision is the current one, its time does not run.
        pass(&mut state, 1000);
        put(&mut state, "p/1", &limits);
        pass(&mut state, 250);
        assert!(readable(&state, first, &limits));
        put(&mut state, "p/2", &limits);
        pass(&mut state, 50);
        assert!(!readable(&state, first, &limits));
    }
}
