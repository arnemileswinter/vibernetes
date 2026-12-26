use std::collections::VecDeque;

use crate::entry::{Digest, Entry, Index, SnapshotMeta, Term};

/// The core's view of the log: terms and sizes of every retained entry, and
/// the payloads of a bounded tail. Older payloads are on disk only.
pub(super) struct Log {
    floor_index: Index,
    floor_term: Term,
    floor_state: Digest,
    /// Where each term up to the floor began; never empty.
    before: VecDeque<(Index, Term)>,
    /// First index of each run of equal terms above the floor, ascending.
    runs: VecDeque<(Index, Term)>,
    /// Cumulative bytes through each retained entry.
    ends: VecDeque<u64>,
    /// The state after each retained entry.
    states: VecDeque<Digest>,
    /// Cumulative bytes through the floor.
    base: u64,
    /// Contiguous and, unless empty, ending at the last index.
    buffer: VecDeque<Entry>,
    buffer_bytes: usize,
}

fn terms_of(floor: &SnapshotMeta) -> VecDeque<(Index, Term)> {
    if floor.terms.is_empty() {
        return [(floor.index, floor.term)].into();
    }
    floor.terms.iter().copied().collect()
}

impl Log {
    pub fn new(floor: &SnapshotMeta, entries: impl Iterator<Item = (Term, u32, Digest)>) -> Self {
        let mut log = Self {
            floor_index: floor.index,
            floor_term: floor.term,
            floor_state: floor.state,
            before: terms_of(floor),
            runs: VecDeque::new(),
            ends: VecDeque::new(),
            states: VecDeque::new(),
            base: 0,
            buffer: VecDeque::new(),
            buffer_bytes: 0,
        };
        for (term, size, state) in entries {
            log.push_meta(term, u64::from(size), state);
        }
        log
    }

    fn push_meta(&mut self, term: Term, size: u64, state: Digest) {
        if term != self.last_term() {
            self.runs
                .push_back((self.last_index().saturating_add(1), term));
        }
        self.ends.push_back(self.total() + size);
        self.states.push_back(state);
    }

    fn total(&self) -> u64 {
        self.ends.back().copied().unwrap_or(self.base)
    }

    pub fn floor_index(&self) -> Index {
        self.floor_index
    }

    pub fn last_index(&self) -> Index {
        self.floor_index + self.ends.len() as u64
    }

    pub fn last_term(&self) -> Term {
        self.runs.back().map_or(self.floor_term, |run| run.1)
    }

    pub fn term(&self, index: Index) -> Option<Term> {
        if index < self.floor_index || index > self.last_index() {
            return None;
        }
        let after = self.runs.partition_point(|run| run.0 <= index);
        Some(if after == 0 {
            self.floor_term
        } else {
            self.runs[after - 1].1
        })
    }

    /// The state after the entry at `index`.
    pub fn state(&self, index: Index) -> Option<Digest> {
        match index.checked_sub(self.floor_index)? {
            0 => Some(self.floor_state),
            nth => self.states.get(nth as usize - 1).copied(),
        }
    }

    pub fn last_state(&self) -> Digest {
        self.states.back().copied().unwrap_or(self.floor_state)
    }

    /// First index of the run of equal terms that `index` belongs to.
    pub fn run_start(&self, index: Index) -> Index {
        let after = self.runs.partition_point(|run| run.0 <= index);
        if after == 0 {
            self.floor_index
        } else {
            self.runs[after - 1].0
        }
    }

    fn through(&self, index: Index) -> u64 {
        let index = index.clamp(self.floor_index, self.last_index());
        if index == self.floor_index {
            self.base
        } else {
            self.ends[(index - self.floor_index - 1) as usize]
        }
    }

    /// Bytes of the entries in `(after, last]`.
    pub fn bytes_after(&self, after: Index) -> u64 {
        self.total() - self.through(after)
    }

    /// The largest index whose entries above it still hold `keep` bytes.
    pub fn index_keeping(&self, keep: u64) -> Index {
        let limit = self.total().saturating_sub(keep);
        self.floor_index + self.ends.partition_point(|end| *end <= limit) as u64
    }

    pub fn append(&mut self, entry: Entry) {
        debug_assert_eq!(entry.index, self.last_index() + 1);
        let size = entry.size();
        self.push_meta(entry.term, size as u64, entry.state);
        self.buffer_bytes += size;
        self.buffer.push_back(entry);
    }

    /// Drops every entry at `index` and above.
    pub fn truncate_from(&mut self, index: Index) {
        debug_assert!(index > self.floor_index);
        self.ends.truncate((index - self.floor_index - 1) as usize);
        self.states.truncate(self.ends.len());
        while self.runs.back().is_some_and(|run| run.0 >= index) {
            self.runs.pop_back();
        }
        while self.buffer.back().is_some_and(|entry| entry.index >= index) {
            if let Some(entry) = self.buffer.pop_back() {
                self.buffer_bytes -= entry.size();
            }
        }
    }

    /// Makes `index` the floor: its term stays known, entries up to it go.
    pub fn compact_to(&mut self, index: Index) {
        let (Some(term), Some(state)) = (self.term(index), self.state(index)) else {
            return;
        };
        self.base = self.through(index);
        self.ends.drain(..(index - self.floor_index) as usize);
        self.states.drain(..(index - self.floor_index) as usize);
        while let Some(run) = self.runs.pop_front_if(|run| run.0 <= index) {
            self.before.push_back(run);
        }
        let excess = self.before.len().saturating_sub(SnapshotMeta::TERMS);
        self.before.drain(..excess);
        self.floor_index = index;
        self.floor_term = term;
        self.floor_state = state;
        while self
            .buffer
            .front()
            .is_some_and(|entry| entry.index <= index)
        {
            if let Some(entry) = self.buffer.pop_front() {
                self.buffer_bytes -= entry.size();
            }
        }
    }

    /// See [`SnapshotMeta::terms`], for the entry at `index`, which is not
    /// below the floor.
    pub fn terms(&self, index: Index) -> Vec<(Index, Term)> {
        let above = self.runs.iter().take_while(|run| run.0 <= index);
        let mut terms: Vec<_> = self.before.iter().chain(above).copied().collect();
        terms.drain(..terms.len().saturating_sub(SnapshotMeta::TERMS));
        terms
    }

    /// Forgets every entry: the state at the floor came from a snapshot.
    pub fn reset(&mut self, floor: &SnapshotMeta) {
        self.base = self.total();
        self.ends.clear();
        self.states.clear();
        self.runs.clear();
        self.buffer.clear();
        self.buffer_bytes = 0;
        self.floor_index = floor.index;
        self.floor_term = floor.term;
        self.floor_state = floor.state;
        self.before = terms_of(floor);
    }

    /// Lowest index whose payload is in memory.
    pub fn buffer_first(&self) -> Index {
        self.buffer
            .front()
            .map_or(self.last_index().saturating_add(1), |entry| entry.index)
    }

    /// Entries `from..=to` while they fit in `max_bytes`, at least one.
    /// `None` when `from` is no longer in memory.
    pub fn slice(&self, from: Index, to: Index, max_bytes: usize) -> Option<Vec<Entry>> {
        let to = to.min(self.last_index());
        if from > to {
            return Some(Vec::new());
        }
        let first = self.buffer_first();
        if from < first {
            return None;
        }
        let mut bytes = 0;
        let mut entries = Vec::new();
        for entry in self
            .buffer
            .range((from - first) as usize..=(to - first) as usize)
        {
            bytes += entry.size();
            if bytes > max_bytes && !entries.is_empty() {
                break;
            }
            entries.push(entry.clone());
        }
        Some(entries)
    }

    /// Releases payloads up to `through` while more than `budget` bytes are held.
    pub fn evict(&mut self, through: Index, budget: usize) {
        while self.buffer_bytes > budget
            && self
                .buffer
                .front()
                .is_some_and(|entry| entry.index <= through)
        {
            if let Some(entry) = self.buffer.pop_front() {
                self.buffer_bytes -= entry.size();
            }
        }
    }

    pub fn buffer_bytes(&self) -> usize {
        self.buffer_bytes
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;
    use crate::entry::Payload;

    fn state(index: Index) -> Digest {
        Digest([index as u8; 16])
    }

    fn entry(index: Index, term: Term, len: usize) -> Entry {
        Entry {
            index,
            term,
            state: state(index),
            payload: Payload::Command(Bytes::from(vec![0; len])),
        }
    }

    fn log() -> Log {
        let floor = SnapshotMeta {
            state: state(0),
            ..SnapshotMeta::default()
        };
        let mut log = Log::new(&floor, std::iter::empty());
        for (index, term) in [(1, 1), (2, 1), (3, 2), (4, 4), (5, 4)] {
            log.append(entry(index, term, 60));
        }
        log
    }

    #[test]
    fn where_terms_began_outlives_the_entries() {
        let mut log = log();
        let all = [(0, 0), (1, 1), (3, 2), (4, 4)];
        for floor in 0..=5 {
            log.compact_to(floor);
            assert_eq!(log.terms(5), all);
        }
        for index in 6..3000 {
            log.append(entry(index, index, 1));
        }
        for floor in [1500, 2999] {
            log.compact_to(floor);
            let terms = log.terms(2999);
            assert_eq!(terms.len(), SnapshotMeta::TERMS);
            assert_eq!(terms.last(), Some(&(2999, 2999)));
            assert!(terms.windows(2).all(|two| two[0].0 + 1 == two[1].0));
        }
    }

    #[test]
    fn terms_follow_runs_and_the_floor() {
        let mut log = log();
        assert_eq!(
            (1..=6).map(|i| log.term(i)).collect::<Vec<_>>(),
            [Some(1), Some(1), Some(2), Some(4), Some(4), None]
        );
        assert_eq!(log.run_start(5), 4);
        assert_eq!(log.run_start(2), 1);
        log.compact_to(3);
        assert_eq!(log.term(2), None);
        assert_eq!(log.term(3), Some(2));
        assert_eq!(log.term(4), Some(4));
        assert_eq!(log.bytes_after(3), 200);
        log.truncate_from(4);
        assert_eq!(log.last_index(), 3);
        assert_eq!(log.last_term(), 2);
        log.append(entry(4, 5, 0));
        assert_eq!(log.term(4), Some(5));
        let states = (2..=5).map(|i| log.state(i));
        assert_eq!(
            states.collect::<Vec<_>>(),
            [None, Some(state(3)), Some(state(4)), None]
        );
        assert_eq!(log.last_state(), state(4));
    }

    #[test]
    fn slices_are_bounded_by_bytes_but_never_empty() {
        let mut log = log();
        assert_eq!(log.slice(2, 5, 250).unwrap().len(), 2);
        assert_eq!(log.slice(2, 5, 1).unwrap().len(), 1);
        assert_eq!(log.slice(6, 9, 1).unwrap().len(), 0);
        log.evict(3, 250);
        assert_eq!(log.buffer_first(), 4);
        assert!(log.slice(3, 5, 1000).is_none());
        assert_eq!(log.term(1), Some(1));
        assert_eq!(log.index_keeping(150), 3);
        assert_eq!(log.index_keeping(10_000), 0);
    }

    #[test]
    fn rebuilt_from_metadata_alone() {
        let mut log = Log::new(
            &SnapshotMeta {
                index: 10,
                term: 3,
                state: state(10),
                ..SnapshotMeta::default()
            },
            [(3, 100, state(11)), (5, 100, state(12))].into_iter(),
        );
        assert_eq!(log.last_index(), 12);
        assert_eq!(log.term(11), Some(3));
        assert_eq!(log.term(12), Some(5));
        assert!(log.slice(11, 12, 1000).is_none());
        log.append(entry(13, 5, 0));
        assert_eq!(log.slice(13, 13, 1000).unwrap().len(), 1);
        log.reset(&SnapshotMeta {
            index: 40,
            term: 6,
            state: state(40),
            terms: vec![(4, 4), (22, 6)],
            ..SnapshotMeta::default()
        });
        assert_eq!(log.terms(40), [(4, 4), (22, 6)]);
        assert_eq!(
            (log.last_index(), log.last_term(), log.bytes_after(0)),
            (40, 6, 0)
        );
    }
}
