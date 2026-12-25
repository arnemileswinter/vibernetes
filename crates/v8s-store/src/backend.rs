#[cfg(test)]
pub(crate) mod faulty_disk;
mod redb;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;

use crate::{Position, Revision};

pub use self::redb::Redb;

/// A key as it is stored on disk. `value` is already sealed where sealing applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub key: Bytes,
    pub value: Bytes,
    pub create_revision: Revision,
    pub mod_revision: Revision,
    /// Time to live the key was written with, for a store that keeps keys
    /// with one on disk.
    pub ttl: Option<Duration>,
}

/// Changes that become durable together or not at all.
#[derive(Debug, Default)]
pub struct Batch {
    pub puts: Vec<Record>,
    pub deletes: Vec<Bytes>,
    /// New revision ceiling: after a restart the store continues above it.
    pub ceiling: Option<Revision>,
    /// Position in the replicated log that the state corresponds to after
    /// this batch.
    pub position: Option<Position>,
    /// The batch need not survive power loss by itself: a log elsewhere
    /// holds it. It still applies atomically, and a later durable batch or
    /// [`Backend::sync`] makes it durable together with all before it.
    pub relaxed: bool,
}

/// Persistence for current state. Called only from the store's writer thread.
pub trait Backend: Send + 'static {
    /// Feeds every stored record to `sink` and returns the revision ceiling.
    fn load(&mut self, sink: &mut dyn FnMut(Record)) -> Result<Revision, BackendError>;

    /// Applies `batch` atomically and returns once it is durable, unless it
    /// is relaxed. On error nothing of the batch is visible after a restart.
    /// Deleting a missing key is not an error.
    fn apply(&mut self, batch: &Batch) -> Result<(), BackendError>;

    /// Replaces all that is stored with the records `next` yields until it
    /// yields `None`, atomically and durably. Holds a bounded part of them in
    /// memory at a time. When `next` fails, what was stored stays; when the
    /// storage fails, a restart finds the one state or the other, whole.
    fn replace(
        &mut self,
        ceiling: Revision,
        position: Position,
        next: &mut dyn FnMut() -> Result<Option<Record>, BackendError>,
    ) -> Result<(), BackendError>;

    /// The log position stored with the last batch that carried one.
    fn position(&mut self) -> Result<Position, BackendError>;

    /// Makes every relaxed batch applied so far durable.
    fn sync(&mut self) -> Result<(), BackendError>;
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct BackendError(Box<dyn std::error::Error + Send + Sync>);

impl BackendError {
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self(source.into())
    }
}

/// Keeps records in memory. Clones share the same records, so a store opened
/// on a clone sees what an earlier store "persisted".
#[derive(Clone, Default)]
pub struct Memory(Arc<Mutex<MemoryState>>);

#[derive(Default)]
struct MemoryState {
    records: BTreeMap<Bytes, Record>,
    ceiling: Revision,
    position: Position,
}

impl Memory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Backend for Memory {
    fn load(&mut self, sink: &mut dyn FnMut(Record)) -> Result<Revision, BackendError> {
        let state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.records.values().cloned().for_each(sink);
        Ok(state.ceiling)
    }

    fn apply(&mut self, batch: &Batch) -> Result<(), BackendError> {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for record in &batch.puts {
            state.records.insert(record.key.clone(), record.clone());
        }
        for key in &batch.deletes {
            state.records.remove(key);
        }
        if let Some(ceiling) = batch.ceiling {
            state.ceiling = ceiling;
        }
        if let Some(position) = batch.position {
            state.position = position;
        }
        Ok(())
    }

    fn replace(
        &mut self,
        ceiling: Revision,
        position: Position,
        next: &mut dyn FnMut() -> Result<Option<Record>, BackendError>,
    ) -> Result<(), BackendError> {
        let mut records = BTreeMap::new();
        while let Some(record) = next()? {
            records.insert(record.key.clone(), record);
        }
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = MemoryState {
            records,
            ceiling,
            position,
        };
        Ok(())
    }

    fn position(&mut self) -> Result<Position, BackendError> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .position)
    }

    fn sync(&mut self) -> Result<(), BackendError> {
        Ok(())
    }
}
