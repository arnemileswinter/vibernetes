mod redb;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;

use crate::Revision;

pub use self::redb::Redb;

/// A key as it is stored on disk. `value` is already sealed where sealing applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub key: Bytes,
    pub value: Bytes,
    pub create_revision: Revision,
    pub mod_revision: Revision,
}

/// Changes that become durable together or not at all.
#[derive(Debug, Default)]
pub struct Batch {
    pub puts: Vec<Record>,
    pub deletes: Vec<Bytes>,
    /// New revision ceiling: after a restart the store continues above it.
    pub ceiling: Option<Revision>,
}

/// Persistence for current state. Called only from the store's writer thread.
pub trait Backend: Send + 'static {
    /// Feeds every stored record to `sink` and returns the revision ceiling.
    fn load(&mut self, sink: &mut dyn FnMut(Record)) -> Result<Revision, BackendError>;

    /// Applies `batch` atomically and returns once it is durable. On error
    /// nothing of the batch is visible after a restart. Deleting a missing key
    /// is not an error.
    fn apply(&mut self, batch: &Batch) -> Result<(), BackendError>;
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
        Ok(())
    }
}
