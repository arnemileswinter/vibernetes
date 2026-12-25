use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::{Revision, Value};

/// One step of the write log: every change of the transactions that were
/// committed together, in order. Applying the same batches in the same order
/// to equal states yields equal states, revisions and watch events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogBatch {
    pub changes: Vec<Change>,
}

/// One key written or deleted. Changes of one transaction share a revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub revision: Revision,
    pub key: Bytes,
    /// The new value in the form it is persisted in: complete, and sealed
    /// where the key is under a sealed prefix. `None` deletes the key.
    pub value: Option<Bytes>,
    /// The final value attached to a delete, in the same form.
    pub last: Option<Bytes>,
    /// Time to live from the moment the batch is applied. Expiry itself is a
    /// later batch written by the store that originates the log.
    pub ttl: Option<Duration>,
}

/// All state at one revision, for a store that joins without the log before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dump {
    pub revision: Revision,
    pub entries: Vec<DumpEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DumpEntry {
    pub key: Bytes,
    pub value: Value,
    /// Remaining time to live.
    pub ttl: Option<Duration>,
}

/// Receives every batch a store originated, on its writer thread.
pub type LogSink = Arc<dyn Fn(&LogBatch) + Send + Sync>;
