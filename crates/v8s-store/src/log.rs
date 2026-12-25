use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::Revision;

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

/// Where in the replicated log a state stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Position {
    pub index: u64,
    /// The name the log gives the state there; the store only keeps it.
    pub state: [u8; 16],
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
    /// The value in the form it is persisted in, sealed where the key is
    /// under a sealed prefix: a dump can be stored and sent as it is.
    pub value: Bytes,
    pub create_revision: Revision,
    pub mod_revision: Revision,
    /// Remaining time to live.
    pub ttl: Option<Duration>,
}

/// A [`Dump`] as it arrives, one entry at a time: it need not be in memory
/// as a whole.
pub struct Image {
    pub revision: Revision,
    /// Ends with the first error, which says that the image is not usable.
    pub entries: Box<dyn Iterator<Item = Result<DumpEntry, ImageError>> + Send>,
}

pub type ImageError = Box<dyn std::error::Error + Send + Sync>;

impl From<Dump> for Image {
    fn from(dump: Dump) -> Self {
        Self {
            revision: dump.revision,
            entries: Box::new(dump.entries.into_iter().map(Ok)),
        }
    }
}

/// Orders the batches a store originates among the servers that replicate
/// it. Given with each batch is the leadership it was made under, as
/// [`Store::lead`](crate::Store::lead) was told: under any other, the state
/// may be another than the one the batch builds on. Called on the writer thread and must not block. Whatever becomes of
/// the batch, [`Store::settle`](crate::Store::settle) must be called once
/// for it, after the batch came back through
/// [`Store::replay`](crate::Store::replay) if it was agreed on.
pub type LogSink = Arc<dyn Fn(u64, &LogBatch) + Send + Sync>;
