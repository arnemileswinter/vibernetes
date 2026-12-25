//! Revisioned key-value store.
//!
//! Current state lives in an ordered in-memory index that serves every read.
//! One writer thread assigns revisions, group-commits durable keys to the
//! [`Backend`] and publishes changes to the index, the event ring and watchers.
//! History exists only in the ring; nothing but current state reaches disk.
//!
//! The writer works in two halves with [`LogBatch`] between them: evaluating
//! transactions into a batch, and applying a batch. A store either originates
//! its log ([`Store::commit`]) or follows one ([`Store::replay`]).

mod backend;
mod log;
mod seal;
mod state;
mod store;
mod volatile;
mod watch;
mod writer;

use bytes::Bytes;

pub use backend::{Backend, BackendError, Batch, Memory, Record, Redb};
pub use log::{Change, Dump, DumpEntry, Image, ImageError, LogBatch, LogSink, Position};
pub use seal::{SealError, Sealer};
pub use store::{
    Barrier, Config, Forward, OpenError, Page, Range, RangeError, Stats, Store, StoreFailed,
};
pub use volatile::{Limit, Volatile};
pub use watch::{Watch, WatchClosed, WatchError};
pub use writer::{Expect, Op, TxnError};

/// Position in the single, store-wide sequence of committed transactions.
pub type Revision = u64;

/// A value with the revisions that created and last modified its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    pub bytes: Bytes,
    pub create_revision: Revision,
    pub mod_revision: Revision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValue {
    pub key: Bytes,
    pub value: Value,
}

/// One key changed by the transaction committed at `revision`.
///
/// `current` is `None` for a delete, `previous` is `None` for a create. `last`
/// is the final value the deleter attached, if any; it was never stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub revision: Revision,
    pub key: Bytes,
    pub current: Option<Value>,
    pub previous: Option<Value>,
    pub last: Option<Bytes>,
}
