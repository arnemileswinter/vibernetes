use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};

use crate::backend::{Backend, BackendError};
use crate::log::{Dump, LogBatch, LogSink};
use crate::seal::{SealError, Sealer};
use crate::state::{Limits, ReadAt, State, Watcher};
use crate::watch::{Watch, WatchError};
use crate::writer::{Msg, Op, TxnError, Writer};
use crate::{KeyValue, Revision, Value};

/// Durability classes, sealing and the bound of every queue and cache.
#[derive(Clone)]
pub struct Config {
    /// Keys under these prefixes live in memory only and are gone after a
    /// restart. All other keys are acknowledged once they are on disk.
    pub volatile_prefixes: Vec<Bytes>,
    /// Bound on the summed key and value sizes of volatile keys.
    pub volatile_max_bytes: usize,
    /// Seals the values of durable keys under `sealed_prefixes`.
    pub sealer: Option<Arc<dyn Sealer>>,
    pub sealed_prefixes: Vec<Bytes>,
    /// Bounds of the event ring that watches replay from.
    pub ring_max_events: usize,
    pub ring_max_bytes: usize,
    /// Events a watcher may have pending before it is closed as slow.
    pub watch_queue: usize,
    pub max_watchers: usize,
    /// Revisions that paginated reads can be pinned at concurrently; the
    /// oldest pin is dropped for a new one.
    pub max_snapshots: usize,
    /// How long a pinned revision stays readable.
    pub snapshot_ttl: Duration,
    /// Transactions that may wait for the writer; also the largest group commit.
    pub commit_queue: usize,
    /// Called on the writer thread with every batch this store originated,
    /// after it was applied.
    pub log: Option<LogSink>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            volatile_prefixes: Vec::new(),
            volatile_max_bytes: 32 << 20,
            sealer: None,
            sealed_prefixes: Vec::new(),
            ring_max_events: 8192,
            ring_max_bytes: 16 << 20,
            watch_queue: 1024,
            max_watchers: 4096,
            max_snapshots: 16,
            snapshot_ttl: Duration::from_secs(300),
            commit_queue: 1024,
            log: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("backend: {0}")]
    Backend(#[from] BackendError),
    #[error("stored value cannot be opened: {source}")]
    Unseal { key: Bytes, source: SealError },
    #[error("writer thread: {0}")]
    Thread(#[source] std::io::Error),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RangeError {
    /// The revision is not the current one and no longer pinned. Reading on
    /// from the same key at `current` is possible but not consistent with
    /// earlier pages.
    #[error("revision is no longer readable; current revision is {current}")]
    Compacted { current: Revision },
    #[error("revision is newer than the current revision {current}")]
    FutureRevision { current: Revision },
}

/// A read of keys under `prefix`, in key order.
#[derive(Clone, Copy, Debug, Default)]
pub struct Range<'a> {
    pub prefix: &'a [u8],
    /// Return only keys after this one: the last key of the previous page.
    pub after: Option<&'a [u8]>,
    /// Read at this revision: the `revision` of the first page. Latest if `None`.
    pub revision: Option<Revision>,
    /// Largest number of keys to return; zero for all.
    pub limit: usize,
}

#[derive(Clone, Debug)]
pub struct Page {
    pub items: Vec<KeyValue>,
    /// The revision the page was read at.
    pub revision: Revision,
    /// Keys under the prefix after the last one returned.
    pub remaining: u64,
}

pub(crate) struct Shared {
    pub state: RwLock<State>,
    pub limits: Limits,
    pub volatile_max_bytes: usize,
    pub commit_queue: usize,
    pub log: Option<LogSink>,
    volatile_prefixes: Vec<Bytes>,
    sealer: Option<Arc<dyn Sealer>>,
    sealed_prefixes: Vec<Bytes>,
    watch_queue: usize,
    max_watchers: usize,
}

impl Shared {
    pub fn is_volatile(&self, key: &[u8]) -> bool {
        self.volatile_prefixes.iter().any(|p| key.starts_with(p))
    }

    /// The sealer if `key` is durable and under a sealed prefix.
    pub fn sealer_for(&self, key: &[u8]) -> Option<&dyn Sealer> {
        let sealed = self.sealed_prefixes.iter().any(|p| key.starts_with(p));
        self.sealer
            .as_deref()
            .filter(|_| sealed && !self.is_volatile(key))
    }
}

/// Handle to the store; clones share it. Reads are served from memory and
/// never wait for the disk.
#[derive(Clone)]
pub struct Store {
    shared: Arc<Shared>,
    queue: SyncSender<Msg>,
}

impl Store {
    /// Loads all of `backend` into memory and starts the writer thread.
    /// Blocks for the duration of the load.
    pub fn open(mut backend: Box<dyn Backend>, config: Config) -> Result<Self, OpenError> {
        let mut shared = Shared {
            state: RwLock::new(State::new(BTreeMap::new(), 0)),
            limits: Limits {
                ring_max_events: config.ring_max_events,
                ring_max_bytes: config.ring_max_bytes,
                max_snapshots: config.max_snapshots,
                snapshot_ttl: config.snapshot_ttl,
            },
            volatile_max_bytes: config.volatile_max_bytes,
            commit_queue: config.commit_queue.max(1),
            log: config.log,
            volatile_prefixes: config.volatile_prefixes,
            sealer: config.sealer,
            sealed_prefixes: config.sealed_prefixes,
            watch_queue: config.watch_queue.max(1),
            max_watchers: config.max_watchers,
        };

        let mut index = BTreeMap::new();
        let mut stale = BTreeSet::new();
        let mut failed = None;
        let ceiling = backend.load(&mut |record| {
            // Keys that became volatile since they were written are dropped.
            if failed.is_some() || shared.is_volatile(&record.key) {
                return;
            }
            let bytes = match shared.sealer_for(&record.key) {
                Some(sealer) => match sealer.open(&record.key, &record.value) {
                    Ok(plain) => {
                        if sealer.needs_reseal(&record.value) {
                            stale.insert(record.key.clone());
                        }
                        Bytes::from(plain)
                    }
                    Err(source) => {
                        failed = Some(OpenError::Unseal {
                            key: record.key,
                            source,
                        });
                        return;
                    }
                },
                None => record.value,
            };
            let value = Value {
                bytes,
                create_revision: record.create_revision,
                mod_revision: record.mod_revision,
            };
            index.insert(record.key, value);
        })?;
        if let Some(error) = failed {
            return Err(error);
        }
        // Starting above every revision handed out before the restart makes
        // older revisions unwatchable, so clients relist instead of missing
        // changes that were never persisted.
        shared.state = RwLock::new(State::new(index, ceiling + 1));

        let shared = Arc::new(shared);
        let (queue, receiver) = sync_channel(shared.commit_queue);
        let writer = Writer {
            shared: Arc::clone(&shared),
            backend,
            queue: receiver,
            ceiling,
            stale,
            volatile_bytes: 0,
            deadlines: BTreeSet::new(),
            deadline_of: HashMap::new(),
            retry_at: Instant::now(),
            following: false,
        };
        std::thread::Builder::new()
            .name("store-writer".into())
            .spawn(move || writer.run())
            .map_err(OpenError::Thread)?;
        Ok(Self { shared, queue })
    }

    /// Commits `ops` atomically at one new revision and returns it. A
    /// transaction that changes nothing returns the current revision.
    pub async fn commit(&self, ops: Vec<Op>) -> Result<Revision, TxnError> {
        let (reply, result) = oneshot::channel();
        self.send(Msg::Txn { ops, reply })?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// Applies a batch that another store originated. From the first call on
    /// this store follows that log: it takes no transactions of its own and
    /// leaves expiry to the batches it is given.
    pub async fn replay(&self, batch: LogBatch) -> Result<(), TxnError> {
        let (reply, result) = oneshot::channel();
        self.send(Msg::Replay { batch, reply })?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// All state at the current revision, consistent with the log: the next
    /// batch applies on top of it.
    pub async fn dump(&self) -> Result<Dump, TxnError> {
        let (reply, result) = oneshot::channel();
        self.send(Msg::Dump(reply))?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// Replaces all state, in memory and in the backend, with `dump`. Its
    /// revision must not be older than the current one. Open watches end, and
    /// the store follows the log the dump came from, as after [`Store::replay`].
    pub async fn install(&self, dump: Dump) -> Result<(), TxnError> {
        let (reply, result) = oneshot::channel();
        self.send(Msg::Install { dump, reply })?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// Rewrites every value under `prefix` whose envelope is not sealed with
    /// the active key and returns how many were rewritten. Values written
    /// through [`Store::commit`] are always sealed with the active key.
    pub async fn reseal(&self, prefix: Bytes) -> Result<usize, TxnError> {
        let (reply, result) = oneshot::channel();
        self.send(Msg::Reseal { prefix, reply })?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// Commits what is queued, then stops the writer and releases the backend.
    pub async fn shutdown(&self) {
        let (done, stopped) = oneshot::channel();
        if self.queue.send(Msg::Shutdown(done)).is_ok() {
            let _ = stopped.await;
        }
    }

    fn send(&self, msg: Msg) -> Result<(), TxnError> {
        self.queue.try_send(msg).map_err(|e| match e {
            TrySendError::Full(_) => TxnError::Overloaded,
            TrySendError::Disconnected(_) => TxnError::Closed,
        })
    }

    pub fn revision(&self) -> Revision {
        self.read().revision
    }

    pub fn get(&self, key: &[u8]) -> Option<Value> {
        self.read().index.get(key).cloned()
    }

    pub fn range(&self, range: Range<'_>) -> Result<Page, RangeError> {
        let state = self.read();
        let Range {
            prefix,
            after,
            revision,
            limit,
        } = range;
        match state.page(prefix, after, revision, limit, &self.shared.limits) {
            Ok((items, remaining)) => Ok(Page {
                items,
                revision: revision.unwrap_or(state.revision),
                remaining,
            }),
            Err(ReadAt::Compacted) => Err(RangeError::Compacted {
                current: state.revision,
            }),
            Err(ReadAt::Future) => Err(RangeError::FutureRevision {
                current: state.revision,
            }),
        }
    }

    /// Number of keys under `prefix` and the revision it was counted at.
    pub fn count(&self, prefix: &[u8]) -> (u64, Revision) {
        let state = self.read();
        (state.count(prefix), state.revision)
    }

    /// Watches keys under `prefix` for every change after `revision`.
    pub fn watch(&self, prefix: Bytes, revision: Revision) -> Result<Watch, WatchError> {
        let mut state = self
            .shared
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if revision > state.revision {
            return Err(WatchError::FutureRevision {
                current: state.revision,
            });
        }
        if revision < state.compacted {
            return Err(WatchError::Compacted {
                compacted: state.compacted,
                current: state.revision,
            });
        }
        state.watchers.retain(|w| !w.queue.is_closed());
        if state.watchers.len() >= self.shared.max_watchers {
            return Err(WatchError::TooManyWatchers);
        }
        let replay = state.replay(&prefix, revision).into_iter();
        let (queue, live) = mpsc::channel(self.shared.watch_queue);
        let lagged = Arc::new(AtomicBool::new(false));
        if !state.closed {
            state.watchers.push(Watcher {
                prefix,
                queue,
                lagged: Arc::clone(&lagged),
            });
        }
        Ok(Watch {
            replay,
            live,
            lagged,
            shared: Arc::clone(&self.shared),
        })
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.shared
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }
}
