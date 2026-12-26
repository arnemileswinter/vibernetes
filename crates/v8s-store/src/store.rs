use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, watch};

use crate::backend::{Backend, BackendError};
use crate::log::{Dump, Image, LogBatch, LogSink, Position};
use crate::seal::{SealError, Sealer};
use crate::state::{Limits, ReadAt, State, Watcher};
use crate::volatile::{Usage, Volatile};
use crate::watch::{Watch, WatchError};
use crate::writer::{Msg, Op, TxnError, Writer};
use crate::{KeyValue, Revision, Value};

/// Durability classes, sealing and the bound of every queue and cache.
#[derive(Clone)]
pub struct Config {
    /// Keys under these prefixes live in memory only and are gone after a
    /// restart; of several that fit a key, the first counts. All other keys
    /// are acknowledged once they are on disk.
    pub volatile: Vec<Volatile>,
    /// Seals the values of keys under `sealed_prefixes`, on disk, in the log and in dumps.
    pub sealer: Option<Arc<dyn Sealer>>,
    pub sealed_prefixes: Vec<Bytes>,
    /// Bounds of the event ring that watches replay from.
    pub ring_max_events: usize,
    pub ring_max_bytes: usize,
    /// Events a watcher may have pending before it is closed as slow, and their
    /// summed size. One event larger than that is still delivered.
    pub watch_queue: usize,
    pub watch_queue_bytes: usize,
    pub max_watchers: usize,
    /// Revisions that paginated reads can be pinned at concurrently; the
    /// oldest pin is dropped for a new one. A pin keeps a revision readable that
    /// the event ring no longer reaches; one the ring reaches needs none.
    pub max_snapshots: usize,
    /// How long a past revision stays readable, pinned or not.
    pub snapshot_ttl: Duration,
    /// Transactions that may wait for the writer; also the largest group commit.
    pub commit_queue: usize,
    /// The most bytes of keys and values one transaction may carry; a
    /// larger one is refused as [`TxnError::TooLarge`].
    pub max_txn_bytes: usize,
    /// The most bytes of keys and values committed as one batch. At least
    /// one transaction goes into a batch, so the largest batch is the
    /// larger of this and `max_txn_bytes`; where batches go to a log, its
    /// entry limit must exceed both.
    pub max_batch_bytes: usize,
    /// Makes the store one replica of a log that several servers agree on.
    /// It then originates batches only while it is told to
    /// [`lead`](Store::lead), hands each to the sink instead of applying it,
    /// and applies what comes back through [`Store::replay`]. Keys of the
    /// volatile class are kept on disk too, so that every replica restarts
    /// with the same state; what makes a commit durable is the log.
    pub log: Option<LogSink>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            volatile: Vec::new(),
            sealer: None,
            sealed_prefixes: Vec::new(),
            ring_max_events: 8192,
            ring_max_bytes: 16 << 20,
            watch_queue: 1024,
            watch_queue_bytes: 16 << 20,
            max_watchers: 4096,
            max_snapshots: 16,
            snapshot_ttl: Duration::from_secs(300),
            commit_queue: 1024,
            max_txn_bytes: 4 << 20,
            max_batch_bytes: 6 << 20,
            log: None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("backend: {0}")]
    Backend(#[from] BackendError),
    #[error("the stored value of {} cannot be opened: {source}", String::from_utf8_lossy(.key))]
    Unseal { key: Bytes, source: SealError },
    #[error("writer thread: {0}")]
    Thread(#[source] std::io::Error),
}

impl OpenError {
    /// Whether only a key was out of reach.
    #[must_use]
    pub fn is_away(&self) -> bool {
        matches!(
            self,
            Self::Unseal {
                source: SealError::Away(_),
                ..
            }
        )
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RangeError {
    /// The revision is not the current one, and it is too old to read: the event
    /// ring no longer reaches it and no pin holds it, or its time is up. Reading on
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

/// What the store holds, for whoever reports on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stats {
    pub revision: Revision,
    pub keys: usize,
    pub watchers: usize,
    /// Events kept for watches that start in the past, and their size.
    pub ring_events: usize,
    pub ring_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct Page {
    pub items: Vec<KeyValue>,
    /// The revision the page was read at.
    pub revision: Revision,
    /// Keys under the prefix after the last one returned.
    pub remaining: u64,
}

/// Takes a transaction to the server that leads the log and returns what
/// became of it there.
pub type Forward = Arc<
    dyn Fn(Vec<Op>) -> Pin<Box<dyn Future<Output = Result<Revision, TxnError>> + Send>>
        + Send
        + Sync,
>;

/// Returns once this store holds every write acknowledged anywhere before
/// the call, or says why it cannot know.
pub type Barrier =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<(), TxnError>> + Send>> + Send + Sync>;

pub(crate) struct Shared {
    forward: OnceLock<Forward>,
    barrier: OnceLock<Barrier>,
    pub state: RwLock<State>,
    pub limits: Limits,
    pub commit_queue: usize,
    max_txn_bytes: usize,
    pub max_batch_bytes: usize,
    pub log: Option<LogSink>,
    /// Log position the backend is known to hold durably.
    pub position: Mutex<Position>,
    /// Whether the backend refused the last thing asked of it.
    pub backend_failing: AtomicBool,
    /// Keys whose value on disk [`Sealer::needs_reseal`].
    stale: Mutex<BTreeSet<Bytes>>,
    pub volatile: Vec<Volatile>,
    sealed_prefixes: Vec<Bytes>,
    watch_queue: usize,
    max_watchers: usize,
}

impl Shared {
    pub fn is_volatile(&self, key: &[u8]) -> bool {
        self.volatile_class(key).is_some()
    }

    /// What holds for the volatile `key` or group of keys.
    pub fn volatile_class(&self, key: &[u8]) -> Option<&Volatile> {
        self.volatile
            .iter()
            .find(|class| key.starts_with(&class.prefix))
    }

    /// Whether `key` is under a sealed prefix.
    pub fn is_sealed(&self, key: &[u8]) -> bool {
        self.sealed_prefixes.iter().any(|p| key.starts_with(p))
    }

    pub fn position(&self) -> MutexGuard<'_, Position> {
        self.position.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn stale(&self) -> MutexGuard<'_, BTreeSet<Bytes>> {
        self.stale.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What [`Store::failed`] resolves with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the store's writer thread panicked")]
pub struct StoreFailed;

/// Says, when the writer thread ends, whether it ended by a panic.
struct WriterEnd(watch::Sender<bool>);

impl Drop for WriterEnd {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.send_replace(true);
        }
    }
}

/// Handle to the store; clones share it. Reads are served from memory and
/// never wait for the disk.
#[derive(Clone)]
pub struct Store {
    shared: Arc<Shared>,
    queue: SyncSender<Msg>,
    failed: watch::Receiver<bool>,
}

impl Store {
    /// Loads all of `backend` into memory and starts the writer thread.
    /// Blocks for the duration of the load.
    pub fn open(mut backend: Box<dyn Backend>, config: Config) -> Result<Self, OpenError> {
        let mut shared = Shared {
            forward: OnceLock::new(),
            barrier: OnceLock::new(),
            state: RwLock::new(State::new(BTreeMap::new(), 0)),
            limits: Limits {
                ring_max_events: config.ring_max_events,
                ring_max_bytes: config.ring_max_bytes,
                max_snapshots: config.max_snapshots,
                snapshot_ttl: config.snapshot_ttl,
                watch_queue_bytes: config.watch_queue_bytes,
            },
            commit_queue: config.commit_queue.max(1),
            max_txn_bytes: config.max_txn_bytes,
            max_batch_bytes: config.max_batch_bytes,
            log: config.log,
            position: Mutex::default(),
            backend_failing: AtomicBool::new(false),
            stale: Mutex::default(),
            volatile: config.volatile,
            sealed_prefixes: config.sealed_prefixes,
            watch_queue: config.watch_queue.max(1),
            max_watchers: config.max_watchers,
        };

        let sealer = config.sealer;
        let mut index = BTreeMap::new();
        let mut stale = BTreeSet::new();
        let mut failed = None;
        let logged = shared.log.is_some();
        let mut usage = Usage::default();
        let mut deadlines = BTreeSet::new();
        let mut deadline_of = HashMap::new();
        let now = Instant::now();
        let ceiling = backend.load(&mut |record| {
            // Without a log, keys that became volatile since they were written are dropped.
            let volatile = shared.is_volatile(&record.key);
            if failed.is_some() || (volatile && !logged) {
                return;
            }
            let bytes = match sealer.as_deref().filter(|_| shared.is_sealed(&record.key)) {
                Some(sealer) => match sealer.open(&record.key, &record.value) {
                    Ok(plain) => {
                        if sealer.needs_reseal(&record.key, &record.value) {
                            stale.insert(record.key.clone());
                        }
                        plain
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
            if volatile {
                // Counted anew: later than the writer meant, never earlier.
                if let Some(ttl) = record.ttl {
                    deadlines.insert((now + ttl, record.key.clone()));
                    deadline_of.insert(record.key.clone(), now + ttl);
                }
            }
            let value = Value {
                bytes,
                create_revision: record.create_revision,
                mod_revision: record.mod_revision,
            };
            if volatile {
                usage.change(&record.key, None, Some(&value));
            }
            index.insert(record.key, value);
        })?;
        if let Some(error) = failed {
            return Err(error);
        }
        // Starting above every revision handed out before the restart makes
        // older revisions unwatchable, so clients relist instead of missing
        // changes that were never persisted.
        // A replica continues exactly where the backend stands: the log
        // brings back what the backend had not been given yet.
        let revision = if logged {
            ceiling
        } else {
            ceiling.saturating_add(1)
        };
        shared.state = RwLock::new(State::new(index, revision));
        let position = backend.position()?;
        shared.position = Mutex::new(position);
        shared.stale = Mutex::new(stale);

        let shared = Arc::new(shared);
        let (queue, receiver) = sync_channel(shared.commit_queue);
        let writer = Writer {
            shared: Arc::clone(&shared),
            backend,
            queue: receiver,
            ceiling,
            sealer,
            usage,
            deadlines,
            deadline_of,
            retry_at: Instant::now(),
            leading: (!logged).then_some(0),
            inflight: None,
            position,
        };
        let (failing, failed) = watch::channel(false);
        std::thread::Builder::new()
            .name("store-writer".into())
            .spawn(move || {
                let watched = WriterEnd(failing);
                writer.run();
                drop(watched);
            })
            .map_err(OpenError::Thread)?;
        Ok(Self {
            shared,
            queue,
            failed,
        })
    }

    /// Resolves when the thread that writes for this store ended other
    /// than by [`shutdown`](Self::shutdown) or because every handle was
    /// dropped: it panicked. Never resolves otherwise. Nothing is written
    /// any more then, and what the store holds in memory may be ahead of
    /// its disk; whoever owns the store ends the process, and the next
    /// start loads what is durable.
    pub async fn failed(&self) -> StoreFailed {
        let mut failed = self.failed.clone();
        let panicked = failed.wait_for(|failed| *failed).await.is_ok();
        if panicked {
            StoreFailed
        } else {
            std::future::pending().await
        }
    }

    /// Commits `ops` atomically at one new revision and returns it. A
    /// transaction that changes nothing returns the current revision. While
    /// the store follows a log, the transaction goes where [`Store::forward`]
    /// takes it.
    pub async fn commit(&self, ops: Vec<Op>) -> Result<Revision, TxnError> {
        let Some(forward) = self.shared.forward.get() else {
            return self.commit_here(ops).await;
        };
        match self.commit_here(ops.clone()).await {
            Err(TxnError::Following) => forward(ops).await,
            outcome => outcome,
        }
    }

    /// Sets where transactions go while this store follows a log; the first
    /// call decides.
    pub fn forward(&self, forward: Forward) {
        let _ = self.shared.forward.set(forward);
    }

    /// Sets how a store that follows a log learns that it is up to date;
    /// the first call decides.
    pub fn barrier(&self, barrier: Barrier) {
        let _ = self.shared.barrier.set(barrier);
    }

    /// Returns once a read of this store is linearizable: it reflects every
    /// write acknowledged before the call, on whichever server. A store
    /// that orders its own log always is; one that follows a log asks
    /// through [`Store::barrier`], and fails rather than answer from state
    /// it cannot vouch for.
    pub async fn linearize(&self) -> Result<(), TxnError> {
        match self.shared.barrier.get() {
            Some(barrier) => barrier().await,
            None => Ok(()),
        }
    }

    /// [`Store::commit`] on this store or not at all: answers
    /// [`TxnError::Following`] while it follows a log.
    pub async fn commit_here(&self, ops: Vec<Op>) -> Result<Revision, TxnError> {
        let size = ops.iter().map(Op::size).sum();
        let limit = self.shared.max_txn_bytes;
        if size > limit {
            return Err(TxnError::TooLarge { size, limit });
        }
        let (reply, result) = oneshot::channel();
        self.send(Msg::Txn { ops, reply })?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// Applies the batch at `position` of the log. A store without a log
    /// sink follows from the first call on: it takes no transactions of its
    /// own and leaves expiry to the batches it is given.
    pub async fn replay(&self, batch: LogBatch, position: Position) -> Result<(), TxnError> {
        let (reply, result) = oneshot::channel();
        self.control(Msg::Replay {
            batch,
            position,
            reply,
        })?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// Starts originating batches, under the leadership of that number, or
    /// stops. Lead only once everything the
    /// log agreed on before was replayed: transactions are evaluated against
    /// the state as it is.
    pub fn lead(&self, leading: Option<u64>) -> Result<(), TxnError> {
        self.control(Msg::Lead(leading))
    }

    /// Reports what became of the batch last handed to the log sink: `Ok`
    /// after it was replayed, [`TxnError::Following`] if it never will be,
    /// [`TxnError::Unknown`] if that cannot be told. The transactions in it
    /// are answered accordingly.
    pub fn settle(&self, outcome: Result<(), TxnError>) -> Result<(), TxnError> {
        self.control(Msg::Settle(outcome))
    }

    /// Makes everything replayed so far durable and returns its log position.
    pub async fn checkpoint(&self) -> Result<Position, TxnError> {
        let (reply, result) = oneshot::channel();
        self.control(Msg::Checkpoint(reply))?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// The log position the backend holds durably: replay continues after it.
    pub fn durable_position(&self) -> Position {
        *self.shared.position()
    }

    /// All state at the current revision, consistent with the log: the next
    /// batch applies on top of it.
    pub async fn dump(&self) -> Result<Dump, TxnError> {
        let (reply, result) = oneshot::channel();
        self.send(Msg::Dump(reply))?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// Replaces all state, in memory and durably in the backend, with `image`,
    /// which stands for the log up to `position`. Its revision must not be
    /// older than the current one. Open watches end, and the store follows
    /// the log the image came from, as after [`Store::replay`].
    ///
    /// Reads are served from the old state until all of the new one is
    /// durable, and stay so if it cannot be. Besides the old state this
    /// takes memory for the values that differ from it and for one entry.
    pub async fn install(
        &self,
        image: impl Into<Image>,
        position: Position,
    ) -> Result<(), TxnError> {
        let (reply, result) = oneshot::channel();
        self.control(Msg::Install {
            image: image.into(),
            position,
            reply,
        })?;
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

    /// Seals and opens with `sealer` from here on, provided that it opens every value the
    /// backend holds; otherwise nothing changes. Which values are stale is found out anew,
    /// also for the sealer in use, whose active key may be another by now. Returns how
    /// many are.
    pub async fn use_sealer(&self, sealer: Arc<dyn Sealer>) -> Result<usize, TxnError> {
        let (reply, result) = oneshot::channel();
        self.control(Msg::Sealer { sealer, reply })?;
        result.await.unwrap_or(Err(TxnError::Closed))
    }

    /// Whether the value on disk is one that writing it again would seal otherwise.
    #[must_use]
    pub fn is_stale(&self, key: &[u8]) -> bool {
        self.shared.stale().contains(key)
    }

    /// Commits what is queued, then stops the writer and releases the backend.
    pub async fn shutdown(&self) {
        let (done, stopped) = oneshot::channel();
        if self.queue.send(Msg::Shutdown(done)).is_ok() {
            let _ = stopped.await;
        }
    }

    /// For what the log's side sends: it waits for room rather than fail,
    /// because the log cannot be told to come back later.
    fn control(&self, msg: Msg) -> Result<(), TxnError> {
        self.queue.send(msg).map_err(|_| TxnError::Closed)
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

    /// Whether the backend refused the last write or sync: until one succeeds again,
    /// what this store is asked to change is not kept.
    pub fn backend_failing(&self) -> bool {
        self.shared.backend_failing.load(Ordering::Acquire)
    }

    pub fn stats(&self) -> Stats {
        let state = self.read();
        let (ring_events, ring_bytes) = state.ring_size();
        Stats {
            revision: state.revision,
            keys: state.index.len(),
            watchers: state.watchers.len(),
            ring_events,
            ring_bytes,
        }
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

    /// Number of watches that see a change of `key`.
    pub fn watchers_of(&self, key: &[u8]) -> usize {
        let state = self.read();
        let sees = |w: &&Watcher| !w.queue.is_closed() && key.starts_with(&w.prefix);
        state.watchers.iter().filter(sees).count()
    }

    /// Watches keys under `prefix` for every change after `revision`.
    pub fn watch(&self, prefix: Bytes, revision: Revision) -> Result<Watch, WatchError> {
        self.open_watch(prefix, revision, true)
    }

    /// As [`Store::watch`], outside [`Config::max_watchers`]: for the server's own indexes,
    /// each of which has a fixed number of watches, so that no client can take their places.
    pub fn watch_reserved(&self, prefix: Bytes, revision: Revision) -> Result<Watch, WatchError> {
        self.open_watch(prefix, revision, false)
    }

    fn open_watch(
        &self,
        prefix: Bytes,
        revision: Revision,
        counted: bool,
    ) -> Result<Watch, WatchError> {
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
        let taken = state.watchers.iter().filter(|w| w.counted).count();
        if counted && taken >= self.shared.max_watchers {
            return Err(WatchError::TooManyWatchers);
        }
        let replay = state.replay(&prefix, revision).into_iter();
        let (queue, live) = mpsc::channel(self.shared.watch_queue);
        let lagged = Arc::new(AtomicBool::new(false));
        let pending = Arc::new(AtomicUsize::new(0));
        if !state.closed {
            state.watchers.push(Watcher {
                prefix,
                counted,
                queue,
                lagged: Arc::clone(&lagged),
                pending: Arc::clone(&pending),
            });
        }
        Ok(Watch {
            replay,
            live,
            lagged,
            pending,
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
