use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::oneshot;

use crate::backend::{Backend, BackendError, Batch, Record};
use crate::log::{Change, Dump, DumpEntry, Image, ImageError, LogBatch, Position};
use crate::seal::{SealError, Sealer};
use crate::state::State;
use crate::store::{OpenError, Shared};
use crate::volatile::{Limit, Usage, group, size};
use crate::{Event, Revision, Value};

/// The ceiling is persisted this far ahead of the revision that crosses it, so
/// volatile writes cost one backend commit per this many revisions.
const CEILING_STEP: Revision = 4096;

/// Pause before expiring keys again after the backend failed.
const BACKEND_RETRY: Duration = Duration::from_secs(1);

/// The most that keys deleted because their time is up, and those that give way, each add to
/// a batch, which is one entry of the log. What is left goes with the next batch.
const MAX_EXPIRED: usize = 512 << 10;
const MAX_GIVING_WAY: usize = 1 << 20;

/// What the delete of a key takes in a batch besides the key.
const DELETE_FRAME: usize = 32;

/// Stale envelopes rewritten per backend commit.
const RESEAL_CHUNK: usize = 256;

/// Condition on the key's state for an operation to apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    Any,
    Absent,
    ModRevision(Revision),
}

/// `revision_at` makes the store insert the decimal revision of the commit
/// into the value at that byte offset, so a value can carry its own revision.
#[derive(Clone, Debug)]
pub enum Op {
    /// `ttl` deletes the key that long after the commit unless it is written
    /// again first; only keys of the volatile class can have one.
    Put {
        key: Bytes,
        value: Bytes,
        revision_at: Option<usize>,
        expect: Expect,
        ttl: Option<Duration>,
    },
    /// Deleting an absent key with [`Expect::Any`] succeeds and changes nothing.
    /// `last` is a final value that is not stored but travels with the event.
    Delete {
        key: Bytes,
        last: Option<Bytes>,
        revision_at: Option<usize>,
        expect: Expect,
    },
}

impl Op {
    /// The bytes the operation adds to a batch.
    pub(crate) fn size(&self) -> usize {
        match self {
            Self::Put { key, value, .. } => key.len() + value.len(),
            Self::Delete { key, last, .. } => key.len() + last.as_ref().map_or(0, Bytes::len),
        }
    }

    fn key(&self) -> &Bytes {
        match self {
            Self::Put { key, .. } | Self::Delete { key, .. } => key,
        }
    }
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum TxnError {
    /// Operation `op` found its key in another state than it expected.
    #[error("conflict on operation {op}")]
    Conflict {
        op: usize,
        key: Bytes,
        current: Option<Value>,
        revision: Revision,
    },
    #[error("empty key")]
    EmptyKey,
    #[error("key appears twice in one transaction")]
    DuplicateKey,
    #[error("revision offset is beyond the end of the value")]
    RevisionOffset,
    #[error("time to live on a durable key")]
    TtlOnDurable,
    /// The key's group would outgrow its [`Limit::Group`].
    #[error("the volatile keys of the group are at their size limit")]
    GroupFull,
    #[error("commit queue is full")]
    Overloaded,
    /// No write can follow the last revision a `u64` holds; nothing was changed.
    #[error("the store has used every revision there is")]
    RevisionsExhausted,
    /// The keys and values of the transaction together exceed
    /// [`Config::max_txn_bytes`](crate::Config::max_txn_bytes). Trying
    /// again changes nothing.
    #[error("transaction of {size} bytes exceeds the limit of {limit}")]
    TooLarge { size: usize, limit: usize },
    #[error("store is closed")]
    Closed,
    /// The store applies a log that another server orders and does not take
    /// transactions now. Nothing of the transaction happened.
    #[error("store follows a log")]
    Following,
    /// The log did not say what became of the transaction's batch; it may or
    /// may not take effect.
    #[error("outcome unknown")]
    Unknown,
    /// A replayed batch or installed dump does not continue from the current revision.
    #[error("log does not continue from revision {current}")]
    OutOfOrder { current: Revision },
    /// The image to install is not one this store can hold: it could not be
    /// read to its end, or a value in it not opened. Nothing was changed.
    #[error("image of the state: {0}")]
    Image(Arc<ImageError>),
    /// Whoever holds the key of a value in the replayed batch or the image cannot be
    /// reached. Nothing was changed, and the same batch or image may be tried again.
    #[error("{0}")]
    KeyAway(Arc<OpenError>),
    /// The backend failed; nothing of the transaction is visible.
    #[error("backend: {0}")]
    Backend(Arc<BackendError>),
}

/// `bytes` with the decimal `revision` inserted at `at`, which is within bounds.
fn splice(bytes: &Bytes, at: Option<usize>, revision: Revision) -> Bytes {
    let Some(at) = at else { return bytes.clone() };
    let digits = revision.to_string();
    let mut spliced = Vec::with_capacity(bytes.len() + digits.len());
    spliced.extend_from_slice(&bytes[..at]);
    spliced.extend_from_slice(digits.as_bytes());
    spliced.extend_from_slice(&bytes[at..]);
    spliced.into()
}

pub(crate) type Reply<T> = oneshot::Sender<Result<T, TxnError>>;

pub(crate) enum Msg {
    Txn {
        ops: Vec<Op>,
        reply: Reply<Revision>,
    },
    Replay {
        batch: LogBatch,
        position: Position,
        reply: Reply<()>,
    },
    Lead(Option<u64>),
    Settle(Result<(), TxnError>),
    Checkpoint(Reply<Position>),
    Dump(Reply<Dump>),
    Install {
        image: Image,
        position: Position,
        reply: Reply<()>,
    },
    Reseal {
        prefix: Bytes,
        reply: Reply<usize>,
    },
    Sealer {
        sealer: Arc<dyn Sealer>,
        reply: Reply<usize>,
    },
    Shutdown(oneshot::Sender<()>),
}

/// The write path has two halves. `evaluate` checks transactions against
/// current state and turns them into one [`LogBatch`]; it alone reads the
/// clock and seals. `apply` makes a batch durable and visible and depends on
/// nothing but the batch and the state before it, so every store that applies
/// the same batches in the same order ends up identical.
pub(crate) struct Writer {
    pub shared: Arc<Shared>,
    pub backend: Box<dyn Backend>,
    pub queue: Receiver<Msg>,
    /// Highest revision that may be handed out before the ceiling must move.
    pub ceiling: Revision,
    pub sealer: Option<Arc<dyn Sealer>>,
    pub usage: Usage,
    /// When volatile keys with a time to live expire. Only a store that
    /// originates batches acts on them, by logging the deletes.
    pub deadlines: BTreeSet<(Instant, Bytes)>,
    pub deadline_of: HashMap<Bytes, Instant>,
    /// Expiry is not retried before this instant after the backend failed.
    pub retry_at: Instant,
    /// Whether this store originates batches. A store with a log sink does
    /// so only while told to lead; one without stops when it is given
    /// somebody else's batch or dump.
    pub leading: Option<u64>,
    /// The answers for the batch handed to the log sink and not yet settled.
    /// Nothing else is evaluated meanwhile: the next batch builds on it.
    pub inflight: Option<Vec<Answer>>,
    /// Log position of the last replayed batch or installed dump.
    pub position: Position,
}

type Answer = (Option<Reply<Revision>>, Result<Revision, TxnError>);

/// State as it will be once the batch under evaluation is applied.
struct Pending {
    view: HashMap<Bytes, Option<Value>>,
    revision: Revision,
    /// What each group of volatile keys that is changed takes then.
    sizes: HashMap<Bytes, usize>,
    changes: Vec<Change>,
}

type Txn = (Vec<Op>, Option<Reply<Revision>>);

/// Deletes `key` whatever its state.
fn drop_key(key: Bytes) -> Op {
    Op::Delete {
        key,
        last: None,
        revision_at: None,
        expect: Expect::Any,
    }
}

fn unopened(key: &Bytes, source: SealError) -> BackendError {
    BackendError::new(OpenError::Unseal {
        key: key.clone(),
        source,
    })
}

/// Why a batch with this value is not applied.
fn not_applied(key: &Bytes, source: SealError) -> TxnError {
    match source {
        SealError::Away(_) => TxnError::KeyAway(Arc::new(OpenError::Unseal {
            key: key.clone(),
            source,
        })),
        SealError::Failed(_) => TxnError::Backend(Arc::new(unopened(key, source))),
    }
}

impl Writer {
    fn sealer_for(&self, key: &[u8]) -> Option<&dyn Sealer> {
        self.sealer
            .as_deref()
            .filter(|_| self.shared.is_sealed(key))
    }

    fn open(&self, key: &Bytes, stored: &Bytes) -> Result<Bytes, TxnError> {
        match self.sealer_for(key) {
            Some(sealer) => sealer.open(key, stored).map_err(|e| not_applied(key, e)),
            None => Ok(stored.clone()),
        }
    }

    fn needs_reseal(&self, key: &[u8], stored: &[u8]) -> bool {
        self.sealer_for(key)
            .is_some_and(|sealer| sealer.needs_reseal(key, stored))
    }

    pub fn run(mut self) {
        let mut closing = None;
        // Transactions that wait for the batch in flight to settle.
        let mut txns: Vec<Txn> = Vec::new();
        loop {
            let originates = self.leading.is_some() && self.inflight.is_none();
            let first = match self.deadlines.first().filter(|_| originates) {
                // What waited for the batch in flight goes next, without waiting for more.
                _ if self.inflight.is_none() && !txns.is_empty() => self.queue.try_recv().ok(),
                Some((deadline, _)) => {
                    let wake = (*deadline).max(self.retry_at);
                    let wait = wake.saturating_duration_since(Instant::now());
                    match self.queue.recv_timeout(wait) {
                        Ok(msg) => Some(msg),
                        Err(RecvTimeoutError::Timeout) => None,
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
                None => match self.queue.recv() {
                    Ok(msg) => Some(msg),
                    Err(_) => break,
                },
            };

            // Group commit: everything that queued up while the previous batch
            // was being made durable, or agreed on, goes into this one.
            let mut other = None;
            let mut next = first;
            while let Some(msg) = next {
                match msg {
                    Msg::Txn { ops, reply } if txns.len() < self.shared.commit_queue => {
                        txns.push((ops, Some(reply)));
                    }
                    Msg::Txn { reply, .. } => {
                        let _ = reply.send(Err(TxnError::Overloaded));
                    }
                    msg => {
                        other = Some(msg);
                        break;
                    }
                }
                if self.inflight.is_none() && txns.len() >= self.shared.commit_queue {
                    break;
                }
                next = self.queue.try_recv().ok();
            }
            if self.inflight.is_none() {
                // One batch is one entry of the log, which has a size limit:
                // what does not fit waits for the next.
                let mut size = 0;
                let fits = txns.iter().position(|(ops, _)| {
                    size += ops.iter().map(Op::size).sum::<usize>();
                    size > self.shared.max_batch_bytes
                });
                let later = txns.split_off(fits.map_or(txns.len(), |at| at.max(1)));
                self.commit(std::mem::replace(&mut txns, later));
            }

            // A receiver that gave up waiting needs no reply.
            match other {
                Some(Msg::Replay {
                    batch,
                    position,
                    reply,
                }) => {
                    self.leading = self.leading.filter(|_| self.shared.log.is_some());
                    let _ = reply.send(self.apply(&batch, Some(position)));
                }
                Some(Msg::Lead(leading)) => self.leading = leading,
                Some(Msg::Settle(outcome)) => {
                    for (reply, result) in self.inflight.take().into_iter().flatten() {
                        if let Some(reply) = reply {
                            let _ = reply.send(
                                result.and_then(|revision| outcome.clone().map(|()| revision)),
                            );
                        }
                    }
                }
                Some(Msg::Checkpoint(reply)) => {
                    let synced = self.backend.sync();
                    self.shared
                        .backend_failing
                        .store(synced.is_err(), Ordering::Release);
                    let _ = reply.send(match synced {
                        Ok(()) => {
                            *self.shared.position() = self.position;
                            Ok(self.position)
                        }
                        Err(e) => Err(TxnError::Backend(Arc::new(e))),
                    });
                }
                Some(Msg::Dump(reply)) => {
                    let _ = reply.send(self.dump());
                }
                Some(Msg::Install {
                    image,
                    position,
                    reply,
                }) => {
                    self.leading = self.leading.filter(|_| self.shared.log.is_some());
                    let _ = reply.send(self.install(image, position));
                }
                Some(Msg::Reseal { prefix, reply }) => {
                    let _ = reply.send(self.reseal(&prefix));
                }
                Some(Msg::Sealer { sealer, reply }) => {
                    let _ = reply.send(self.use_sealer(sealer));
                }
                Some(Msg::Shutdown(done)) => {
                    closing = Some(done);
                    break;
                }
                Some(Msg::Txn { .. }) | None => {}
            }
        }

        let waiting = txns.into_iter().map(|(_, reply)| reply);
        let unsettled = self.inflight.take().into_iter().flatten();
        for reply in waiting.chain(unsettled.map(|(reply, _)| reply)).flatten() {
            let _ = reply.send(Err(TxnError::Closed));
        }
        let mut state = self
            .shared
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        state.watchers.clear();
        drop(state);
        drop(self.backend);
        if let Some(done) = closing {
            let _ = done.send(());
        }
    }

    /// Evaluates the transactions and what has expired into one batch, applies
    /// it and answers the callers.
    fn commit(&mut self, mut txns: Vec<Txn>) {
        let Some(leadership) = self.leading else {
            for (_, reply) in txns {
                if let Some(reply) = reply {
                    let _ = reply.send(Err(TxnError::Following));
                }
            }
            return;
        };
        let now = Instant::now();
        let mut added = 0;
        let expired: Vec<Op> = self
            .deadlines
            .iter()
            .take_while(|(deadline, key)| {
                added += key.len() + DELETE_FRAME;
                *deadline <= now && added <= MAX_EXPIRED
            })
            .map(|(_, key)| drop_key(key.clone()))
            .collect();
        if !expired.is_empty() {
            txns.insert(0, (expired, None));
        }
        if txns.is_empty() {
            return;
        }

        let (batch, mut results) = self.evaluate(txns);
        if let Some(log) = self
            .shared
            .log
            .as_ref()
            .filter(|_| !batch.changes.is_empty())
        {
            // The batch takes effect when the log hands it back.
            log(leadership, &batch);
            self.inflight = Some(results);
            return;
        }
        if !batch.changes.is_empty() {
            match self.apply(&batch, None) {
                Ok(()) => {}
                Err(error) => {
                    self.retry_at = now + BACKEND_RETRY;
                    for (_, result) in &mut results {
                        *result = Err(error.clone());
                    }
                }
            }
        }
        for (reply, result) in results {
            if let Some(reply) = reply {
                // A caller that stopped waiting still had its transaction committed.
                let _ = reply.send(result);
            }
        }
    }

    /// First half of the write path: transactions in, one batch and the
    /// answer for each transaction out. Answers hold once the batch is applied.
    fn evaluate(&self, txns: Vec<Txn>) -> (LogBatch, Vec<Answer>) {
        let state = self
            .shared
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let mut pending = Pending {
            view: HashMap::new(),
            revision: state.revision,
            sizes: HashMap::new(),
            changes: Vec::new(),
        };
        let results = txns
            .into_iter()
            .map(|(ops, reply)| {
                let result = self
                    .stage(&state, &mut pending, &ops)
                    .map(|()| pending.revision);
                (reply, result)
            })
            .collect();
        let giving_way = self.giving_way(&state, &pending);
        if !giving_way.is_empty() {
            // Fails only after the last revision there is, when nothing is written any more.
            let _ = self.stage(&state, &mut pending, &giving_way);
        }
        (
            LogBatch {
                changes: pending.changes,
            },
            results,
        )
    }

    /// The deletes that bring what is volatile back within each [`Limit::Shared`] that
    /// `pending` outgrows. They follow from the state and `pending` alone.
    fn giving_way(&self, state: &State, pending: &Pending) -> Vec<Op> {
        let mut ops = Vec::new();
        let mut added = 0;
        for class in &self.shared.volatile {
            let Limit::Shared(max) = class.limit else {
                continue;
            };
            let ours = |group: &Bytes| {
                let found = self.shared.volatile_class(group);
                found.is_some_and(|found| found.prefix == class.prefix)
            };
            if !pending.sizes.keys().any(ours) {
                continue;
            }
            let mut sizes: HashMap<&Bytes, usize> = self.usage.groups(&class.prefix).collect();
            sizes.extend(pending.sizes.iter().map(|(group, bytes)| (group, *bytes)));
            sizes.retain(|group, _| ours(group));
            let mut total: usize = sizes.values().sum();
            if total <= max {
                continue;
            }
            let mut by_size: BTreeSet<(usize, &Bytes)> = sizes
                .into_iter()
                .map(|(group, bytes)| (bytes, group))
                .collect();
            let mut oldest = HashMap::new();
            while total > max && added < MAX_GIVING_WAY {
                let Some((bytes, group)) = by_size.pop_last() else {
                    break;
                };
                let keys = oldest
                    .entry(group)
                    .or_insert_with(|| self.oldest_first(state, pending, group));
                if let Some((key, size)) = keys.next() {
                    total -= size;
                    by_size.insert((bytes - size, group));
                    added += key.len() + DELETE_FRAME;
                    ops.push(drop_key(key));
                }
            }
        }
        ops
    }

    /// The keys of a group of volatile keys as they are after `pending`, with their sizes,
    /// those written longest ago first.
    fn oldest_first<'a>(
        &'a self,
        state: &'a State,
        pending: &'a Pending,
        of: &'a Bytes,
    ) -> impl Iterator<Item = (Bytes, usize)> + 'a {
        let settled = self.usage.oldest_first(of);
        let settled = settled
            .filter(move |key| !pending.view.contains_key(*key))
            .map(move |key| (key.clone(), size(key, state.index.get(key))));
        let mut written: Vec<(Revision, Bytes, usize)> = pending
            .view
            .iter()
            .filter(|(key, _)| group(key) == *of)
            .filter_map(|(key, value)| {
                let value = value.as_ref()?;
                Some((value.mod_revision, key.clone(), size(key, Some(value))))
            })
            .collect();
        written.sort_unstable();
        settled.chain(written.into_iter().map(|(_, key, size)| (key, size)))
    }

    /// Evaluates one transaction on top of `pending`. Either all of it is
    /// added and takes the next revision, or none of it.
    fn stage(&self, state: &State, pending: &mut Pending, ops: &[Op]) -> Result<(), TxnError> {
        let mut keys = HashSet::with_capacity(ops.len());
        for op in ops {
            if op.key().is_empty() {
                return Err(TxnError::EmptyKey);
            }
            if !keys.insert(op.key()) {
                return Err(TxnError::DuplicateKey);
            }
            let (spliced, revision_at) = match op {
                Op::Put {
                    value, revision_at, ..
                } => (Some(value), revision_at),
                Op::Delete {
                    last, revision_at, ..
                } => (last.as_ref(), revision_at),
            };
            if revision_at.is_some_and(|at| spliced.is_none_or(|bytes| at > bytes.len())) {
                return Err(TxnError::RevisionOffset);
            }
            if matches!(op, Op::Put { key, ttl: Some(_), .. } if !self.shared.is_volatile(key)) {
                return Err(TxnError::TtlOnDurable);
            }
        }

        let revision = pending
            .revision
            .checked_add(1)
            .ok_or(TxnError::RevisionsExhausted)?;
        let mut staged = Vec::with_capacity(ops.len());
        let mut sizes: HashMap<Bytes, usize> = HashMap::new();
        for (index, op) in ops.iter().enumerate() {
            let key = op.key();
            let previous = match pending.view.get(key) {
                Some(staged) => staged.clone(),
                None => state.index.get(key).cloned(),
            };
            let (Op::Put { expect, .. } | Op::Delete { expect, .. }) = op;
            let met = match expect {
                Expect::Any => true,
                Expect::Absent => previous.is_none(),
                Expect::ModRevision(n) => previous.as_ref().is_some_and(|v| v.mod_revision == *n),
            };
            if !met {
                return Err(TxnError::Conflict {
                    op: index,
                    key: key.clone(),
                    current: previous,
                    revision: pending.revision,
                });
            }
            let (current, last, ttl) = match op {
                Op::Put {
                    value,
                    revision_at,
                    ttl,
                    ..
                } => {
                    let value = Value {
                        bytes: splice(value, *revision_at, revision),
                        create_revision: previous.as_ref().map_or(revision, |v| v.create_revision),
                        mod_revision: revision,
                    };
                    (Some(value), None, *ttl)
                }
                Op::Delete { .. } if previous.is_none() => continue,
                Op::Delete {
                    last, revision_at, ..
                } => (
                    None,
                    last.as_ref()
                        .map(|last| splice(last, *revision_at, revision)),
                    None,
                ),
            };
            if self.shared.is_volatile(key) {
                let group = group(key);
                let before = match sizes.get(&group) {
                    Some(bytes) => *bytes,
                    None => self.group_bytes(pending, &group),
                };
                let after = before - size(key, previous.as_ref()) + size(key, current.as_ref());
                sizes.insert(group, after);
            }
            let stored = |bytes: &Bytes| match self.sealer_for(key) {
                Some(sealer) => sealer.seal(key, bytes),
                None => Ok(bytes.clone()),
            };
            let seal_failed = |e| TxnError::Backend(Arc::new(BackendError::new(e)));
            let change = Change {
                revision,
                key: key.clone(),
                value: current
                    .as_ref()
                    .map(|v| stored(&v.bytes))
                    .transpose()
                    .map_err(seal_failed)?,
                last: last.as_ref().map(stored).transpose().map_err(seal_failed)?,
                ttl,
            };
            staged.push((change, current));
        }

        if staged.is_empty() {
            return Ok(());
        }
        for (group, bytes) in &sizes {
            let class = self.shared.volatile_class(group);
            if let Some(Limit::Group(max)) = class.map(|class| class.limit)
                && *bytes > max
                && *bytes > self.group_bytes(pending, group)
            {
                return Err(TxnError::GroupFull);
            }
        }
        for (change, current) in staged {
            pending.view.insert(change.key.clone(), current);
            pending.changes.push(change);
        }
        pending.sizes.extend(sizes);
        pending.revision = revision;
        Ok(())
    }

    fn group_bytes(&self, pending: &Pending, group: &Bytes) -> usize {
        let changed = pending.sizes.get(group).copied();
        changed.unwrap_or_else(|| self.usage.bytes(group))
    }

    /// Second half of the write path: makes `batch` durable, then visible.
    /// Deterministic in the batch and the state before it.
    ///
    /// A store with a log sink keeps every key, the exact revision and the
    /// log position in the backend without waiting for the disk: the log is
    /// what is durable, and after a crash the backend holds the state of some
    /// earlier position from which the log is replayed.
    fn apply(&mut self, batch: &LogBatch, position: Option<Position>) -> Result<(), TxnError> {
        let shared = Arc::clone(&self.shared);
        let logged = shared.log.is_some();
        let state = shared.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut revision = state.revision;
        let mut view: HashMap<&Bytes, Option<Value>> = HashMap::new();
        let mut durable: HashMap<&Bytes, Option<Record>> = HashMap::new();
        let mut events = Vec::with_capacity(batch.changes.len());
        for (index, change) in batch.changes.iter().enumerate() {
            // A transaction's changes share a revision; the next transaction takes the next one.
            let next = revision.checked_add(1);
            let continues = if index == 0 {
                Some(change.revision) == next
            } else {
                change.revision == revision || Some(change.revision) == next
            };
            if !continues {
                return Err(TxnError::OutOfOrder {
                    current: state.revision,
                });
            }
            revision = change.revision;

            let key = &change.key;
            let opened = |stored: &Bytes| self.open(key, stored);
            let previous = match view.get(key) {
                Some(earlier) => earlier.clone(),
                None => state.index.get(key).cloned(),
            };
            let current = match &change.value {
                Some(stored) => Some(Value {
                    bytes: opened(stored)?,
                    create_revision: previous.as_ref().map_or(revision, |v| v.create_revision),
                    mod_revision: revision,
                }),
                None => None,
            };
            if logged || !shared.is_volatile(key) {
                let record = current
                    .as_ref()
                    .zip(change.value.as_ref())
                    .map(|(value, stored)| Record {
                        key: key.clone(),
                        value: stored.clone(),
                        create_revision: value.create_revision,
                        mod_revision: revision,
                        ttl: change.ttl,
                    });
                durable.insert(key, record);
            }
            view.insert(key, current.clone());
            let last = change.last.as_ref().map(opened).transpose()?;
            events.push(Arc::new(Event {
                revision,
                key: key.clone(),
                current,
                previous,
                last,
            }));
        }
        drop(state);
        if events.is_empty() {
            return Ok(());
        }

        let mut persist = Batch {
            position,
            relaxed: logged,
            ..Batch::default()
        };
        for (key, record) in durable {
            match record {
                Some(record) => persist.puts.push(record),
                None => persist.deletes.push(key.clone()),
            }
        }
        if logged {
            persist.ceiling = Some(revision);
        } else if revision > self.ceiling {
            persist.ceiling = Some(revision.saturating_add(CEILING_STEP));
        }
        if logged
            || !persist.puts.is_empty()
            || !persist.deletes.is_empty()
            || persist.ceiling.is_some()
        {
            self.persist(&persist)?;
        }
        if let Some(ceiling) = persist.ceiling {
            self.ceiling = ceiling;
        }
        if let Some(position) = position {
            self.position = position;
        }

        let now = Instant::now();
        for (event, change) in events.iter().zip(&batch.changes) {
            let volatile = shared.is_volatile(&event.key);
            // Whoever sealed the value may have another active key than this store.
            let stale = (logged || !volatile)
                && change
                    .value
                    .as_ref()
                    .is_some_and(|stored| self.needs_reseal(&event.key, stored));
            if stale {
                shared.stale().insert(event.key.clone());
            } else {
                shared.stale().remove(&event.key);
            }
            if volatile {
                let (previous, current) = (event.previous.as_ref(), event.current.as_ref());
                self.usage.change(&event.key, previous, current);
                self.set_deadline(&event.key, change.ttl.map(|ttl| now + ttl));
            }
        }
        let mut state = shared.state.write().unwrap_or_else(PoisonError::into_inner);
        state.publish(&events, revision, &shared.limits);
        Ok(())
    }

    fn set_deadline(&mut self, key: &Bytes, deadline: Option<Instant>) {
        if let Some(old) = self.deadline_of.remove(key) {
            self.deadlines.remove(&(old, key.clone()));
        }
        if let Some(deadline) = deadline {
            self.deadline_of.insert(key.clone(), deadline);
            self.deadlines.insert((deadline, key.clone()));
        }
    }

    fn record(&self, key: &Bytes, value: &Value) -> Result<Record, BackendError> {
        let bytes = match self.sealer_for(key) {
            Some(sealer) => sealer.seal(key, &value.bytes).map_err(BackendError::new)?,
            None => value.bytes.clone(),
        };
        Ok(Record {
            key: key.clone(),
            value: bytes,
            create_revision: value.create_revision,
            mod_revision: value.mod_revision,
            ttl: None,
        })
    }

    /// Everything a store needs to continue from the current revision. Stale envelopes
    /// go out as they are, so that who installs the dump knows them for stale too.
    fn dump(&mut self) -> Result<Dump, TxnError> {
        let shared = Arc::clone(&self.shared);
        let mut kept = HashMap::new();
        let stale = shared.stale().clone();
        if !stale.is_empty() {
            let loaded = self.backend.load(&mut |record| {
                if stale.contains(&record.key) {
                    kept.insert(record.key, record.value);
                }
            });
            loaded.map_err(|e| TxnError::Backend(Arc::new(e)))?;
        }
        let state = shared.state.read().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let entries = state
            .index
            .iter()
            .map(|(key, value)| {
                Ok(DumpEntry {
                    key: key.clone(),
                    value: match kept.remove(key) {
                        Some(stored) => stored,
                        None => self.record(key, value)?.value,
                    },
                    create_revision: value.create_revision,
                    mod_revision: value.mod_revision,
                    ttl: self
                        .deadline_of
                        .get(key)
                        .map(|d| d.saturating_duration_since(now)),
                })
            })
            .collect::<Result<_, BackendError>>()
            .map_err(|e| TxnError::Backend(Arc::new(e)))?;
        Ok(Dump {
            revision: state.revision,
            entries,
        })
    }

    /// Hands a batch to the backend and notes whether it took it.
    fn persist(&mut self, batch: &Batch) -> Result<(), TxnError> {
        let applied = self.backend.apply(batch);
        self.shared
            .backend_failing
            .store(applied.is_err(), Ordering::Release);
        applied.map_err(|e| TxnError::Backend(Arc::new(e)))
    }

    /// Replaces all state with `image`. Watches end, because the events
    /// between the old state and the new were never seen here.
    fn install(&mut self, image: Image, position: Position) -> Result<(), TxnError> {
        let shared = Arc::clone(&self.shared);
        let logged = shared.log.is_some();
        let read = || shared.state.read().unwrap_or_else(PoisonError::into_inner);
        let Image {
            revision,
            mut entries,
        } = image;
        let current = read().revision;
        if revision < current {
            return Err(TxnError::OutOfOrder { current });
        }
        let ceiling = if logged {
            revision
        } else {
            revision.saturating_add(CEILING_STEP)
        };

        let mut index = BTreeMap::new();
        let mut stale = BTreeSet::new();
        let mut lives = Vec::new();
        let mut usage = Usage::default();
        let sealer = self.sealer.clone();
        let mut take = |entry: DumpEntry| -> Result<Option<Record>, ImageError> {
            let sealer = sealer.as_deref().filter(|_| shared.is_sealed(&entry.key));
            let bytes =
                match sealer {
                    Some(sealer) => sealer.open(&entry.key, &entry.value).map_err(|source| {
                        OpenError::Unseal {
                            key: entry.key.clone(),
                            source,
                        }
                    })?,
                    None => entry.value.clone(),
                };
            // What did not change is there already, and not kept twice.
            let known = read()
                .index
                .get_key_value(&entry.key)
                .filter(|(_, value)| value.bytes == bytes)
                .map(|(key, value)| (key.clone(), value.bytes.clone()));
            let (key, bytes) = known.unwrap_or_else(|| (entry.key.clone(), bytes));
            if sealer.is_some_and(|sealer| sealer.needs_reseal(&key, &entry.value)) {
                stale.insert(key.clone());
            }
            let volatile = shared.is_volatile(&key);
            if volatile {
                lives.extend(entry.ttl.map(|ttl| (key.clone(), ttl)));
            }
            let value = Value {
                bytes,
                create_revision: entry.create_revision,
                mod_revision: entry.mod_revision,
            };
            if volatile {
                usage.change(&key, None, Some(&value));
            }
            if index.insert(key, value).is_some() {
                return Err("a key appears twice".into());
            }
            Ok((logged || !volatile).then_some(Record {
                key: entry.key,
                value: entry.value,
                create_revision: entry.create_revision,
                mod_revision: entry.mod_revision,
                ttl: entry.ttl,
            }))
        };
        let mut refused = None;
        let replaced = self.backend.replace(ceiling, position, &mut || {
            for entry in entries.by_ref() {
                match entry.and_then(&mut take) {
                    Ok(None) => {}
                    Ok(record) => return Ok(record),
                    Err(error) => {
                        refused = Some(error);
                        return Err(BackendError::new("the image is not usable"));
                    }
                }
            }
            Ok(None)
        });
        if let Some(error) = refused {
            return Err(match error.downcast::<OpenError>() {
                Ok(unopened) if unopened.is_away() => TxnError::KeyAway(Arc::new(*unopened)),
                Ok(unopened) => {
                    let error: ImageError = unopened;
                    TxnError::Image(Arc::new(error))
                }
                Err(error) => TxnError::Image(Arc::new(error)),
            });
        }
        shared
            .backend_failing
            .store(replaced.is_err(), Ordering::Release);
        replaced.map_err(|e| TxnError::Backend(Arc::new(e)))?;
        self.ceiling = ceiling;
        self.position = position;
        *shared.position() = position;

        let now = Instant::now();
        *shared.stale() = stale;
        self.usage = usage;
        self.deadlines.clear();
        self.deadline_of.clear();
        for (key, ttl) in lives {
            self.set_deadline(&key, Some(now + ttl));
        }
        let mut state = shared.state.write().unwrap_or_else(PoisonError::into_inner);
        state.replace(index, revision);
        Ok(())
    }

    /// Rewrites stale envelopes under `prefix` with the active key. Revisions
    /// do not change and no events are emitted.
    fn reseal(&mut self, prefix: &[u8]) -> Result<usize, TxnError> {
        let shared = Arc::clone(&self.shared);
        let mut resealed = 0;
        loop {
            let keys: Vec<Bytes> = shared
                .stale()
                .range::<[u8], _>((Bound::Included(prefix), Bound::Unbounded))
                .take_while(|key| key.starts_with(prefix))
                .take(RESEAL_CHUNK)
                .cloned()
                .collect();
            if keys.is_empty() {
                return Ok(resealed);
            }
            let mut batch = Batch::default();
            {
                let state = shared.state.read().unwrap_or_else(PoisonError::into_inner);
                for key in &keys {
                    if let Some(value) = state.index.get(key) {
                        let record = self.record(key, value);
                        batch
                            .puts
                            .push(record.map_err(|e| TxnError::Backend(Arc::new(e)))?);
                    }
                }
            }
            self.persist(&batch)?;
            for key in &keys {
                shared.stale().remove(key);
            }
            resealed += keys.len();
        }
    }

    fn use_sealer(&mut self, sealer: Arc<dyn Sealer>) -> Result<usize, TxnError> {
        let shared = Arc::clone(&self.shared);
        let logged = shared.log.is_some();
        let mut stale = BTreeSet::new();
        let mut failed = None;
        let loaded = self.backend.load(&mut |record| {
            let dropped = !logged && shared.is_volatile(&record.key);
            if failed.is_some() || dropped || !shared.is_sealed(&record.key) {
                return;
            }
            match sealer.open(&record.key, &record.value) {
                Ok(_) => {
                    if sealer.needs_reseal(&record.key, &record.value) {
                        stale.insert(record.key);
                    }
                }
                Err(source) => failed = Some(unopened(&record.key, source)),
            }
        });
        if let Some(error) = loaded.err().or(failed) {
            return Err(TxnError::Backend(Arc::new(error)));
        }
        let count = stale.len();
        *shared.stale() = stale;
        self.sealer = Some(sealer);
        Ok(count)
    }
}
