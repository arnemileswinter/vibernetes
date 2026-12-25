use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::oneshot;

use crate::backend::{Backend, BackendError, Batch, Record};
use crate::log::{Change, Dump, DumpEntry, LogBatch};
use crate::state::State;
use crate::store::Shared;
use crate::{Event, Revision, Value};

/// The ceiling is persisted this far ahead of the revision that crosses it, so
/// volatile writes cost one backend commit per this many revisions.
const CEILING_STEP: Revision = 4096;

/// Pause before expiring keys again after the backend failed.
const BACKEND_RETRY: Duration = Duration::from_secs(1);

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
    #[error("volatile keys are at their size limit")]
    VolatileFull,
    #[error("commit queue is full")]
    Overloaded,
    #[error("store is closed")]
    Closed,
    /// The store applies a replicated log and does not take transactions.
    #[error("store follows a log")]
    Following,
    /// A replayed batch or installed dump does not continue from the current revision.
    #[error("log does not continue from revision {current}")]
    OutOfOrder { current: Revision },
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
        reply: Reply<()>,
    },
    Dump(Reply<Dump>),
    Install {
        dump: Dump,
        reply: Reply<()>,
    },
    Reseal {
        prefix: Bytes,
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
    /// Durable keys whose envelope on disk is not sealed with the active key.
    pub stale: BTreeSet<Bytes>,
    pub volatile_bytes: usize,
    /// When volatile keys with a time to live expire. Only a store that
    /// originates batches acts on them, by logging the deletes.
    pub deadlines: BTreeSet<(Instant, Bytes)>,
    pub deadline_of: HashMap<Bytes, Instant>,
    /// Expiry is not retried before this instant after the backend failed.
    pub retry_at: Instant,
    /// Set once a batch was replayed or a dump installed: the log is ordered elsewhere.
    pub following: bool,
}

/// State as it will be once the batch under evaluation is applied.
struct Pending {
    view: HashMap<Bytes, Option<Value>>,
    revision: Revision,
    volatile_bytes: usize,
    changes: Vec<Change>,
}

type Txn = (Vec<Op>, Option<Reply<Revision>>);

impl Writer {
    pub fn run(mut self) {
        let mut closing = None;
        loop {
            let first = match self.deadlines.first().filter(|_| !self.following) {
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
            // was being made durable goes into this one.
            let mut txns = Vec::new();
            let mut other = None;
            let mut next = first;
            while let Some(msg) = next {
                match msg {
                    Msg::Txn { ops, reply } => txns.push((ops, Some(reply))),
                    msg => {
                        other = Some(msg);
                        break;
                    }
                }
                if txns.len() >= self.shared.commit_queue {
                    break;
                }
                next = self.queue.try_recv().ok();
            }
            self.commit(txns);

            // A receiver that gave up waiting needs no reply.
            match other {
                Some(Msg::Replay { batch, reply }) => {
                    self.following = true;
                    let _ = reply.send(self.apply(&batch));
                }
                Some(Msg::Dump(reply)) => {
                    let _ = reply.send(Ok(self.dump()));
                }
                Some(Msg::Install { dump, reply }) => {
                    self.following = true;
                    let _ = reply.send(self.install(&dump));
                }
                Some(Msg::Reseal { prefix, reply }) => {
                    let _ = reply.send(self.reseal(&prefix));
                }
                Some(Msg::Shutdown(done)) => {
                    closing = Some(done);
                    break;
                }
                Some(Msg::Txn { .. }) | None => {}
            }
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
        if self.following {
            for (_, reply) in txns {
                if let Some(reply) = reply {
                    let _ = reply.send(Err(TxnError::Following));
                }
            }
            return;
        }
        let now = Instant::now();
        let expired: Vec<Op> = self
            .deadlines
            .iter()
            .take_while(|(deadline, _)| *deadline <= now)
            .map(|(_, key)| Op::Delete {
                key: key.clone(),
                last: None,
                revision_at: None,
                expect: Expect::Any,
            })
            .collect();
        if !expired.is_empty() {
            txns.insert(0, (expired, None));
        }
        if txns.is_empty() {
            return;
        }

        let (batch, mut results) = self.evaluate(txns);
        if !batch.changes.is_empty() {
            match self.apply(&batch) {
                Ok(()) => {
                    if let Some(log) = &self.shared.log {
                        log(&batch);
                    }
                }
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
    #[expect(clippy::type_complexity, reason = "one local use")]
    fn evaluate(
        &self,
        txns: Vec<Txn>,
    ) -> (
        LogBatch,
        Vec<(Option<Reply<Revision>>, Result<Revision, TxnError>)>,
    ) {
        let state = self
            .shared
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let mut pending = Pending {
            view: HashMap::new(),
            revision: state.revision,
            volatile_bytes: self.volatile_bytes,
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
        (
            LogBatch {
                changes: pending.changes,
            },
            results,
        )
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

        let revision = pending.revision + 1;
        let mut staged = Vec::with_capacity(ops.len());
        let mut volatile_bytes = pending.volatile_bytes;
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
                let size = |v: &Option<Value>| v.as_ref().map_or(0, |v| key.len() + v.bytes.len());
                volatile_bytes = volatile_bytes - size(&previous) + size(&current);
            }
            let stored = |bytes: &Bytes| match self.shared.sealer_for(key) {
                Some(sealer) => sealer.seal(key, bytes).map(Bytes::from),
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
        if volatile_bytes > self.shared.volatile_max_bytes
            && volatile_bytes > pending.volatile_bytes
        {
            return Err(TxnError::VolatileFull);
        }
        for (change, current) in staged {
            pending.view.insert(change.key.clone(), current);
            pending.changes.push(change);
        }
        pending.volatile_bytes = volatile_bytes;
        pending.revision = revision;
        Ok(())
    }

    /// Second half of the write path: makes `batch` durable, then visible.
    /// Deterministic in the batch and the state before it.
    fn apply(&mut self, batch: &LogBatch) -> Result<(), TxnError> {
        let shared = Arc::clone(&self.shared);
        let state = shared.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut revision = state.revision;
        let mut view: HashMap<&Bytes, Option<Value>> = HashMap::new();
        let mut durable: HashMap<&Bytes, Option<Record>> = HashMap::new();
        let mut events = Vec::with_capacity(batch.changes.len());
        for (index, change) in batch.changes.iter().enumerate() {
            // A transaction's changes share a revision; the next transaction takes the next one.
            let continues = if index == 0 {
                change.revision == revision + 1
            } else {
                change.revision == revision || change.revision == revision + 1
            };
            if !continues {
                return Err(TxnError::OutOfOrder {
                    current: state.revision,
                });
            }
            revision = change.revision;

            let key = &change.key;
            let opened = |bytes: &Bytes| match shared.sealer_for(key) {
                Some(sealer) => sealer.open(key, bytes).map(Bytes::from),
                None => Ok(bytes.clone()),
            };
            let open_failed = |e| TxnError::Backend(Arc::new(BackendError::new(e)));
            let previous = match view.get(key) {
                Some(earlier) => earlier.clone(),
                None => state.index.get(key).cloned(),
            };
            let current = match &change.value {
                Some(stored) => Some(Value {
                    bytes: opened(stored).map_err(open_failed)?,
                    create_revision: previous.as_ref().map_or(revision, |v| v.create_revision),
                    mod_revision: revision,
                }),
                None => None,
            };
            if !shared.is_volatile(key) {
                let record = current
                    .as_ref()
                    .zip(change.value.as_ref())
                    .map(|(value, stored)| Record {
                        key: key.clone(),
                        value: stored.clone(),
                        create_revision: value.create_revision,
                        mod_revision: revision,
                    });
                durable.insert(key, record);
            }
            view.insert(key, current.clone());
            let last = change
                .last
                .as_ref()
                .map(opened)
                .transpose()
                .map_err(open_failed)?;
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

        let mut persist = Batch::default();
        for (key, record) in durable {
            match record {
                Some(record) => persist.puts.push(record),
                None => persist.deletes.push(key.clone()),
            }
        }
        if revision > self.ceiling {
            persist.ceiling = Some(revision + CEILING_STEP);
        }
        if !persist.puts.is_empty() || !persist.deletes.is_empty() || persist.ceiling.is_some() {
            self.backend
                .apply(&persist)
                .map_err(|e| TxnError::Backend(Arc::new(e)))?;
        }
        if let Some(ceiling) = persist.ceiling {
            self.ceiling = ceiling;
        }

        let now = Instant::now();
        for (event, change) in events.iter().zip(&batch.changes) {
            self.stale.remove(&event.key);
            if shared.is_volatile(&event.key) {
                let size =
                    |v: &Option<Value>| v.as_ref().map_or(0, |v| event.key.len() + v.bytes.len());
                self.volatile_bytes =
                    self.volatile_bytes - size(&event.previous) + size(&event.current);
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
        let bytes = match self.shared.sealer_for(key) {
            Some(sealer) => sealer
                .seal(key, &value.bytes)
                .map_err(BackendError::new)?
                .into(),
            None => value.bytes.clone(),
        };
        Ok(Record {
            key: key.clone(),
            value: bytes,
            create_revision: value.create_revision,
            mod_revision: value.mod_revision,
        })
    }

    /// Everything a store needs to continue from the current revision.
    fn dump(&self) -> Dump {
        let state = self
            .shared
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let entries = state
            .index
            .iter()
            .map(|(key, value)| DumpEntry {
                key: key.clone(),
                value: value.clone(),
                ttl: self
                    .deadline_of
                    .get(key)
                    .map(|d| d.saturating_duration_since(now)),
            })
            .collect();
        Dump {
            revision: state.revision,
            entries,
        }
    }

    /// Replaces all state with `dump`. Watches end, because the events
    /// between the old state and the new were never seen here.
    fn install(&mut self, dump: &Dump) -> Result<(), TxnError> {
        let shared = Arc::clone(&self.shared);
        let backend_failed = |e| TxnError::Backend(Arc::new(e));
        let mut persist = Batch {
            ceiling: Some(dump.revision + CEILING_STEP),
            ..Batch::default()
        };
        let mut index = BTreeMap::new();
        for entry in &dump.entries {
            if !shared.is_volatile(&entry.key) {
                persist.puts.push(
                    self.record(&entry.key, &entry.value)
                        .map_err(backend_failed)?,
                );
            }
            index.insert(entry.key.clone(), entry.value.clone());
        }
        {
            let state = shared.state.read().unwrap_or_else(PoisonError::into_inner);
            if dump.revision < state.revision {
                return Err(TxnError::OutOfOrder {
                    current: state.revision,
                });
            }
            let gone = state
                .index
                .keys()
                .filter(|k| !shared.is_volatile(k) && !index.contains_key(*k));
            persist.deletes.extend(gone.cloned());
        }
        self.backend.apply(&persist).map_err(backend_failed)?;
        self.ceiling = dump.revision + CEILING_STEP;

        let now = Instant::now();
        self.stale.clear();
        self.deadlines.clear();
        self.deadline_of.clear();
        self.volatile_bytes = 0;
        for entry in &dump.entries {
            if shared.is_volatile(&entry.key) {
                self.volatile_bytes += entry.key.len() + entry.value.bytes.len();
                self.set_deadline(&entry.key, entry.ttl.map(|ttl| now + ttl));
            }
        }
        let mut state = shared.state.write().unwrap_or_else(PoisonError::into_inner);
        state.replace(index, dump.revision);
        Ok(())
    }

    /// Rewrites stale envelopes under `prefix` with the active key. Revisions
    /// do not change and no events are emitted.
    fn reseal(&mut self, prefix: &[u8]) -> Result<usize, TxnError> {
        let shared = Arc::clone(&self.shared);
        let mut resealed = 0;
        loop {
            let keys: Vec<Bytes> = self
                .stale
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
            self.backend
                .apply(&batch)
                .map_err(|e| TxnError::Backend(Arc::new(e)))?;
            for key in &keys {
                self.stale.remove(key);
            }
            resealed += keys.len();
        }
    }
}
