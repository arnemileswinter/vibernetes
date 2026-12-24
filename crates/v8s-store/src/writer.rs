use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::oneshot;

use crate::backend::{Backend, BackendError, Batch, Record};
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
    Reseal {
        prefix: Bytes,
        reply: Reply<usize>,
    },
    Shutdown(oneshot::Sender<()>),
}

pub(crate) struct Writer {
    pub shared: Arc<Shared>,
    pub backend: Box<dyn Backend>,
    pub queue: Receiver<Msg>,
    /// Highest revision that may be handed out before the ceiling must move.
    pub ceiling: Revision,
    /// Durable keys whose envelope on disk is not sealed with the active key.
    pub stale: BTreeSet<Bytes>,
    pub volatile_bytes: usize,
    pub deadlines: BTreeSet<(Instant, Bytes)>,
    pub deadline_of: HashMap<Bytes, Instant>,
    /// Expiry is not retried before this instant after the backend failed.
    pub retry_at: Instant,
}

/// A transaction evaluated against the batch so far.
struct Staged {
    reply: Option<Reply<Revision>>,
    result: Result<Revision, TxnError>,
    /// Volatile keys it wrote, with their new deadline if any.
    deadlines: Vec<(Bytes, Option<Instant>)>,
}

/// The batch being built: state as it will be once every staged transaction is committed.
struct Pending {
    view: HashMap<Bytes, Option<Value>>,
    revision: Revision,
    volatile_bytes: usize,
    events: Vec<Arc<Event>>,
}

impl Writer {
    pub fn run(mut self) {
        let mut closing = None;
        loop {
            let first = match self.deadlines.first() {
                Some((deadline, _)) => {
                    let wake = (*deadline).max(self.retry_at);
                    match self
                        .queue
                        .recv_timeout(wake.saturating_duration_since(Instant::now()))
                    {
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

            match other {
                Some(Msg::Reseal { prefix, reply }) => {
                    // The receiver may have given up; nothing to do then.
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

    fn commit(&mut self, mut txns: Vec<(Vec<Op>, Option<Reply<Revision>>)>) {
        let now = Instant::now();
        let expired: Vec<Op> = self
            .deadlines
            .iter()
            .take_while(|(deadline, _)| *deadline <= now)
            .map(|(_, key)| Op::Delete {
                revision_at: None,
                last: None,
                key: key.clone(),
                expect: Expect::Any,
            })
            .collect();
        if !expired.is_empty() {
            txns.insert(0, (expired, None));
        }
        if txns.is_empty() {
            return;
        }

        let shared = Arc::clone(&self.shared);
        let state = shared.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut pending = Pending {
            view: HashMap::new(),
            revision: state.revision,
            volatile_bytes: self.volatile_bytes,
            events: Vec::new(),
        };
        let mut staged: Vec<Staged> = txns
            .into_iter()
            .map(|(ops, reply)| {
                let (result, deadlines) = match self.stage(&state, &mut pending, &ops, now) {
                    Ok(deadlines) => (Ok(pending.revision), deadlines),
                    Err(error) => (Err(error), Vec::new()),
                };
                Staged {
                    reply,
                    result,
                    deadlines,
                }
            })
            .collect();
        drop(state);

        let persisted = if pending.events.is_empty() {
            Ok(None)
        } else {
            self.persist(&pending)
        };
        match persisted {
            Ok(ceiling) => {
                if let Some(ceiling) = ceiling {
                    self.ceiling = ceiling;
                }
                self.volatile_bytes = pending.volatile_bytes;
                for (key, deadline) in staged.iter_mut().flat_map(|s| s.deadlines.drain(..)) {
                    if let Some(old) = self.deadline_of.remove(&key) {
                        self.deadlines.remove(&(old, key.clone()));
                    }
                    if let Some(deadline) = deadline {
                        self.deadline_of.insert(key.clone(), deadline);
                        self.deadlines.insert((deadline, key));
                    }
                }
                for event in &pending.events {
                    self.stale.remove(&event.key);
                }
                if !pending.events.is_empty() {
                    let mut state = shared.state.write().unwrap_or_else(PoisonError::into_inner);
                    state.publish(&pending.events, pending.revision, &shared.limits);
                }
            }
            Err(error) => {
                self.retry_at = now + BACKEND_RETRY;
                let error = TxnError::Backend(Arc::new(error));
                for txn in &mut staged {
                    txn.result = Err(error.clone());
                }
            }
        }
        for txn in staged {
            if let Some(reply) = txn.reply {
                // A caller that stopped waiting still had its transaction committed.
                let _ = reply.send(txn.result);
            }
        }
    }

    /// Evaluates one transaction on top of `pending`. Either all of it is
    /// added and takes the next revision, or none of it.
    fn stage(
        &self,
        state: &State,
        pending: &mut Pending,
        ops: &[Op],
        now: Instant,
    ) -> Result<Vec<(Bytes, Option<Instant>)>, TxnError> {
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
        let mut events = Vec::with_capacity(ops.len());
        let mut deadlines = Vec::new();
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
            let (current, last) = match op {
                Op::Put {
                    value, revision_at, ..
                } => {
                    let value = Value {
                        bytes: splice(value, *revision_at, revision),
                        create_revision: previous.as_ref().map_or(revision, |v| v.create_revision),
                        mod_revision: revision,
                    };
                    (Some(value), None)
                }
                Op::Delete { .. } if previous.is_none() => continue,
                Op::Delete {
                    last, revision_at, ..
                } => (
                    None,
                    last.as_ref()
                        .map(|last| splice(last, *revision_at, revision)),
                ),
            };
            if self.shared.is_volatile(key) {
                let size = |v: &Option<Value>| v.as_ref().map_or(0, |v| key.len() + v.bytes.len());
                volatile_bytes = volatile_bytes - size(&previous) + size(&current);
                let ttl = match op {
                    Op::Put { ttl, .. } => *ttl,
                    Op::Delete { .. } => None,
                };
                deadlines.push((key.clone(), ttl.map(|ttl| now + ttl)));
            }
            events.push(Arc::new(Event {
                revision,
                key: key.clone(),
                current,
                previous,
                last,
            }));
        }

        if events.is_empty() {
            return Ok(deadlines);
        }
        if volatile_bytes > self.shared.volatile_max_bytes
            && volatile_bytes > pending.volatile_bytes
        {
            return Err(TxnError::VolatileFull);
        }
        for event in &events {
            pending
                .view
                .insert(event.key.clone(), event.current.clone());
        }
        pending.events.append(&mut events);
        pending.volatile_bytes = volatile_bytes;
        pending.revision = revision;
        Ok(deadlines)
    }

    /// Makes the durable part of `pending` durable. Returns the new ceiling if it moved.
    fn persist(&mut self, pending: &Pending) -> Result<Option<Revision>, BackendError> {
        let mut batch = Batch::default();
        for (key, value) in &pending.view {
            if self.shared.is_volatile(key) {
                continue;
            }
            match value {
                Some(value) => batch.puts.push(self.record(key, value)?),
                None => batch.deletes.push(key.clone()),
            }
        }
        if pending.revision > self.ceiling {
            batch.ceiling = Some(pending.revision + CEILING_STEP);
        }
        if batch.puts.is_empty() && batch.deletes.is_empty() && batch.ceiling.is_none() {
            return Ok(None);
        }
        self.backend.apply(&batch)?;
        Ok(batch.ceiling)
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
