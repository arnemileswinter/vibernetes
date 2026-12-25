//! Makes a store one replica of the consensus log.
//!
//! The store hands every batch it originates to [`sink`]; [`drive`] proposes
//! it, and the store applies it when consensus hands it back through
//! [`Replica`], on the leader as on every other server. Only then are the
//! callers answered and the watchers told.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::sync::mpsc;
use v8s_consensus::{
    Index, MachineError, Node, ProposeError, SnapshotSink, SnapshotSource, StateMachine,
};
use v8s_store::{Change, Dump, DumpEntry, LogBatch, LogSink, Store, TxnError};

const BATCH: u8 = 1;
const NO_TTL: u64 = u64::MAX;

#[derive(Debug, thiserror::Error)]
#[error("replicated data is malformed")]
pub struct Malformed;

pub(crate) fn put_bytes(out: &mut BytesMut, bytes: &[u8]) {
    out.put_u32_le(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
    out.put_slice(bytes);
}

pub(crate) fn take_bytes(input: &mut Bytes) -> Result<Bytes, Malformed> {
    let len = take_u32(input)? as usize;
    if input.len() < len {
        return Err(Malformed);
    }
    Ok(input.split_to(len))
}

pub(crate) fn take_u32(input: &mut Bytes) -> Result<u32, Malformed> {
    input.try_get_u32_le().map_err(|_| Malformed)
}

pub(crate) fn take_u64(input: &mut Bytes) -> Result<u64, Malformed> {
    input.try_get_u64_le().map_err(|_| Malformed)
}

fn ttl_millis(ttl: Option<Duration>) -> u64 {
    ttl.map_or(NO_TTL, |ttl| {
        u64::try_from(ttl.as_millis()).unwrap_or(NO_TTL - 1)
    })
}

fn ttl_from(millis: u64) -> Option<Duration> {
    (millis != NO_TTL).then(|| Duration::from_millis(millis))
}

/// The command a batch travels as. Values are in their persisted form:
/// what is sealed in the store is sealed in the log.
pub fn encode_batch(batch: &LogBatch) -> Bytes {
    let mut out = BytesMut::new();
    out.put_u8(BATCH);
    out.put_u32_le(u32::try_from(batch.changes.len()).unwrap_or(u32::MAX));
    for change in &batch.changes {
        out.put_u64_le(change.revision);
        put_bytes(&mut out, &change.key);
        out.put_u8(u8::from(change.value.is_some()) | u8::from(change.last.is_some()) << 1);
        for bytes in change.value.iter().chain(&change.last) {
            put_bytes(&mut out, bytes);
        }
        out.put_u64_le(ttl_millis(change.ttl));
    }
    out.freeze()
}

pub fn decode_batch(mut input: Bytes) -> Result<LogBatch, Malformed> {
    if input.try_get_u8() != Ok(BATCH) {
        return Err(Malformed);
    }
    let count = take_u32(&mut input)?;
    let mut changes = Vec::new();
    for _ in 0..count {
        let revision = take_u64(&mut input)?;
        let key = take_bytes(&mut input)?;
        let flags = input.try_get_u8().map_err(|_| Malformed)?;
        let value = if flags & 1 != 0 {
            Some(take_bytes(&mut input)?)
        } else {
            None
        };
        let last = if flags & 2 != 0 {
            Some(take_bytes(&mut input)?)
        } else {
            None
        };
        let ttl = ttl_from(take_u64(&mut input)?);
        changes.push(Change {
            revision,
            key,
            value,
            last,
            ttl,
        });
    }
    if !input.is_empty() {
        return Err(Malformed);
    }
    Ok(LogBatch { changes })
}

/// A dump on its way out, one entry at a time: the state is not copied a
/// second time to send it.
pub struct Outgoing {
    revision: Option<u64>,
    entries: std::vec::IntoIter<DumpEntry>,
}

impl SnapshotSource for Outgoing {
    fn read(&mut self, max_bytes: usize) -> Result<Option<Bytes>, MachineError> {
        let mut out = BytesMut::new();
        if let Some(revision) = self.revision.take() {
            out.put_u64_le(revision);
        }
        while out.len() < max_bytes {
            let Some(entry) = self.entries.next() else {
                break;
            };
            let body = 28 + entry.key.len() + entry.value.len();
            out.put_u32_le(u32::try_from(body).unwrap_or(u32::MAX));
            put_bytes(&mut out, &entry.key);
            out.put_u64_le(entry.create_revision);
            out.put_u64_le(entry.mod_revision);
            out.put_u64_le(ttl_millis(entry.ttl));
            out.put_slice(&entry.value);
        }
        Ok((!out.is_empty()).then(|| out.freeze()))
    }
}

/// A dump on its way in. Chunks end anywhere, so what is not a whole entry
/// yet waits in `partial`.
#[derive(Default)]
pub struct Incoming {
    revision: Option<u64>,
    partial: BytesMut,
    entries: Vec<DumpEntry>,
}

impl SnapshotSink for Incoming {
    fn write(&mut self, chunk: Bytes) -> Result<(), MachineError> {
        self.partial.extend_from_slice(&chunk);
        if self.revision.is_none() && self.partial.len() >= 8 {
            self.revision = Some(self.partial.get_u64_le());
        }
        while self.revision.is_some() && self.partial.len() >= 4 {
            let body = u32::from_le_bytes([
                self.partial[0],
                self.partial[1],
                self.partial[2],
                self.partial[3],
            ]);
            if self.partial.len() < 4 + body as usize {
                break;
            }
            self.partial.advance(4);
            let mut entry = self.partial.split_to(body as usize).freeze();
            let key = take_bytes(&mut entry).map_err(MachineError::new)?;
            let mut number = || take_u64(&mut entry).map_err(MachineError::new);
            let (create_revision, mod_revision, ttl) = (number()?, number()?, ttl_from(number()?));
            self.entries.push(DumpEntry {
                key,
                value: entry,
                create_revision,
                mod_revision,
                ttl,
            });
        }
        Ok(())
    }
}

/// The store as consensus sees it.
pub struct Replica {
    store: Store,
    applied: Index,
    voided: Arc<AtomicU64>,
}

fn failed(error: TxnError) -> MachineError {
    MachineError::new(error)
}

impl StateMachine for Replica {
    type Source = Outgoing;
    type Sink = Incoming;

    async fn durable(&mut self) -> Result<Index, MachineError> {
        Ok(self.store.durable_position())
    }

    async fn apply(&mut self, index: Index, command: Option<Bytes>) -> Result<(), MachineError> {
        self.applied = index;
        let Some(command) = command else {
            return Ok(());
        };
        let batch = decode_batch(command).map_err(MachineError::new)?;
        match self.store.replay(batch, index).await {
            Ok(()) => Ok(()),
            // The same on every replica, since they hold the same state: the
            // batch is void everywhere, and its origin is told so.
            Err(TxnError::OutOfOrder { current }) => {
                tracing::error!(index, current, "batch does not continue the state; ignored");
                self.voided.store(index, Ordering::Release);
                Ok(())
            }
            Err(error) => Err(failed(error)),
        }
    }

    async fn sync(&mut self) -> Result<Index, MachineError> {
        self.store.checkpoint().await.map_err(failed)
    }

    async fn snapshot(&mut self) -> Result<(Index, Outgoing), MachineError> {
        let dump = self.store.dump().await.map_err(failed)?;
        let outgoing = Outgoing {
            revision: Some(dump.revision),
            entries: dump.entries.into_iter(),
        };
        Ok((self.applied, outgoing))
    }

    fn sink(&mut self) -> Result<Incoming, MachineError> {
        Ok(Incoming::default())
    }

    async fn install(&mut self, index: Index, image: Incoming) -> Result<(), MachineError> {
        let revision = image
            .revision
            .filter(|_| image.partial.is_empty())
            .ok_or_else(|| MachineError::new(Malformed))?;
        let dump = Dump {
            revision,
            entries: image.entries,
        };
        self.store.install(dump, index).await.map_err(failed)?;
        self.applied = index;
        Ok(())
    }
}

/// What the store's writer hands its batches to.
pub struct Proposals(mpsc::Receiver<LogBatch>);

/// The log sink for [`v8s_store::Config::log`], and the other end for [`drive`].
pub fn sink() -> (LogSink, Proposals) {
    // The store keeps one batch in flight, so one place is enough.
    let (batches, proposals) = mpsc::channel(1);
    let sink: LogSink = Arc::new(move |batch| {
        if batches.try_send(batch.clone()).is_err() {
            tracing::error!("a batch was originated while another is in flight");
        }
    });
    (sink, Proposals(proposals))
}

/// Opened with the sink from [`sink`] in its configuration, `store` becomes
/// the state machine to start the node with, and the handle [`drive`] needs.
pub fn replica(store: Store) -> (Replica, Driver) {
    let voided = Arc::new(AtomicU64::new(0));
    let applied = store.durable_position();
    (
        Replica {
            store: store.clone(),
            applied,
            voided: voided.clone(),
        },
        Driver { store, voided },
    )
}

pub struct Driver {
    store: Store,
    voided: Arc<AtomicU64>,
}

/// Runs for as long as the node does: tells the store when it leads,
/// proposes its batches and reports what became of each.
pub async fn drive(driver: Driver, node: Node, mut proposals: Proposals) {
    let Driver { store, voided } = driver;
    let mut leadership = node.leadership();
    let mut leading = false;
    loop {
        let now = leadership.borrow_and_update().is_leader;
        if now != leading {
            leading = now;
            // Leading starts only after everything agreed on before was applied.
            if store.lead(leading).is_err() {
                return;
            }
        }
        let batch = tokio::select! {
            changed = leadership.changed() => match changed {
                Ok(()) => continue,
                Err(_) => return,
            },
            batch = proposals.0.recv() => match batch {
                Some(batch) => batch,
                None => return,
            },
        };
        let outcome = match node.propose(encode_batch(&batch)).await {
            Ok(index) if voided.load(Ordering::Acquire) == index => Err(TxnError::Following),
            Ok(_) => Ok(()),
            Err(ProposeError::Unknown | ProposeError::Unhealthy | ProposeError::Stopped) => {
                Err(TxnError::Unknown)
            }
            Err(ProposeError::Busy | ProposeError::TooLarge) => Err(TxnError::Overloaded),
            Err(ProposeError::NotLeader { .. } | ProposeError::Lost) => Err(TxnError::Following),
        };
        if store.settle(outcome).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_survive_the_log() {
        let change = |value: Option<&'static str>, last: Option<&'static str>, ttl| Change {
            revision: 7,
            key: Bytes::from_static(b"k"),
            value: value.map(Bytes::from),
            last: last.map(Bytes::from),
            ttl,
        };
        let batch = LogBatch {
            changes: vec![
                change(Some("v"), None, None),
                change(None, Some("final"), None),
                change(Some(""), None, Some(Duration::from_millis(1500))),
                change(None, None, None),
            ],
        };
        let encoded = encode_batch(&batch);
        assert_eq!(decode_batch(encoded.clone()).ok(), Some(batch));
        for cut in 0..encoded.len() {
            assert!(decode_batch(encoded.slice(..cut)).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn dumps_survive_any_chunking() {
        let entries: Vec<DumpEntry> = (0..50u64)
            .map(|i| DumpEntry {
                key: Bytes::from(format!("key/{i}")),
                value: Bytes::from(vec![i as u8; (i * 37 % 300) as usize]),
                create_revision: i,
                mod_revision: i + 100,
                ttl: (i % 3 == 0).then(|| Duration::from_millis(i)),
            })
            .collect();
        for chunk in [1, 7, 64, 1 << 20] {
            let mut source = Outgoing {
                revision: Some(4711),
                entries: entries.clone().into_iter(),
            };
            let mut sink = Incoming::default();
            while let Some(bytes) = source.read(chunk).unwrap() {
                // Cut again on the way: the transport owes no alignment.
                for piece in bytes.chunks(chunk.min(13)) {
                    sink.write(Bytes::copy_from_slice(piece)).unwrap();
                }
            }
            assert!(sink.partial.is_empty());
            assert_eq!((sink.revision, &sink.entries), (Some(4711), &entries));
        }
    }
}
