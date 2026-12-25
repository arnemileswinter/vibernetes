//! Makes a store one replica of the consensus log.
//!
//! The store hands every batch it originates to [`sink`]; [`drive`] proposes
//! it, and the store applies it when consensus hands it back through
//! [`Replica`], on the leader as on every other server. Only then are the
//! callers answered and the watchers told.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::sync::{mpsc, watch};
use v8s_consensus::{
    Index, InstallError, MachineError, Node, NodeId, ProposeError, SnapshotSink, SnapshotSource,
    StateMachine,
};
use v8s_store::{
    Change, DumpEntry, Image, ImageError, LogBatch, LogSink, Revision, Store, TxnError, Volatile,
};

const BATCH: u8 = 1;
const NO_TTL: u64 = u64::MAX;
/// How long a replica waits before it asks for a missing key again, at first and at most.
const HOLD: std::ops::RangeInclusive<Duration> = Duration::from_secs(1)..=Duration::from_secs(10);
/// How long a leader that cannot go on keeps the lead, and how often another one is tried.
const HAND_OVER: Duration = Duration::from_secs(5);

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

/// Keys and values get memory of their own. The store keeps them for as long
/// as they are current, and a slice would keep all of the batch with them.
pub fn decode_batch(mut input: Bytes) -> Result<LogBatch, Malformed> {
    if input.try_get_u8() != Ok(BATCH) {
        return Err(Malformed);
    }
    let count = take_u32(&mut input)?;
    let mut changes = Vec::new();
    for _ in 0..count {
        let revision = take_u64(&mut input)?;
        let key = Bytes::copy_from_slice(&take_bytes(&mut input)?);
        let flags = input.try_get_u8().map_err(|_| Malformed)?;
        let value = if flags & 1 != 0 {
            Some(Bytes::copy_from_slice(&take_bytes(&mut input)?))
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
    size: u64,
}

/// What an entry takes in an image besides its key and value.
const ENTRY_FRAME: usize = 4 + 28;

impl SnapshotSource for Outgoing {
    fn size(&self) -> u64 {
        self.size
    }

    fn read(&mut self, max_bytes: usize) -> Result<Option<Bytes>, MachineError> {
        let mut out = BytesMut::new();
        if let Some(revision) = self.revision.take() {
            out.put_u64_le(revision);
        }
        while out.len() < max_bytes {
            let Some(entry) = self.entries.next() else {
                break;
            };
            let body = ENTRY_FRAME - 4 + entry.key.len() + entry.value.len();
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

const STAGED: &str = "incoming-state.";

/// A dump on its way in, kept in a file of the server's own until all of
/// it is there: what a leader sends takes no memory before it is installed.
pub struct Incoming {
    path: PathBuf,
    file: Option<BufWriter<File>>,
}

impl Incoming {
    fn create(dir: &Path) -> Result<Self, MachineError> {
        let name: [u8; 8] = v8s_crypto::random::bytes().map_err(MachineError::new)?;
        let path = dir.join(format!("{STAGED}{:016x}", u64::from_le_bytes(name)));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(MachineError::new)?;
        Ok(Self {
            path,
            file: Some(BufWriter::new(file)),
        })
    }

    /// Nothing is written after this.
    fn finish(&mut self) -> Result<(), MachineError> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| MachineError::new(Malformed))?;
        file.flush().map_err(MachineError::new)
    }

    /// Everything that was written, as the image it is; read as long as this is kept.
    fn image(&self) -> Result<Image, MachineError> {
        let file = File::open(&self.path).map_err(MachineError::new)?;
        let mut staged = Staged {
            left: file.metadata().map_err(MachineError::new)?.len(),
            input: BufReader::new(file),
        };
        let mut revision = staged.bytes(8).map_err(MachineError::new)?;
        Ok(Image {
            revision: take_u64(&mut revision).map_err(MachineError::new)?,
            entries: Box::new(staged),
        })
    }
}

/// The entries of an image, read from the file as they are asked for.
struct Staged {
    left: u64,
    input: BufReader<File>,
}

impl Staged {
    fn bytes(&mut self, len: usize) -> Result<Bytes, ImageError> {
        // A length the file cannot hold is never allocated.
        self.left = self.left.checked_sub(len as u64).ok_or(Malformed)?;
        let mut bytes = vec![0; len];
        self.input.read_exact(&mut bytes)?;
        Ok(bytes.into())
    }

    /// Key and value get memory of their own: the store keeps the key for
    /// longer than the value.
    fn entry(&mut self) -> Result<DumpEntry, ImageError> {
        let mut lengths = self.bytes(8)?;
        let body = take_u32(&mut lengths)? as usize;
        let key = take_u32(&mut lengths)? as usize;
        let value = body.checked_sub(ENTRY_FRAME - 4 + key).ok_or(Malformed)?;
        let key = self.bytes(key)?;
        let mut numbers = self.bytes(24)?;
        Ok(DumpEntry {
            key,
            create_revision: take_u64(&mut numbers)?,
            mod_revision: take_u64(&mut numbers)?,
            ttl: ttl_from(take_u64(&mut numbers)?),
            value: self.bytes(value)?,
        })
    }
}

impl Iterator for Staged {
    type Item = Result<DumpEntry, ImageError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        let entry = self.entry();
        if entry.is_err() {
            self.left = 0;
        }
        Some(entry)
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl SnapshotSink for Incoming {
    fn write(&mut self, chunk: Bytes) -> Result<(), MachineError> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| MachineError::new(Malformed))?;
        file.write_all(&chunk).map_err(MachineError::new)
    }
}

/// A replica that cannot open an entry, because whoever holds its key is out of reach, waits
/// for the key. It is still a member: it votes and keeps the log, up to what may wait to be
/// applied, and confirms no read. A value its key does not open is not waited for.
#[derive(Clone)]
pub struct Hold {
    why: Arc<watch::Sender<Option<String>>>,
    ended: Arc<watch::Sender<bool>>,
}

impl Default for Hold {
    fn default() -> Self {
        Self {
            why: Arc::new(watch::Sender::new(None)),
            ended: Arc::new(watch::Sender::new(false)),
        }
    }
}

impl Hold {
    /// What is waited for, while something is.
    #[must_use]
    pub fn reason(&self) -> Option<String> {
        self.why.borrow().clone()
    }

    /// Nothing is waited for from now on: the server stops.
    pub fn end(&self) {
        self.ended.send_replace(true);
    }

    /// Whether to try again; returns when it is time to.
    async fn wait(&self, index: Index, why: String, pause: &mut Duration) -> bool {
        if self.why.send_replace(Some(why.clone())).as_ref() != Some(&why) {
            tracing::warn!(index, why, "waiting for a key to go on with the log");
        }
        let mut ended = self.ended.subscribe();
        let ended = async { ended.wait_for(|ended| *ended).await.is_ok() };
        if tokio::time::timeout(*pause, ended).await.is_ok() {
            return false;
        }
        *pause = (*pause * 2).min(*HOLD.end());
        true
    }

    fn over(&self, index: Index) {
        if self.why.send_replace(None).is_some() {
            tracing::info!(index, "the key is there; going on with the log");
        }
    }
}

/// This server's state lacks what the log goes on from. Neither the log nor
/// time brings it back, so the server is of no use as a member and harms the
/// others as a leader.
#[derive(Debug, thiserror::Error)]
#[error(
    "this server does not hold the state that its log goes on from: entry {index} begins with \
     revision {first}, and the state ends at {revision}. It takes no part in the control plane any \
     more. On another server, `vibernetes member list` shows its id and `vibernetes member remove \
     <id>` removes it; then join it again with an empty data directory. If no server serves any \
     more, `vibernetes member reset` on the one that holds the state makes that one a control plane \
     of its own"
)]
pub struct Incomplete {
    index: Index,
    first: Revision,
    revision: Revision,
}

/// Follows the revisions through a log, from a state that stands at `position`.
///
/// Whoever originates a batch has applied what is before it in the log, so a
/// batch begins at most one above the state there. One that begins lower was
/// overtaken by another leader's and is void on every server.
pub struct Continuity {
    position: Index,
    revision: Revision,
}

impl Continuity {
    pub fn new(position: Index, revision: Revision) -> Self {
        Self { position, revision }
    }

    pub fn follow(&mut self, index: Index, batch: &LogBatch) -> Result<(), Incomplete> {
        let (Some(first), Some(last)) = (batch.changes.first(), batch.changes.last()) else {
            return Ok(());
        };
        let next = self.revision.saturating_add(1);
        let ahead = index > self.position;
        if first.revision > next || (first.revision == next && !ahead) {
            return Err(Incomplete {
                index,
                first: first.revision,
                revision: self.revision,
            });
        }
        if first.revision == next {
            self.revision = last.revision;
        }
        Ok(())
    }
}

/// The store as consensus sees it.
pub struct Replica {
    store: Store,
    /// Without one a missing key is an error like any other.
    hold: Option<Hold>,
    /// Where the log was followed to at start.
    followed: Option<Continuity>,
    applied: Index,
    voided: Arc<AtomicU64>,
    /// Where an image from a leader waits until it is whole.
    staging: PathBuf,
}

fn failed(error: TxnError) -> MachineError {
    MachineError::new(error)
}

impl Replica {
    /// Has the replica wait for a key that is out of reach, and tells whether it does.
    pub fn hold_for_keys(&mut self) -> Hold {
        self.hold.get_or_insert_default().clone()
    }

    /// Whether to try again what `outcome` is of.
    async fn holds(
        &self,
        index: Index,
        outcome: &Result<(), TxnError>,
        pause: &mut Duration,
    ) -> bool {
        match (&self.hold, outcome) {
            (Some(hold), Err(TxnError::KeyAway(why))) => {
                hold.wait(index, why.to_string(), pause).await
            }
            (Some(hold), _) => {
                hold.over(index);
                false
            }
            (None, _) => false,
        }
    }

    async fn replay(&self, batch: &LogBatch, index: Index) -> Result<(), TxnError> {
        let mut pause = *HOLD.start();
        loop {
            let outcome = self.store.replay(batch.clone(), index).await;
            if !self.holds(index, &outcome, &mut pause).await {
                return outcome;
            }
        }
    }
}

impl StateMachine for Replica {
    type Source = Outgoing;
    type Sink = Incoming;

    async fn durable(&mut self) -> Result<Index, MachineError> {
        Ok(self.store.durable_position())
    }

    fn check(&mut self, index: Index, command: &Bytes) -> Result<(), MachineError> {
        let batch = decode_batch(command.clone()).map_err(MachineError::new)?;
        self.followed
            .get_or_insert_with(|| {
                Continuity::new(self.store.durable_position(), self.store.revision())
            })
            .follow(index, &batch)
            .map_err(MachineError::new)
    }

    async fn apply(&mut self, index: Index, command: Option<Bytes>) -> Result<(), MachineError> {
        self.applied = index;
        let Some(command) = command else {
            return Ok(());
        };
        let batch = decode_batch(command).map_err(MachineError::new)?;
        let first = batch.changes.first().map(|change| change.revision);
        match self.replay(&batch, index).await {
            Ok(()) => Ok(()),
            Err(TxnError::OutOfOrder { current })
                if first.is_some_and(|first| first > current.saturating_add(1)) =>
            {
                Err(MachineError::new(Incomplete {
                    index,
                    first: first.unwrap_or_default(),
                    revision: current,
                }))
            }
            // The same on every replica, since they hold the same state: the
            // batch is void everywhere, and its origin is told so.
            Err(TxnError::OutOfOrder { current }) => {
                tracing::warn!(
                    index,
                    current,
                    "a batch was overtaken by another; it is void"
                );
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
        let entries = dump.entries.iter();
        let size = entries.map(|entry| (ENTRY_FRAME + entry.key.len() + entry.value.len()) as u64);
        let outgoing = Outgoing {
            revision: Some(dump.revision),
            size: 8 + size.sum::<u64>(),
            entries: dump.entries.into_iter(),
        };
        Ok((self.applied, outgoing))
    }

    fn sink(&mut self) -> Result<Incoming, MachineError> {
        Incoming::create(&self.staging)
    }

    async fn install(&mut self, index: Index, mut image: Incoming) -> Result<(), InstallError> {
        image.finish().map_err(InstallError::Image)?;
        let mut pause = *HOLD.start();
        let installed = loop {
            let staged = image.image().map_err(InstallError::Image)?;
            let outcome = self.store.install(staged, index).await;
            if !self.holds(index, &outcome, &mut pause).await {
                break outcome;
            }
        };
        match installed {
            Ok(()) => {
                self.applied = index;
                Ok(())
            }
            Err(
                error @ (TxnError::Image(_) | TxnError::OutOfOrder { .. } | TxnError::KeyAway(_)),
            ) => Err(InstallError::Image(failed(error))),
            Err(error) => Err(InstallError::Storage(failed(error))),
        }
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

/// Removes the images that a server which was stopped half way left in `staging`.
pub fn discard_staged(staging: &Path) {
    for entry in std::fs::read_dir(staging).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with(STAGED) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Opened with the sink from [`sink`] in its configuration, `store` becomes
/// the state machine to start the node with, and the handle [`drive`] needs.
/// `staging` is a directory of the server's own, on a disk that has room
/// for the state: an image a leader sends waits there until it is whole.
pub fn replica(store: Store, staging: &Path) -> (Replica, Driver) {
    let voided = Arc::new(AtomicU64::new(0));
    let applied = store.durable_position();
    discard_staged(staging);
    (
        Replica {
            followed: None,
            store: store.clone(),
            hold: None,
            applied,
            voided: voided.clone(),
            staging: staging.to_owned(),
        },
        Driver { store, voided },
    )
}

/// Makes what `store` holds the state a new log begins with, and returns the
/// index that log goes on after. `volatile` is what a
/// store without a log forgets when it is opened: what its file still has of
/// them is from before.
///
/// The state gets a revision above every one the store ever handed out, so
/// that a watch from before is told to list again. Until the log is there this
/// may be repeated.
pub async fn begin(store: &Store, volatile: &[Volatile]) -> Result<Index, TxnError> {
    let mut dump = store.dump().await?;
    dump.entries.retain(|entry| {
        !volatile
            .iter()
            .any(|class| entry.key.starts_with(&class.prefix))
    });
    // Without a log a store starts one above what its file says, and the file says so only
    // after the first write.
    dump.revision = dump
        .revision
        .checked_add(2)
        .ok_or(TxnError::RevisionsExhausted)?;
    let index = store.durable_position().max(1);
    store.install(dump, index).await?;
    Ok(index)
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

/// The voter whose id follows `last`, going round, leaving out `own`.
fn successor(voters: impl Iterator<Item = NodeId>, own: NodeId, last: NodeId) -> Option<NodeId> {
    voters
        .filter(|id| *id != own)
        .min_by_key(|id| (*id <= last, *id))
}

/// Runs for as long as the node does. A leader that waits for a key takes no write and
/// confirms no read, and keeps every other server from leading. Another one may have the key:
/// the lead goes round among the voters until one can go on.
pub async fn hand_over(node: Node, hold: Hold) {
    let mut last = None;
    let mut waited = false;
    loop {
        tokio::time::sleep(HAND_OVER).await;
        let Some(status) = node.status().await else {
            return;
        };
        if hold.reason().is_none() || status.leader != Some(status.id) {
            waited = false;
            continue;
        }
        if !std::mem::replace(&mut waited, true) {
            continue;
        }
        let members = status.membership.members.iter();
        let voters = members
            .filter(|(_, member)| member.voter)
            .map(|(id, _)| *id);
        let Some(to) = successor(voters, status.id, last.unwrap_or(status.id)) else {
            continue;
        };
        last = Some(to);
        tracing::warn!(
            to,
            "this server leads and waits for a key; handing the lead to another one"
        );
        if let Err(error) = node.transfer_leadership(Some(to)).await {
            tracing::warn!(to, %error, "the lead was not taken over");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(revisions: &[Revision]) -> LogBatch {
        let change = |revision: &Revision| Change {
            revision: *revision,
            key: Bytes::from(format!("things/{revision}")),
            value: Some(Bytes::from_static(b"{}")),
            last: None,
            ttl: None,
        };
        LogBatch {
            changes: revisions.iter().map(change).collect(),
        }
    }

    #[test]
    fn a_log_is_followed_from_the_state_it_goes_on_from() {
        // At entry 5 with revision 10; what is before is in the state.
        let mut state = Continuity::new(5, 10);
        state.follow(3, &batch(&[8, 9])).unwrap();
        state.follow(5, &batch(&[10])).unwrap();
        state.follow(6, &batch(&[11, 12])).unwrap();
        // Overtaken by the one before.
        state.follow(7, &batch(&[11, 12, 13])).unwrap();
        state.follow(8, &batch(&[])).unwrap();
        state.follow(9, &batch(&[13])).unwrap();
        assert!(state.follow(10, &batch(&[15])).is_err());

        // Joined with nothing, and led since then: the log shows it.
        let mut state = Continuity::new(300, 286);
        assert!(state.follow(2, &batch(&[4101])).is_err());
        let mut state = Continuity::new(5, 10);
        assert!(state.follow(5, &batch(&[11])).is_err());
    }

    #[tokio::test]
    async fn a_gap_ends_the_replica_and_an_overtaken_batch_does_not() {
        let (sink, _proposals) = sink();
        let config = v8s_store::Config {
            log: Some(sink),
            ..v8s_store::Config::default()
        };
        let store = Store::open(Box::new(v8s_store::Memory::default()), config).unwrap();
        let (mut machine, driver) = replica(store.clone(), &std::env::temp_dir());
        let command = |revisions: &[Revision]| Some(encode_batch(&batch(revisions)));
        machine.apply(1, command(&[1])).await.unwrap();
        machine.apply(2, command(&[1])).await.unwrap();
        assert_eq!(driver.voided.load(Ordering::Acquire), 2);
        let gap = machine.apply(3, command(&[3])).await.unwrap_err();
        assert!(gap.to_string().contains("member remove"), "{gap}");
        assert_eq!(store.revision(), 1);
    }

    #[test]
    fn the_lead_goes_round_among_the_others() {
        let next = |last| successor([1, 4, 7, 9].into_iter(), 4, last);
        assert_eq!(next(4), Some(7));
        assert_eq!(next(7), Some(9));
        assert_eq!(next(9), Some(1));
        assert_eq!(next(1), Some(7));
        assert_eq!(successor([4].into_iter(), 4, 4), None);
    }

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
        let decoded = decode_batch(encoded.clone()).unwrap();
        assert_eq!(decoded, batch);
        // Nothing the store keeps keeps the batch.
        for change in &decoded.changes {
            for kept in std::iter::once(&change.key).chain(&change.value) {
                assert!(kept.is_empty() || !encoded.as_ptr_range().contains(&kept.as_ptr()));
            }
        }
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
        let staging = std::env::temp_dir().join(format!("v8s-dumps-{}", std::process::id()));
        std::fs::create_dir_all(&staging).unwrap();
        let frame = |entry: &DumpEntry| (ENTRY_FRAME + entry.key.len() + entry.value.len()) as u64;
        for chunk in [1, 7, 64, 1 << 20] {
            let mut source = Outgoing {
                revision: Some(4711),
                size: 8 + entries.iter().map(frame).sum::<u64>(),
                entries: entries.clone().into_iter(),
            };
            let mut sink = Incoming::create(&staging).unwrap();
            let mut sent = 0;
            while let Some(bytes) = source.read(chunk).unwrap() {
                sent += bytes.len() as u64;
                // Cut again on the way: the transport owes no alignment.
                for piece in bytes.chunks(chunk.min(13)) {
                    sink.write(Bytes::copy_from_slice(piece)).unwrap();
                }
            }
            // A server takes exactly as much as it was told would come.
            assert_eq!(sent, source.size());
            let staged = sink.path.clone();
            assert!(staged.exists());
            sink.finish().unwrap();
            // It may have to be read more than once.
            for _ in 0..2 {
                let image = sink.image().unwrap();
                assert_eq!(image.revision, 4711);
                let read: Result<Vec<_>, _> = image.entries.collect();
                assert_eq!(read.unwrap(), entries);
            }
            drop(sink);
            assert!(
                !staged.exists(),
                "what was staged is gone once it is done with"
            );
        }
        std::fs::remove_dir_all(&staging).unwrap();
    }
}
