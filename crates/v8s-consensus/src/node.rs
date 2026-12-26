//! Runs a [`Raft`] core against real time, a log store, a state machine and
//! a transport. The core is driven from one task; the log store has a thread
//! of its own, so a slow sync never delays a heartbeat, and the state machine
//! has a task of its own that takes its work strictly in order.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::core::{
    Change, Config, Effect, Leadership, Load, Raft, RecoverError, Recovered, Rejected, Save, Status,
};
use crate::entry::{Digest, Entry, Index, KeyPin, Membership, NodeId, Payload, SnapshotMeta, Term};
use crate::machine::{InstallError, MachineError, SnapshotSink, SnapshotSource, StateMachine};
use crate::message::Message;
use crate::storage::{LogStore, StorageError};
use crate::transport::{Reply, Transport, TransportError};

#[derive(Clone, Debug)]
pub struct Options {
    pub core: Config,
    /// How often the core looks at the clock.
    pub tick: Duration,
    /// Log size that makes the node sync the state machine and cut the log.
    pub compact_above_bytes: u64,
    /// Log kept after a cut, so that followers that lag a little catch up
    /// from the log instead of a snapshot.
    pub keep_bytes: u64,
    /// The state machine is made durable at least this often while it
    /// changes; it bounds what is replayed from the log after a crash.
    pub sync_interval: Duration,
    /// A read barrier or forwarded request without an answer fails after this.
    pub request_timeout: Duration,
    /// Calls and inbound messages that may wait for the core.
    pub queue: usize,
    /// Proposals that may wait for their commit.
    pub max_waiters: usize,
    /// Jobs that may wait for the log thread, and for the state machine
    /// task. The protocol keeps few in flight (one save, one apply, one
    /// load and one image per other server); what does not fit waits with
    /// the driver, which takes on nothing new meanwhile.
    pub worker_queue: usize,
}

impl Options {
    pub fn new(core: Config) -> Self {
        Self {
            core,
            tick: Duration::from_millis(50),
            compact_above_bytes: 64 << 20,
            keep_bytes: 16 << 20,
            sync_interval: Duration::from_secs(30),
            request_timeout: Duration::from_secs(10),
            queue: 1024,
            max_waiters: 4096,
            worker_queue: 64,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Machine(#[from] MachineError),
    /// Its source is what was found, for whoever tells the reasons apart.
    #[error("{0}")]
    Recover(#[from] RecoverError),
    #[error("cannot start the log thread: {0}")]
    Thread(#[source] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProposeError {
    /// Send the write to the leader, if one is named.
    #[error("not the leader")]
    NotLeader { leader: Option<(NodeId, String)> },
    #[error("too many writes in flight")]
    Busy,
    #[error("command larger than the entry limit")]
    TooLarge,
    /// The command is not in the log and never will be; retrying is safe.
    #[error("leadership was lost before the command was committed")]
    Lost,
    /// The command may or may not be committed.
    #[error("the outcome of the command is unknown")]
    Unknown,
    #[error("this server's storage failed")]
    Unhealthy,
    #[error("consensus is shut down")]
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    #[error("no leader confirmed the read")]
    NoLeader,
    #[error("too many reads in flight")]
    Busy,
    #[error("consensus is shut down")]
    Stopped,
}

#[derive(Debug, thiserror::Error)]
pub enum ChangeError {
    #[error("not the leader")]
    NotLeader { leader: Option<(NodeId, String)> },
    #[error(transparent)]
    Rejected(Rejected),
    #[error("leadership was lost before the change was committed")]
    Lost,
    #[error("the outcome of the change is unknown")]
    Unknown,
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("consensus is shut down")]
    Stopped,
}

enum Waiter {
    Propose(oneshot::Sender<Result<Index, ProposeError>>),
    Change(oneshot::Sender<Result<(), ChangeError>>),
}

impl Waiter {
    fn resolve(self, index: Index, committed: Option<bool>) {
        match self {
            Self::Propose(reply) => {
                let _ = reply.send(match committed {
                    Some(true) => Ok(index),
                    Some(false) => Err(ProposeError::Lost),
                    None => Err(ProposeError::Unknown),
                });
            }
            Self::Change(reply) => {
                let _ = reply.send(match committed {
                    Some(true) => Ok(()),
                    Some(false) => Err(ChangeError::Lost),
                    None => Err(ChangeError::Unknown),
                });
            }
        }
    }
}

type ReadReply = oneshot::Sender<Result<Index, ReadError>>;

enum Input {
    Propose {
        term: Term,
        data: Bytes,
        reply: oneshot::Sender<Result<Index, ProposeError>>,
    },
    Read {
        reply: ReadReply,
    },
    Change {
        change: Change,
        forward: bool,
        reply: oneshot::Sender<Result<(), ChangeError>>,
    },
    Transfer {
        to: Option<NodeId>,
        reply: oneshot::Sender<Result<(), Rejected>>,
    },
    Status {
        reply: oneshot::Sender<Status>,
    },
    Export {
        reply: oneshot::Sender<Result<Export, MachineError>>,
    },
    Message {
        from: NodeId,
        message: Message,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// An image of the state machine with the log position it stands for.
pub struct Export {
    pub meta: SnapshotMeta,
    pub source: Box<dyn SnapshotSource>,
}

enum Done {
    Saved {
        generation: u64,
        result: Result<(), StorageError>,
    },
    Loaded {
        token: Load,
        result: Result<Vec<Entry>, StorageError>,
    },
    Applied {
        terms: Vec<(Index, Term)>,
        result: Result<(), MachineError>,
    },
    SnapshotOpened {
        to: NodeId,
        /// The index the image holds and its length.
        opened: Option<(Index, u64)>,
    },
    SnapshotChunk {
        to: NodeId,
        offset: u64,
        chunk: Option<(Bytes, bool)>,
    },
    SnapshotWritten {
        result: Result<(), MachineError>,
    },
    SnapshotInstalled {
        index: Index,
        result: Result<(), InstallError>,
    },
    Synced {
        result: Result<Index, MachineError>,
    },
    Exported {
        index: Index,
        source: Box<dyn SnapshotSource>,
        reply: oneshot::Sender<Result<Export, MachineError>>,
    },
}

enum LogJob {
    Save(Box<Save>),
    Load {
        token: Load,
        from: Index,
        to: Index,
        max_bytes: usize,
    },
}

enum MachineJob {
    Apply(Vec<Entry>),
    SnapshotOpen {
        to: NodeId,
    },
    SnapshotRead {
        to: NodeId,
        offset: u64,
        max_bytes: usize,
    },
    SnapshotClose {
        to: NodeId,
    },
    SnapshotWrite {
        offset: u64,
        data: Bytes,
    },
    SnapshotInstall {
        index: Index,
        state: Digest,
    },
    Sync,
    Export {
        reply: oneshot::Sender<Result<Export, MachineError>>,
    },
}

/// The part of a member that stopped working.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// The log store or the state machine reported an error: the disk, or
    /// data that is not what was written.
    Storage,
    /// The leader knows that this server confirmed entries its log lacks.
    /// Started again it would vote on what it forgot: it must not be.
    SetBack,
    /// The thread that writes the log ended.
    LogThread,
    /// The task that applies entries to the state machine ended.
    StateMachine,
    /// The task that runs the protocol ended.
    Driver,
}

/// Why a member no longer takes part. It does not recover in place: what
/// it acknowledged may not be on disk, or what would have noticed is gone.
/// The process that owns it restarts, and recovery from the log decides.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("consensus failed ({part:?}): {why}")]
pub struct Failure {
    pub part: Part,
    pub why: String,
}

/// A running consensus member. Clones share it.
#[derive(Clone)]
pub struct Node {
    id: NodeId,
    input: mpsc::Sender<Input>,
    leadership: watch::Receiver<Leadership>,
    failure: watch::Receiver<Option<Failure>>,
    request_timeout: Duration,
}

impl Node {
    /// Recovers from `log` and `machine` and starts taking part. Must be
    /// called inside a tokio runtime; the node stops when that runtime does
    /// or after [`shutdown`](Self::shutdown).
    pub async fn start<M: StateMachine, T: Transport>(
        options: Options,
        mut log: Box<dyn LogStore>,
        mut machine: M,
        transport: Arc<T>,
    ) -> Result<Self, StartError> {
        let (done_tx, done_rx) = mpsc::channel(64);
        let (log_tx, log_rx) = std::sync::mpsc::sync_channel::<LogJob>(options.worker_queue.max(1));
        let (loaded_tx, loaded_rx) = oneshot::channel();
        let log_done = done_tx.clone();
        let (log_alive, log_ended) = oneshot::channel::<()>();
        std::thread::Builder::new()
            .name("consensus-log".into())
            .spawn(move || {
                // Dropped when the thread ends, however it ends.
                let _alive = log_alive;
                let _ = loaded_tx.send(log.load());
                log_thread(log, &log_rx, &log_done);
            })
            .map_err(StartError::Thread)?;
        let recovered: Recovered = loaded_rx
            .await
            .map_err(|_| StorageError::Engine("log storage stopped".into()))??;
        let (applied, state) = machine.durable().await?;
        let id = options.core.id;
        let raft = Raft::new(options.core.clone(), recovered, (applied, state), 0)?;
        let (machine_tx, machine_rx) = mpsc::channel(options.worker_queue.max(1));
        let applying = tokio::spawn(machine_task(machine, machine_rx, done_tx));
        let (input_tx, input_rx) = mpsc::channel(options.queue);
        let (leadership_tx, leadership_rx) = watch::channel(raft.leadership());
        let (failure_tx, failure_rx) = watch::channel(None);
        let stopping = Arc::new(AtomicBool::new(false));
        let request_timeout = options.request_timeout;
        let driver = Driver {
            raft,
            started: Instant::now(),
            options,
            transport,
            log: log_tx,
            machine: machine_tx,
            waiters: BTreeMap::new(),
            read_id: 0,
            read_inflight: None,
            read_queued: Vec::new(),
            read_ready: Vec::new(),
            applied,
            synced: applied,
            syncing: false,
            dirty_since: None,
            membership: Membership::default(),
            leadership: leadership_tx,
            healthy: true,
            failure: failure_tx.clone(),
            stopping: stopping.clone(),
            log_backlog: VecDeque::new(),
            machine_backlog: VecDeque::new(),
            refused_snapshot: 0,
            foreign: None,
        };
        let driving = tokio::spawn(driver.run(input_rx, done_rx));
        // The three run for as long as the member does. Whichever ends
        // first without the member having been told to stop is the
        // failure: nothing of what the others still do is to be relied on.
        tokio::spawn(async move {
            let ended = |how: Result<(), tokio::task::JoinError>| match how {
                Ok(()) => Some("ended".to_owned()),
                Err(error) if error.is_panic() => Some(format!("panicked: {error}")),
                Err(_) => None,
            };
            let (part, why) = tokio::select! {
                how = driving => (Part::Driver, ended(how)),
                how = applying => (Part::StateMachine, ended(how)),
                _ = log_ended => (Part::LogThread, Some("ended".to_owned())),
            };
            if let (Some(why), false) = (why, stopping.load(Ordering::Acquire)) {
                tracing::error!(node = id, ?part, why, "a part of consensus stopped");
                failure_tx.send_if_modified(|failure| {
                    failure.is_none() && {
                        *failure = Some(Failure { part, why });
                        true
                    }
                });
            }
        });
        Ok(Self {
            id,
            input: input_tx,
            leadership: leadership_rx,
            failure: failure_rx,
            request_timeout,
        })
    }

    /// Resolves when this member stopped working other than by
    /// [`shutdown`](Self::shutdown): its storage failed, or one of its
    /// tasks or its log thread ended. Never resolves otherwise. Whoever
    /// owns the member ends the process on it; see [`Failure`].
    pub async fn failed(&self) -> Failure {
        let mut failure = self.failure.clone();
        loop {
            if let Some(failure) = failure.borrow_and_update().clone() {
                return failure;
            }
            if failure.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// What [`failed`](Self::failed) resolves with, to look at without waiting.
    pub fn failure(&self) -> watch::Receiver<Option<Failure>> {
        self.failure.clone()
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Replicates `command` and returns its log index once it is committed
    /// and applied on this server. `term` is that of the
    /// [`leadership`](Self::leadership) under which the command was made.
    pub async fn propose(&self, term: Term, command: Bytes) -> Result<Index, ProposeError> {
        let (reply, result) = oneshot::channel();
        self.input
            .try_send(Input::Propose {
                term,
                data: command,
                reply,
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => ProposeError::Busy,
                mpsc::error::TrySendError::Closed(_) => ProposeError::Stopped,
            })?;
        result.await.unwrap_or(Err(ProposeError::Stopped))
    }

    /// Returns once this server's state machine reflects every write that
    /// was acknowledged anywhere before the call. A read of local state
    /// after it is linearizable; on a follower it costs one round trip to
    /// the leader and one heartbeat round.
    pub async fn read_barrier(&self) -> Result<Index, ReadError> {
        let (reply, result) = oneshot::channel();
        self.input
            .try_send(Input::Read { reply })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => ReadError::Busy,
                mpsc::error::TrySendError::Closed(_) => ReadError::Stopped,
            })?;
        result.await.unwrap_or(Err(ReadError::Stopped))
    }

    /// Who leads, as far as this server knows. `is_leader` turns true only
    /// after this server applied everything committed before its term, and
    /// false as soon as it steps down: start and stop singletons on it.
    pub fn leadership(&self) -> watch::Receiver<Leadership> {
        self.leadership.clone()
    }

    /// Adds a server that receives the log without voting.
    pub async fn add_learner(
        &self,
        id: NodeId,
        address: String,
        key: KeyPin,
    ) -> Result<(), ChangeError> {
        self.change(Change::AddLearner { id, address, key }, true)
            .await
    }

    /// Makes a learner that has caught up a voter.
    pub async fn promote(&self, id: NodeId) -> Result<(), ChangeError> {
        self.change(Change::Promote { id }, true).await
    }

    /// Removes a member. The leader cannot remove itself: it hands
    /// leadership over first and reports [`ChangeError::NotLeader`].
    pub async fn remove(&self, id: NodeId) -> Result<(), ChangeError> {
        self.removal(id, true).await
    }

    /// Whether the leader would refuse now to remove `id`. Changes nothing.
    pub async fn may_remove(&self, id: NodeId) -> Result<(), ChangeError> {
        self.change(Change::MayRemove { id }, true).await
    }

    async fn removal(&self, id: NodeId, forward: bool) -> Result<(), ChangeError> {
        match self.change(Change::Remove { id }, forward).await {
            Err(ChangeError::Rejected(Rejected::IsLeader)) => {
                self.transfer_leadership(None)
                    .await
                    .map_err(ChangeError::Rejected)?;
                Err(ChangeError::NotLeader { leader: None })
            }
            other => other,
        }
    }

    /// Answers a membership request that arrived over the transport.
    pub async fn serve(&self, change: Change) -> Reply {
        let made = match change {
            Change::Remove { id } => self.removal(id, false).await,
            change => self.change(change, false).await,
        };
        match made {
            Ok(()) => Reply::Done,
            Err(ChangeError::NotLeader { leader }) => Reply::NotLeader { leader },
            Err(ChangeError::Rejected(rejected)) => Reply::Refused(rejected),
            Err(_) => Reply::Unknown,
        }
    }

    async fn change(&self, change: Change, forward: bool) -> Result<(), ChangeError> {
        let (reply, result) = oneshot::channel();
        self.send(Input::Change {
            change,
            forward,
            reply,
        })
        .await
        .map_err(|()| ChangeError::Stopped)?;
        result.await.unwrap_or(Err(ChangeError::Stopped))
    }

    /// Hands leadership over before a planned stop, to a voter that answers
    /// and once it holds the whole log, and returns who leads then. Does not
    /// wait where this server does not lead or nobody answers, and gives up
    /// after `within`.
    pub async fn hand_over(&self, within: Duration) -> Option<NodeId> {
        let mut leadership = self.leadership.clone();
        if leadership.borrow().leader != Some(self.id) {
            return None;
        }
        let taken = async {
            let (reply, result) = oneshot::channel();
            self.send(Input::Transfer { to: None, reply }).await.ok()?;
            result.await.ok()?.ok()?;
            // Until another one leads, it may need this server's vote.
            let taken = |l: &Leadership| l.leader.is_some_and(|leader| leader != self.id);
            leadership.wait_for(taken).await.ok()?.leader
        };
        tokio::time::timeout(within, taken).await.ok().flatten()
    }

    /// Hands leadership to `to`, or to the voter that lags least, and
    /// returns once this server no longer leads.
    pub async fn transfer_leadership(&self, to: Option<NodeId>) -> Result<(), Rejected> {
        let (reply, result) = oneshot::channel();
        let stopped = Rejected::NotLeader { leader: None };
        self.send(Input::Transfer { to, reply })
            .await
            .map_err(|()| stopped.clone())?;
        result.await.unwrap_or(Err(stopped.clone()))?;
        let mut leadership = self.leadership.clone();
        let moved = leadership.wait_for(|l| l.leader != Some(self.id));
        match tokio::time::timeout(self.request_timeout, moved).await {
            Ok(Ok(_)) => Ok(()),
            _ => Err(stopped),
        }
    }

    pub async fn status(&self) -> Option<Status> {
        let (reply, result) = oneshot::channel();
        self.send(Input::Status { reply }).await.ok()?;
        result.await.ok()
    }

    /// An image of the current state for [`crate::snapshot::write`].
    pub async fn export(&self) -> Result<Export, MachineError> {
        let stopped = || MachineError::new("consensus is shut down");
        let (reply, result) = oneshot::channel();
        self.send(Input::Export { reply })
            .await
            .map_err(|()| stopped())?;
        result.await.map_err(|_| stopped())?
    }

    /// Hands a protocol message from `from` to the core, waiting for room.
    pub async fn receive(&self, from: NodeId, message: Message) {
        let _ = self.send(Input::Message { from, message }).await;
    }

    /// Makes the state machine durable and stops. Leadership is not handed
    /// over; call [`hand_over`](Self::hand_over) first.
    pub async fn shutdown(&self) {
        let (reply, stopped) = oneshot::channel();
        if self.send(Input::Shutdown { reply }).await.is_ok() {
            let _ = stopped.await;
        }
    }

    async fn send(&self, input: Input) -> Result<(), ()> {
        self.input.send(input).await.map_err(|_| ())
    }
}

fn log_thread(
    mut log: Box<dyn LogStore>,
    jobs: &std::sync::mpsc::Receiver<LogJob>,
    done: &mpsc::Sender<Done>,
) {
    while let Ok(job) = jobs.recv() {
        let answer = match job {
            LogJob::Save(save) => Done::Saved {
                generation: save.generation,
                result: log.save(&save),
            },
            LogJob::Load {
                token,
                from,
                to,
                max_bytes,
            } => Done::Loaded {
                token,
                result: log.read(from, to, max_bytes),
            },
        };
        if done.blocking_send(answer).is_err() {
            break;
        }
    }
}

async fn machine_task<M: StateMachine>(
    mut machine: M,
    mut jobs: mpsc::Receiver<MachineJob>,
    done: mpsc::Sender<Done>,
) {
    let mut sources: BTreeMap<NodeId, M::Source> = BTreeMap::new();
    let mut sink: Option<M::Sink> = None;
    while let Some(job) = jobs.recv().await {
        let answer = match job {
            MachineJob::Apply(entries) => {
                let mut terms = Vec::with_capacity(entries.len());
                let mut result = Ok(());
                for entry in entries {
                    let command = match entry.payload {
                        Payload::Command(data) => Some(data),
                        Payload::Noop | Payload::Membership(_) => None,
                    };
                    result = machine.apply(entry.index, entry.state, command).await;
                    if result.is_err() {
                        break;
                    }
                    terms.push((entry.index, entry.term));
                }
                Done::Applied { terms, result }
            }
            MachineJob::SnapshotOpen { to } => match machine.snapshot().await {
                Ok((index, source)) => {
                    let opened = Some((index, source.size()));
                    sources.insert(to, source);
                    Done::SnapshotOpened { to, opened }
                }
                Err(_) => Done::SnapshotOpened { to, opened: None },
            },
            MachineJob::SnapshotRead {
                to,
                offset,
                max_bytes,
            } => {
                let chunk = sources
                    .get_mut(&to)
                    .and_then(|source| match source.read(max_bytes) {
                        Ok(Some(data)) => Some((data, false)),
                        Ok(None) => Some((Bytes::new(), true)),
                        Err(_) => None,
                    });
                Done::SnapshotChunk { to, offset, chunk }
            }
            MachineJob::SnapshotClose { to } => {
                sources.remove(&to);
                continue;
            }
            MachineJob::SnapshotWrite { offset, data } => {
                let staged = match (offset, sink.take()) {
                    (0, _) => machine.sink(),
                    (_, Some(staged)) => Ok(staged),
                    (_, None) => Err(MachineError::new("nothing is staged")),
                };
                let result = staged.and_then(|mut staged| {
                    staged.write(data)?;
                    sink = Some(staged);
                    Ok(())
                });
                Done::SnapshotWritten { result }
            }
            MachineJob::SnapshotInstall { index, state } => {
                let result = match sink.take() {
                    Some(image) => machine.install(index, state, image).await,
                    None => Err(InstallError::Image(MachineError::new("nothing is staged"))),
                };
                Done::SnapshotInstalled { index, result }
            }
            MachineJob::Sync => Done::Synced {
                result: machine.sync().await,
            },
            MachineJob::Export { reply } => match machine.snapshot().await {
                Ok((index, source)) => Done::Exported {
                    index,
                    source: Box::new(source),
                    reply,
                },
                Err(e) => {
                    let _ = reply.send(Err(e));
                    continue;
                }
            },
        };
        if done.send(answer).await.is_err() {
            break;
        }
    }
}

struct Driver<T> {
    raft: Raft,
    started: Instant,
    options: Options,
    transport: Arc<T>,
    log: std::sync::mpsc::SyncSender<LogJob>,
    machine: mpsc::Sender<MachineJob>,
    /// Proposals by log index, with the term they were proposed in.
    waiters: BTreeMap<Index, (Term, Waiter)>,
    read_id: u64,
    /// The read barrier the core is confirming, and who waits for it.
    read_inflight: Option<(u64, Instant, Vec<ReadReply>)>,
    read_queued: Vec<ReadReply>,
    /// Confirmed barriers waiting for the state machine to reach their index.
    read_ready: Vec<(Index, ReadReply)>,
    applied: Index,
    synced: Index,
    syncing: bool,
    dirty_since: Option<Instant>,
    membership: Membership,
    leadership: watch::Sender<Leadership>,
    healthy: bool,
    failure: watch::Sender<Option<Failure>>,
    /// Set before the driver returns because it was told to.
    stopping: Arc<AtomicBool>,
    /// What the workers have no room for yet, in order. While either holds
    /// something the driver takes on nothing new; see [`Driver::busy`].
    log_backlog: VecDeque<LogJob>,
    machine_backlog: VecDeque<MachineJob>,
    refused_snapshot: u64,
    foreign: Option<NodeId>,
}

impl<T: Transport> Driver<T> {
    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    async fn run(mut self, mut input: mpsc::Receiver<Input>, mut done: mpsc::Receiver<Done>) {
        let mut ticks = tokio::time::interval(self.options.tick);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut out = Vec::new();
        self.after(&mut out);
        let stopped = loop {
            tokio::select! {
                biased;
                Some(done) = done.recv() => self.on_done(done, &mut out),
                _ = ticks.tick() => self.on_tick(&mut out),
                received = input.recv() => match received {
                    Some(Input::Shutdown { reply }) => break Some(reply),
                    Some(received) if self.busy() && !matches!(received, Input::Status { .. }) => {
                        Self::put_off(received);
                    }
                    Some(received) => self.on_input(received, &mut out),
                    None => break None,
                },
            }
            self.after(&mut out);
        };
        self.stopping.store(true, Ordering::Release);
        // Leave the state machine durable so a restart replays nothing.
        if self.healthy && self.machine.send(MachineJob::Sync).await.is_ok() {
            while let Some(done) = done.recv().await {
                if matches!(done, Done::Synced { .. }) {
                    break;
                }
            }
        }
        drop(stopped);
    }

    /// Carries out what the core asked for, until it asks for nothing more.
    fn after(&mut self, out: &mut Vec<Effect>) {
        loop {
            self.hand_over(out);
            if out.is_empty() {
                break;
            }
            // First, so that what is sent to a new member has somewhere to go.
            if *self.raft.membership() != self.membership {
                self.membership = self.raft.membership().clone();
                self.transport.set_members(&self.membership);
            }
            for effect in std::mem::take(out) {
                self.effect(effect, out);
            }
        }
        let refused = self.raft.refused_snapshot_bytes();
        if refused != self.refused_snapshot {
            self.refused_snapshot = refused;
            tracing::error!(
                node = self.options.core.id,
                bytes = refused,
                max = self.options.core.max_snapshot_bytes,
                "refused an image of the state from the leader: longer than this server \
                 takes, or than the leader said it was"
            );
        }
        let foreign = self.raft.foreign();
        if let Some((leader, index)) = foreign.filter(|(leader, _)| self.foreign != Some(*leader)) {
            tracing::error!(
                node = self.options.core.id,
                index,
                "this server does not follow the leader {leader:016x}: the two hold different \
                 states, and one of them lacks objects. Keep both data directories, look at the \
                 objects on each server, and go on from the one that has them"
            );
        }
        self.foreign = foreign.map(|(leader, _)| leader);
        if self.raft.set_back() {
            self.fail(Part::SetBack, &RecoverError::SetBack.to_string(), out);
        }
    }

    /// Whether a worker has not taken everything it was given. A slow disk
    /// is no fault: the driver then takes on nothing that would make more
    /// work, so that what waits stays bounded, and goes on where it was
    /// when the worker has caught up. Heartbeats do not wait for it.
    fn busy(&self) -> bool {
        !self.log_backlog.is_empty() || !self.machine_backlog.is_empty()
    }

    /// Answers what came in while a worker is behind without taking it on.
    /// A message is dropped as the network might have dropped it, and its
    /// sender repeats it; everyone else is told to come back.
    fn put_off(input: Input) {
        match input {
            Input::Propose { reply, .. } => {
                let _ = reply.send(Err(ProposeError::Busy));
            }
            Input::Read { reply } => {
                let _ = reply.send(Err(ReadError::Busy));
            }
            Input::Change { reply, .. } => {
                let _ = reply.send(Err(ChangeError::Rejected(Rejected::Busy)));
            }
            Input::Transfer { reply, .. } => {
                let _ = reply.send(Err(Rejected::Busy));
            }
            Input::Export { reply } => {
                let _ = reply.send(Err(MachineError::new("state machine is busy")));
            }
            Input::Status { .. } | Input::Message { .. } | Input::Shutdown { .. } => {}
        }
    }

    /// Gives the workers what waits for them, as far as they have room.
    /// Only a worker that is gone is a failure.
    fn hand_over(&mut self, out: &mut Vec<Effect>) {
        while let Some(job) = self.log_backlog.pop_front() {
            match self.log.try_send(job) {
                Ok(()) => {}
                Err(std::sync::mpsc::TrySendError::Full(job)) => {
                    self.log_backlog.push_front(job);
                    break;
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                    self.log_backlog.clear();
                    self.unhealthy("the log thread ended", out);
                }
            }
        }
        while let Some(job) = self.machine_backlog.pop_front() {
            match self.machine.try_send(job) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(job)) => {
                    self.machine_backlog.push_front(job);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.machine_backlog.clear();
                    self.unhealthy("the state machine task ended", out);
                }
            }
        }
    }

    fn effect(&mut self, effect: Effect, out: &mut Vec<Effect>) {
        let mut machine = |job: MachineJob| self.machine_backlog.push_back(job);
        match effect {
            Effect::Send { to, message } => self.transport.send(to, message),
            Effect::Save(save) => self.log_backlog.push_back(LogJob::Save(Box::new(save))),
            Effect::Load {
                token,
                from,
                to,
                max_bytes,
            } => self.log_backlog.push_back(LogJob::Load {
                token,
                from,
                to,
                max_bytes,
            }),
            Effect::Apply(entries) => machine(MachineJob::Apply(entries)),
            Effect::SnapshotOpen { to } => machine(MachineJob::SnapshotOpen { to }),
            Effect::SnapshotRead {
                to,
                offset,
                max_bytes,
            } => machine(MachineJob::SnapshotRead {
                to,
                offset,
                max_bytes,
            }),
            Effect::SnapshotClose { to } => machine(MachineJob::SnapshotClose { to }),
            Effect::SnapshotWrite { offset, data, .. } => {
                machine(MachineJob::SnapshotWrite { offset, data });
            }
            Effect::SnapshotInstall(meta) => {
                machine(MachineJob::SnapshotInstall {
                    index: meta.index,
                    state: meta.state,
                });
            }
            Effect::ReadReady { id, index } => {
                if let Some((_, _, waiters)) = self.read_inflight.take_if(|read| read.0 == id) {
                    self.read_ready
                        .extend(waiters.into_iter().map(|reply| (index, reply)));
                    self.release_reads();
                    self.next_read(out);
                }
            }
            Effect::ReadFailed { id } => {
                if let Some((_, _, waiters)) = self.read_inflight.take_if(|read| read.0 == id) {
                    for reply in waiters {
                        let _ = reply.send(Err(ReadError::NoLeader));
                    }
                    self.next_read(out);
                }
            }
            Effect::Leadership(leadership) => {
                self.leadership.send_replace(leadership);
            }
        }
    }

    fn unhealthy(&mut self, why: &str, out: &mut Vec<Effect>) {
        self.fail(Part::Storage, why, out);
    }

    /// The one way a member fails for good: its log store or its state
    /// machine returned an error, the thread or task that runs one of them
    /// is gone, or its disk is one from before. Slowness never leads here.
    fn fail(&mut self, part: Part, why: &str, out: &mut Vec<Effect>) {
        if self.healthy {
            self.healthy = false;
            tracing::error!(
                node = self.options.core.id,
                why,
                "consensus storage failed; stepping down"
            );
            self.failure.send_if_modified(|failure| {
                failure.is_none() && {
                    *failure = Some(Failure {
                        part,
                        why: why.to_owned(),
                    });
                    true
                }
            });
            self.raft.storage_failed(self.now(), out);
        }
    }

    fn on_tick(&mut self, out: &mut Vec<Effect>) {
        let now = self.now();
        self.raft.tick(now, out);
        if let Some((id, since, _)) = &self.read_inflight
            && since.elapsed() > self.options.request_timeout
        {
            out.push(Effect::ReadFailed { id: *id });
        }
        self.waiters.retain(|_, (_, waiter)| match waiter {
            Waiter::Propose(reply) => !reply.is_closed(),
            Waiter::Change(reply) => !reply.is_closed(),
        });
        // A state machine that waits applies nothing that would let go of who gave up.
        self.release_reads();
        let overdue = self
            .dirty_since
            .is_some_and(|since| since.elapsed() >= self.options.sync_interval);
        let large =
            self.raft.log_bytes() > self.options.compact_above_bytes && self.applied > self.synced;
        if self.healthy && !self.syncing && (overdue || large) {
            self.syncing = self.machine.try_send(MachineJob::Sync).is_ok();
        }
    }

    fn leader_hint(&self) -> Option<(NodeId, String)> {
        let leader = self.raft.leadership().leader?;
        let member = self.raft.membership().members.get(&leader)?;
        Some((leader, member.address.clone()))
    }

    fn on_input(&mut self, input: Input, out: &mut Vec<Effect>) {
        let now = self.now();
        match input {
            Input::Propose { term, data, reply } => {
                if self.waiters.len() >= self.options.max_waiters {
                    let _ = reply.send(Err(ProposeError::Busy));
                    return;
                }
                match self.raft.propose(now, term, data, out) {
                    Ok((index, term)) => {
                        self.waiters.insert(index, (term, Waiter::Propose(reply)));
                    }
                    Err(rejected) => {
                        let _ = reply.send(Err(match rejected {
                            Rejected::Busy => ProposeError::Busy,
                            Rejected::TooLarge => ProposeError::TooLarge,
                            Rejected::Failed => ProposeError::Unhealthy,
                            Rejected::NotReady => ProposeError::Lost,
                            _ => ProposeError::NotLeader {
                                leader: self.leader_hint(),
                            },
                        }));
                    }
                }
            }
            Input::Read { reply } => {
                if self.read_queued.len() >= self.options.max_waiters {
                    let _ = reply.send(Err(ReadError::Busy));
                    return;
                }
                self.read_queued.push(reply);
                self.next_read(out);
            }
            Input::Change {
                change,
                forward,
                reply,
            } => match self.raft.change_membership(now, change.clone(), out) {
                Ok(_) if matches!(change, Change::MayRemove { .. }) => {
                    let _ = reply.send(Ok(()));
                }
                Ok((index, term)) => {
                    self.waiters.insert(index, (term, Waiter::Change(reply)));
                }
                Err(Rejected::NotLeader { .. }) => match self.leader_hint() {
                    Some((_, address)) if forward => {
                        let transport = self.transport.clone();
                        let timeout = self.options.request_timeout;
                        tokio::spawn(async move {
                            let asked =
                                tokio::time::timeout(timeout, transport.request(&address, change));
                            let _ = reply.send(match asked.await {
                                Ok(Ok(Reply::Done)) => Ok(()),
                                Ok(Ok(Reply::NotLeader { leader })) => {
                                    Err(ChangeError::NotLeader { leader })
                                }
                                Ok(Ok(Reply::Refused(rejected))) => {
                                    Err(ChangeError::Rejected(rejected))
                                }
                                Ok(Ok(Reply::Unknown)) => Err(ChangeError::Unknown),
                                Ok(Err(e)) => Err(e.into()),
                                Err(_) => Err(TransportError::Timeout.into()),
                            });
                        });
                    }
                    leader => {
                        let _ = reply.send(Err(ChangeError::NotLeader { leader }));
                    }
                },
                Err(rejected) => {
                    let _ = reply.send(Err(ChangeError::Rejected(rejected)));
                }
            },
            Input::Transfer { to, reply } => {
                let _ = reply.send(match to.or_else(|| self.raft.heir()) {
                    Some(target) => self.raft.transfer(now, target, out),
                    None => Err(Rejected::NotVoter),
                });
            }
            Input::Status { reply } => {
                let mut status = self.raft.status();
                status.failed |= !self.healthy;
                let _ = reply.send(status);
            }
            Input::Export { reply } => {
                if let Err(
                    mpsc::error::TrySendError::Full(MachineJob::Export { reply })
                    | mpsc::error::TrySendError::Closed(MachineJob::Export { reply }),
                ) = self.machine.try_send(MachineJob::Export { reply })
                {
                    let _ = reply.send(Err(MachineError::new("state machine is busy")));
                }
            }
            Input::Message { from, message } => self.raft.step(now, from, message, out),
            Input::Shutdown { .. } => {}
        }
    }

    fn next_read(&mut self, out: &mut Vec<Effect>) {
        if self.read_inflight.is_none() && !self.read_queued.is_empty() {
            self.read_id += 1;
            let waiters = std::mem::take(&mut self.read_queued);
            self.read_inflight = Some((self.read_id, Instant::now(), waiters));
            self.raft.read_index(self.now(), self.read_id, out);
        }
    }

    fn release_reads(&mut self) {
        let applied = self.applied;
        for (index, reply) in std::mem::take(&mut self.read_ready) {
            if index <= applied {
                let _ = reply.send(Ok(index));
            } else if !reply.is_closed() {
                self.read_ready.push((index, reply));
            }
        }
    }

    fn on_done(&mut self, done: Done, out: &mut Vec<Effect>) {
        let now = self.now();
        match done {
            Done::Saved {
                generation,
                result: Ok(()),
            } => self.raft.saved(now, generation, out),
            Done::Saved { result: Err(e), .. } | Done::Loaded { result: Err(e), .. } => {
                self.unhealthy(&e.to_string(), out);
            }
            Done::Loaded {
                token,
                result: Ok(entries),
            } => self.raft.loaded(now, token, entries, out),
            Done::Applied { terms, result } => {
                for (index, term) in &terms {
                    if let Some((proposed, waiter)) = self.waiters.remove(index) {
                        waiter.resolve(*index, Some(proposed == *term));
                    }
                }
                if let Some((last, _)) = terms.last() {
                    self.applied = *last;
                    self.dirty_since.get_or_insert_with(Instant::now);
                }
                match result {
                    Ok(()) => self.raft.applied(now, self.applied, out),
                    Err(e) => self.unhealthy(&e.to_string(), out),
                }
                self.release_reads();
            }
            Done::SnapshotOpened { to, opened } => {
                self.raft.snapshot_opened(now, to, opened, out);
            }
            Done::SnapshotChunk { to, offset, chunk } => {
                self.raft.snapshot_chunk(now, to, offset, chunk, out);
            }
            Done::SnapshotWritten { result } => {
                // No fault of what this server has promised to keep: the
                // leader starts over, and there may be room by then.
                if let Err(error) = &result {
                    tracing::warn!(
                        node = self.options.core.id,
                        %error,
                        "cannot stage the image of the state the leader sends"
                    );
                }
                self.raft.snapshot_written(now, result.is_ok(), out);
            }
            // The log says that an image was being installed, and must go on
            // saying so: the state may be the old one or the new one, and
            // recovery needs to know what the new one stands for.
            Done::SnapshotInstalled {
                result: Err(InstallError::Storage(e)),
                ..
            } => self.unhealthy(&e.to_string(), out),
            Done::SnapshotInstalled { index, result } => {
                if let Err(error) = &result {
                    tracing::error!(node = self.options.core.id, index, %error);
                } else {
                    self.applied = index;
                    self.synced = index;
                    // The entries these waited for were replaced unseen.
                    let later = self.waiters.split_off(&(index.saturating_add(1)));
                    for (index, (_, waiter)) in std::mem::replace(&mut self.waiters, later) {
                        waiter.resolve(index, None);
                    }
                }
                let before = self.raft.held();
                self.raft.snapshot_installed(now, result.is_ok(), out);
                let after = self.raft.held().filter(|_| result.is_ok());
                if let Some(((at, own), (index, taken))) = before.zip(after) {
                    tracing::warn!(
                        node = self.options.core.id,
                        "this server took the state of the leader in place of its own: state \
                         {own} after entry {at} is gone, {taken} after entry {index} is there. \
                         That is usual for a server that was behind. If another server was set \
                         back to an earlier disk, look whether objects are missing"
                    );
                }
                if matches!(result, Err(InstallError::Foreign(_))) {
                    self.raft.foreign_image();
                }
                self.release_reads();
            }
            Done::Synced { result } => {
                self.syncing = false;
                match result {
                    Ok(index) => {
                        self.synced = index;
                        self.dirty_since = (self.applied > index).then(Instant::now);
                        if self.raft.log_bytes() > self.options.compact_above_bytes
                            && let Some(target) =
                                self.raft.compaction_target(self.options.keep_bytes, index)
                        {
                            self.raft.compact(now, target, out);
                        }
                    }
                    Err(e) => self.unhealthy(&e.to_string(), out),
                }
            }
            Done::Exported {
                index,
                source,
                reply,
            } => {
                let _ = reply.send(match self.raft.snapshot_meta(index) {
                    Some(meta) => Ok(Export { meta, source }),
                    None => Err(MachineError::new(
                        "the log no longer covers the exported index",
                    )),
                });
            }
        }
    }
}
