//! Runs a [`Raft`] core against real time, a log store, a state machine and
//! a transport. The core is driven from one task; the log store has a thread
//! of its own, so a slow sync never delays a heartbeat, and the state machine
//! has a task of its own that takes its work strictly in order.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::core::{
    Change, Config, Effect, Leadership, Load, Raft, RecoverError, Recovered, Rejected, Save, Status,
};
use crate::entry::{Entry, Index, Membership, NodeId, Payload, SnapshotMeta, Term};
use crate::machine::{MachineError, SnapshotSink, SnapshotSource, StateMachine};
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
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Machine(#[from] MachineError),
    #[error(transparent)]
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
        index: Option<Index>,
    },
    SnapshotChunk {
        to: NodeId,
        offset: u64,
        chunk: Option<(Bytes, bool)>,
    },
    SnapshotWritten {
        ok: bool,
    },
    SnapshotInstalled {
        index: Index,
        ok: bool,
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
    Save(Save),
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
    },
    Sync,
    Export {
        reply: oneshot::Sender<Result<Export, MachineError>>,
    },
}

/// A running consensus member. Clones share it.
#[derive(Clone)]
pub struct Node {
    id: NodeId,
    input: mpsc::Sender<Input>,
    leadership: watch::Receiver<Leadership>,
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
        let (log_tx, log_rx) = std::sync::mpsc::sync_channel::<LogJob>(64);
        let (loaded_tx, loaded_rx) = oneshot::channel();
        let log_done = done_tx.clone();
        std::thread::Builder::new()
            .name("consensus-log".into())
            .spawn(move || {
                let _ = loaded_tx.send(log.load());
                log_thread(log, &log_rx, &log_done);
            })
            .map_err(StartError::Thread)?;
        let recovered: Recovered = loaded_rx
            .await
            .map_err(|_| StorageError::Engine("log storage stopped".into()))??;
        let applied = machine.durable().await?;
        let id = options.core.id;
        let raft = Raft::new(options.core.clone(), recovered, applied, 0)?;
        let (machine_tx, machine_rx) = mpsc::channel(64);
        tokio::spawn(machine_task(machine, machine_rx, done_tx));
        let (input_tx, input_rx) = mpsc::channel(options.queue);
        let (leadership_tx, leadership_rx) = watch::channel(raft.leadership());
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
        };
        tokio::spawn(driver.run(input_rx, done_rx));
        Ok(Self {
            id,
            input: input_tx,
            leadership: leadership_rx,
            request_timeout,
        })
    }

    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Replicates `command` and returns its log index once it is committed
    /// and applied on this server.
    pub async fn propose(&self, command: Bytes) -> Result<Index, ProposeError> {
        let (reply, result) = oneshot::channel();
        self.input
            .try_send(Input::Propose {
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
    pub async fn add_learner(&self, id: NodeId, address: String) -> Result<(), ChangeError> {
        self.change(Change::AddLearner { id, address }, true).await
    }

    /// Makes a learner that has caught up a voter.
    pub async fn promote(&self, id: NodeId) -> Result<(), ChangeError> {
        self.change(Change::Promote { id }, true).await
    }

    /// Removes a member. The leader cannot remove itself: it hands
    /// leadership over first and reports [`ChangeError::NotLeader`].
    pub async fn remove(&self, id: NodeId) -> Result<(), ChangeError> {
        match self.change(Change::Remove { id }, true).await {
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
        match self.change(change, false).await {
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

    /// Hands leadership to `to`, or to the voter that lags least, and
    /// returns once this server no longer leads. For shutdown and upgrade.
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
    /// over; call [`transfer_leadership`](Self::transfer_leadership) first.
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
                    result = machine.apply(entry.index, command).await;
                    if result.is_err() {
                        break;
                    }
                    terms.push((entry.index, entry.term));
                }
                Done::Applied { terms, result }
            }
            MachineJob::SnapshotOpen { to } => match machine.snapshot().await {
                Ok((index, source)) => {
                    sources.insert(to, source);
                    Done::SnapshotOpened {
                        to,
                        index: Some(index),
                    }
                }
                Err(_) => Done::SnapshotOpened { to, index: None },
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
                if offset == 0 {
                    sink = machine.sink().ok();
                }
                let ok = sink.as_mut().is_some_and(|sink| sink.write(data).is_ok());
                if !ok {
                    sink = None;
                }
                Done::SnapshotWritten { ok }
            }
            MachineJob::SnapshotInstall { index } => {
                let ok = match sink.take() {
                    Some(image) => machine.install(index, image).await.is_ok(),
                    None => false,
                };
                Done::SnapshotInstalled { index, ok }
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
                    Some(received) => self.on_input(received, &mut out),
                    None => break None,
                },
            }
            self.after(&mut out);
        };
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
        while !out.is_empty() {
            // First, so that what is sent to a new member has somewhere to go.
            if *self.raft.membership() != self.membership {
                self.membership = self.raft.membership().clone();
                self.transport.set_members(&self.membership);
            }
            for effect in std::mem::take(out) {
                self.effect(effect, out);
            }
        }
    }

    fn effect(&mut self, effect: Effect, out: &mut Vec<Effect>) {
        let machine = |job: MachineJob| self.machine.try_send(job).is_ok();
        let delivered = match effect {
            Effect::Send { to, message } => {
                self.transport.send(to, message);
                true
            }
            Effect::Save(save) => self.log.try_send(LogJob::Save(save)).is_ok(),
            Effect::Load {
                token,
                from,
                to,
                max_bytes,
            } => self
                .log
                .try_send(LogJob::Load {
                    token,
                    from,
                    to,
                    max_bytes,
                })
                .is_ok(),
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
                machine(MachineJob::SnapshotWrite { offset, data })
            }
            Effect::SnapshotInstall(meta) => {
                machine(MachineJob::SnapshotInstall { index: meta.index })
            }
            Effect::ReadReady { id, index } => {
                if let Some((_, _, waiters)) = self.read_inflight.take_if(|read| read.0 == id) {
                    self.read_ready
                        .extend(waiters.into_iter().map(|reply| (index, reply)));
                    self.release_reads();
                    self.next_read(out);
                }
                true
            }
            Effect::ReadFailed { id } => {
                if let Some((_, _, waiters)) = self.read_inflight.take_if(|read| read.0 == id) {
                    for reply in waiters {
                        let _ = reply.send(Err(ReadError::NoLeader));
                    }
                    self.next_read(out);
                }
                true
            }
            Effect::Leadership(leadership) => {
                self.leadership.send_replace(leadership);
                true
            }
        };
        if !delivered {
            self.unhealthy("a worker stopped or fell behind", out);
        }
    }

    fn unhealthy(&mut self, why: &str, out: &mut Vec<Effect>) {
        if self.healthy {
            self.healthy = false;
            tracing::error!(
                node = self.options.core.id,
                why,
                "consensus storage failed; stepping down"
            );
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
            Input::Propose { data, reply } => {
                if self.waiters.len() >= self.options.max_waiters {
                    let _ = reply.send(Err(ProposeError::Busy));
                    return;
                }
                // Whoever proposes built the command on this server's state,
                // which is complete only once the leader is ready.
                let leadership = self.raft.leadership();
                if leadership.leader == Some(self.options.core.id) && !leadership.is_leader {
                    let _ = reply.send(Err(ProposeError::NotLeader { leader: None }));
                    return;
                }
                match self.raft.propose(now, data, out) {
                    Ok((index, term)) => {
                        self.waiters.insert(index, (term, Waiter::Propose(reply)));
                    }
                    Err(rejected) => {
                        let _ = reply.send(Err(match rejected {
                            Rejected::Busy => ProposeError::Busy,
                            Rejected::TooLarge => ProposeError::TooLarge,
                            Rejected::Failed => ProposeError::Unhealthy,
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
                let status = self.raft.status();
                let target = to.or_else(|| {
                    status
                        .matched
                        .iter()
                        .filter(|(id, _)| status.membership.is_voter(*id))
                        .max_by_key(|(_, matched)| *matched)
                        .map(|(id, _)| *id)
                });
                let _ = reply.send(match target {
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
            Done::SnapshotOpened { to, index } => self.raft.snapshot_opened(now, to, index, out),
            Done::SnapshotChunk { to, offset, chunk } => {
                self.raft.snapshot_chunk(now, to, offset, chunk, out);
            }
            Done::SnapshotWritten { ok } => self.raft.snapshot_written(now, ok, out),
            Done::SnapshotInstalled { index, ok } => {
                if ok {
                    self.applied = index;
                    self.synced = index;
                    // The entries these waited for were replaced unseen.
                    let later = self.waiters.split_off(&(index.saturating_add(1)));
                    for (index, (_, waiter)) in std::mem::replace(&mut self.waiters, later) {
                        waiter.resolve(index, None);
                    }
                }
                self.raft.snapshot_installed(now, ok, out);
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
