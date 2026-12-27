//! The Raft protocol as a pure state machine: time, messages and the
//! completion of disk and state-machine work come in, [`Effect`]s come out.
//! Nothing here blocks, reads a clock or touches a file.
//!
//! Membership changes one server at a time; a leader accepts a change only
//! after an entry of its own term is committed and no other change is
//! pending, so the quorums of consecutive memberships always overlap.

mod log;
mod progress;

use std::collections::{BTreeSet, VecDeque};

use bytes::Bytes;

use self::log::Log;
use self::progress::{Flow, Leader, Progress, Read, Snap};
use crate::entry::{
    Digest, Entry, Index, KeyPin, Member, Membership, NodeId, Payload, SnapshotMeta, Term,
};
use crate::message::{Held, MAX_TERM, Message};

/// Protocol constants. Times are milliseconds on the caller's monotonic clock.
#[derive(Clone, Debug)]
pub struct Config {
    pub id: NodeId,
    /// A leader announces itself this often. Heartbeats never wait for disk.
    pub heartbeat_ms: u64,
    /// A follower that heard no leader for a random time in
    /// `election_min_ms..election_max_ms` asks for votes. The node adds three
    /// times its slowest recent log write to both, so a disk that takes
    /// seconds to sync stretches elections instead of failing them.
    pub election_min_ms: u64,
    pub election_max_ms: u64,
    /// Entry bytes in one append message; one entry always fits.
    pub max_message_bytes: usize,
    /// Entry bytes sent to one follower and not yet acknowledged.
    pub window_bytes: usize,
    /// Payload bytes kept in memory for entries that are durable and applied.
    pub cache_bytes: usize,
    /// Entry bytes that may wait for the local disk or state machine. Beyond
    /// it a leader refuses proposals and a follower ignores appends.
    pub max_pending_bytes: usize,
    pub max_entry_bytes: usize,
    pub snapshot_chunk_bytes: usize,
    /// The largest image of the state this server takes from a leader. A
    /// leader says how long the image is before it sends it; a longer one
    /// is not begun, and no byte beyond what was said is taken.
    pub max_snapshot_bytes: u64,
    /// A follower may take this long to install a fully received snapshot.
    pub install_timeout_ms: u64,
    /// Read barriers waiting for a heartbeat round.
    pub max_reads: usize,
    /// A learner is promoted only when it trails by at most this many bytes.
    pub promote_lag_bytes: u64,
    pub seed: u64,
}

impl Config {
    pub fn new(id: NodeId, seed: u64) -> Self {
        Self {
            id,
            heartbeat_ms: 250,
            election_min_ms: 2500,
            election_max_ms: 5000,
            max_message_bytes: 1 << 20,
            window_bytes: 4 << 20,
            cache_bytes: 16 << 20,
            max_pending_bytes: 16 << 20,
            max_entry_bytes: 8 << 20,
            snapshot_chunk_bytes: 512 << 10,
            max_snapshot_bytes: 8 << 30,
            install_timeout_ms: 600_000,
            max_reads: 1024,
            promote_lag_bytes: 1 << 20,
            seed,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardState {
    pub term: Term,
    pub vote: Option<NodeId>,
}

/// One atomic, durable write to the log store. Steps in field order:
/// entries above `truncate_after` go, `entries` are written, entries up to
/// `floor.index` go.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Save {
    pub generation: u64,
    pub hard: Option<HardState>,
    pub truncate_after: Option<Index>,
    pub entries: Vec<Entry>,
    pub floor: Option<SnapshotMeta>,
    /// Sets or clears the record that a snapshot is about to replace the state.
    pub intent: Option<Option<SnapshotMeta>>,
}

/// What a log store holds after a restart.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    pub hard: HardState,
    pub floor: SnapshotMeta,
    /// Term, size and state of every entry above the floor, in order.
    pub entries: Vec<(Term, u32, Digest)>,
    /// Membership entries above the floor.
    pub memberships: Vec<(Index, Membership)>,
    pub intent: Option<SnapshotMeta>,
}

impl Recovered {
    /// The state at `index`, as far as the log knows it.
    pub fn state(&self, index: Index) -> Option<Digest> {
        let Some(above) = index.checked_sub(self.floor.index.saturating_add(1)) else {
            return (index == self.floor.index).then_some(self.floor.state);
        };
        let entry = self.entries.get(usize::try_from(above).ok()?)?;
        Some(entry.2)
    }
}

/// What to do about a server whose log and state do not belong together.
const KEEP: &str = "It takes no part in the control plane. Keep the data directory: it may hold what \
     the others lack. Ask the servers that serve for the objects you know. Only when they have \
     them all, remove this server there (`vibernetes member list`, `vibernetes member remove <id>`) \
     and join it again from an empty data directory";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Load {
    Apply,
    Peer(NodeId),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Leadership {
    pub term: Term,
    pub leader: Option<NodeId>,
    /// See [`Status::foreign`].
    pub foreign: Option<(NodeId, Index)>,
    /// This server leads and has applied everything earlier leaders committed.
    pub is_leader: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Send {
        to: NodeId,
        message: Message,
    },
    /// Answer with [`Raft::saved`]; one is outstanding at a time.
    Save(Save),
    /// Read entries `from..=to` from the log store, as many as fit
    /// `max_bytes` but at least one, and answer with [`Raft::loaded`].
    Load {
        token: Load,
        from: Index,
        to: Index,
        max_bytes: usize,
    },
    /// Committed entries in order; answer with [`Raft::applied`].
    Apply(Vec<Entry>),
    /// Open a snapshot of the state machine for `to`; answer with
    /// [`Raft::snapshot_opened`].
    SnapshotOpen {
        to: NodeId,
    },
    /// Answer with [`Raft::snapshot_chunk`].
    SnapshotRead {
        to: NodeId,
        offset: u64,
        max_bytes: usize,
    },
    SnapshotClose {
        to: NodeId,
    },
    /// A chunk to stage; `offset` 0 starts over. Answer with
    /// [`Raft::snapshot_written`].
    SnapshotWrite {
        meta: SnapshotMeta,
        offset: u64,
        data: Bytes,
        done: bool,
    },
    /// Replace the state machine with the staged snapshot, after applies
    /// already handed out. Answer with [`Raft::snapshot_installed`].
    SnapshotInstall(SnapshotMeta),
    ReadReady {
        id: u64,
        index: Index,
    },
    ReadFailed {
        id: u64,
    },
    Leadership(Leadership),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Rejected {
    #[error("not the leader")]
    NotLeader { leader: Option<NodeId> },
    #[error("too much work waiting for disk or state machine")]
    Busy,
    #[error("entry larger than the limit")]
    TooLarge,
    #[error("leadership is being transferred")]
    Transferring,
    #[error("log storage failed")]
    Failed,
    #[error("no entry of the current term is committed yet")]
    NotReady,
    #[error("another membership change is not committed yet")]
    ChangeInProgress,
    #[error("unknown member")]
    UnknownMember,
    #[error("already a member")]
    AlreadyMember,
    #[error("removed; a server joins again under a new id")]
    Removed,
    #[error("the learner has not caught up")]
    NotCaughtUp,
    #[error("the leader cannot remove itself; transfer leadership first")]
    IsLeader,
    #[error("not a voter")]
    NotVoter,
    #[error(
        "without it no majority of the voters that are left answers; silent: {}",
        hex(silent)
    )]
    NoMajority { silent: Vec<NodeId> },
}

fn hex(ids: &[NodeId]) -> String {
    let ids: Vec<_> = ids.iter().map(|id| format!("{id:016x}")).collect();
    ids.join(", ")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    AddLearner {
        id: NodeId,
        address: String,
        /// Pins the key the server proves itself with from then on.
        key: KeyPin,
    },
    Promote {
        id: NodeId,
    },
    Remove {
        id: NodeId,
    },
    /// Changes nothing, and is refused where the removal would be.
    MayRemove {
        id: NodeId,
    },
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecoverError {
    #[error(
        "this server does not hold the log that its state goes on in: the state is at entry \
         {applied}, and the log ends at {last}. {KEEP}"
    )]
    StateAhead { applied: Index, last: Index },
    #[error(
        "this server does not hold the state that its log goes on from: the state is at entry \
         {applied}, and the log goes on from {floor}. {KEEP}"
    )]
    StateBehind { applied: Index, floor: Index },
    #[error(
        "this server does not hold the state that its log goes on from: at entry {applied} it is \
         another. {KEEP}"
    )]
    OtherState { applied: Index },
    #[error(
        "this server confirmed entries to the leader that its data directory does not hold: the \
         directory is a copy from before, or the disk lost what it had written. {KEEP}"
    )]
    SetBack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Follower,
    PreCandidate,
    Candidate,
    Leader,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub id: NodeId,
    pub term: Term,
    pub role: Role,
    pub leader: Option<NodeId>,
    pub commit: Index,
    pub applied: Index,
    pub first_index: Index,
    pub last_index: Index,
    pub log_bytes: u64,
    pub buffered_bytes: usize,
    pub membership: Membership,
    /// The length of the longest image of the state a leader offered and
    /// this server refused as beyond its bound or its own announcement;
    /// zero if none was.
    pub refused_snapshot_bytes: u64,
    /// On the leader: what each other member is known to hold.
    pub matched: Vec<(NodeId, Index)>,
    pub failed: bool,
    /// The leader this server does not follow, because their states differ,
    /// and the entry it saw that at.
    pub foreign: Option<(NodeId, Index)>,
    /// Whether this server heard of no leader for longer than any follower
    /// waits before it calls an election.
    pub leaderless: bool,
}

struct Ticket {
    generation: u64,
    last: Index,
    started: u64,
}

/// One piece of an image a leader sends, with the length of the whole.
struct Chunk {
    size: u64,
    offset: u64,
    data: Bytes,
    done: bool,
}

struct Incoming {
    meta: SnapshotMeta,
    size: u64,
    next: u64,
    writing: Option<(u64, bool)>,
}

pub struct Raft {
    cfg: Config,
    rng: u64,
    now: u64,
    term: Term,
    vote: Option<NodeId>,
    role: Role,
    leader: Option<NodeId>,
    lead: Option<Leader>,
    votes: BTreeSet<NodeId>,
    /// The save that makes this candidate's vote for itself durable. Until
    /// then the vote does not count: a leader that could forget its term
    /// would reuse it after a restart.
    own_vote_at: Option<u64>,
    log: Log,
    commit: Index,
    applied: Index,
    applying: Option<Index>,
    loading_apply: bool,
    persisted: Index,
    membership: Membership,
    /// Membership entries above the floor, ascending.
    memberships: VecDeque<(Index, Membership)>,
    floor_membership: Membership,
    /// See [`SnapshotMeta::origin`].
    origin: Digest,

    hard_dirty: bool,
    /// First index not yet handed to a save.
    unstable: Index,
    truncate: Option<Index>,
    floor_dirty: bool,
    intent_dirty: Option<Option<SnapshotMeta>>,
    ticket: Option<Ticket>,
    saves_issued: u64,
    saves_done: u64,
    /// Messages that promise something a save must make true first.
    held: VecDeque<(u64, NodeId, Message)>,
    slow_ms: u64,

    election_deadline: u64,
    last_contact: u64,
    /// When a leader was last known.
    led_at: u64,
    incoming: Option<Incoming>,
    /// The longest image a leader offered that this server did not take.
    oversized: u64,
    /// A received snapshot waiting for its intent record, then for the install.
    installing: Option<(SnapshotMeta, Option<u64>)>,
    /// Who sent the image that is installed or was last, and in which term.
    image_from: Option<(Term, NodeId)>,
    failed: bool,
    /// See [`Raft::set_back`].
    set_back: bool,
    /// The leader of this term whose state is not the one held here.
    foreign: Option<(Term, NodeId, Index)>,
    announced: Leadership,
}

impl Raft {
    /// `applied` is the last entry the state machine holds durably, and
    /// `state` the name of the state it holds.
    pub fn new(
        cfg: Config,
        recovered: Recovered,
        (applied, state): (Index, Digest),
        now: u64,
    ) -> Result<Self, RecoverError> {
        let Recovered {
            hard,
            mut floor,
            mut entries,
            mut memberships,
            intent,
        } = recovered;
        let mut reset = false;
        let mut intent_dirty = None;
        if let Some(meta) = intent {
            intent_dirty = Some(None);
            if applied == meta.index {
                floor = meta;
                entries.clear();
                memberships.clear();
                reset = true;
            }
        }
        let log = Log::new(&floor, entries.into_iter());
        if applied > log.last_index() {
            return Err(RecoverError::StateAhead {
                applied,
                last: log.last_index(),
            });
        }
        if applied < floor.index {
            return Err(RecoverError::StateBehind {
                applied,
                floor: floor.index,
            });
        }
        if log.state(applied) != Some(state) {
            return Err(RecoverError::OtherState { applied });
        }
        let membership = memberships
            .last()
            .map_or_else(|| floor.membership.clone(), |(_, m)| m.clone());
        let mut raft = Self {
            rng: cfg.seed | 1,
            cfg,
            now,
            term: hard.term,
            vote: hard.vote,
            role: Role::Follower,
            leader: None,
            lead: None,
            votes: BTreeSet::new(),
            own_vote_at: None,
            commit: applied,
            applied,
            applying: None,
            loading_apply: false,
            persisted: log.last_index(),
            unstable: log.last_index().saturating_add(1),
            membership,
            memberships: memberships.into(),
            floor_membership: floor.membership,
            origin: floor.origin,
            hard_dirty: false,
            truncate: reset.then_some(floor.index),
            floor_dirty: reset,
            intent_dirty,
            ticket: None,
            saves_issued: 0,
            saves_done: 0,
            held: VecDeque::new(),
            slow_ms: 0,
            election_deadline: 0,
            last_contact: 0,
            led_at: now,
            incoming: None,
            oversized: 0,
            installing: None,
            image_from: None,
            failed: false,
            set_back: false,
            foreign: None,
            announced: Leadership::default(),
            log,
        };
        raft.announced = raft.leadership();
        raft.reset_election();
        Ok(raft)
    }

    pub fn status(&self) -> Status {
        Status {
            id: self.cfg.id,
            term: self.term,
            role: self.role,
            leader: self.leader,
            commit: self.commit,
            applied: self.applied,
            first_index: self.log.floor_index().saturating_add(1),
            last_index: self.log.last_index(),
            log_bytes: self.log_bytes(),
            buffered_bytes: self.log.buffer_bytes(),
            membership: self.membership.clone(),
            refused_snapshot_bytes: self.oversized,
            matched: self
                .lead
                .iter()
                .flat_map(|lead| lead.peers.iter().map(|(id, p)| (*id, p.matched)))
                .collect(),
            failed: self.failed,
            foreign: self.foreign(),
            leaderless: self.leader.is_none()
                && self.foreign.is_none()
                && !self.failed
                && self.now.saturating_sub(self.led_at) > self.patience(),
        }
    }

    /// Whether the leader knows that this server confirmed entries it does not
    /// hold: its disk is one from before. It may have voted since then as
    /// well, so it takes no part any more.
    pub fn set_back(&self) -> bool {
        self.set_back
    }

    #[cfg(test)]
    pub fn vote(&self) -> Option<(Term, NodeId)> {
        Some((self.term, self.vote?))
    }

    #[cfg(test)]
    pub fn last(&self) -> (Term, Index) {
        (self.log.last_term(), self.log.last_index())
    }

    #[cfg(test)]
    pub fn state_at(&self, index: Index) -> Option<Digest> {
        self.log.state(index)
    }

    /// The state this server holds and the entry it is after; none on one
    /// that never held anything.
    pub fn held(&self) -> Option<(Index, Digest)> {
        let state = self.log.state(self.applied)?;
        (!self.blank()).then_some((self.applied, state))
    }

    /// See [`Status::foreign`].
    pub fn foreign(&self) -> Option<(NodeId, Index)> {
        self.foreign.map(|(_, leader, index)| (leader, index))
    }

    /// See [`Status::refused_snapshot_bytes`].
    pub fn refused_snapshot_bytes(&self) -> u64 {
        self.oversized
    }

    pub fn leadership(&self) -> Leadership {
        Leadership {
            term: self.term,
            leader: self.leader,
            foreign: self.foreign(),
            is_leader: self
                .lead
                .as_ref()
                .is_some_and(|lead| self.applied >= lead.first_index),
        }
    }

    pub fn term_at(&self, index: Index) -> Option<Term> {
        self.log.term(index)
    }

    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    /// Bytes of the entries the log still holds.
    pub fn log_bytes(&self) -> u64 {
        self.log.bytes_after(self.log.floor_index())
    }

    /// What a snapshot of the state at `index` replaces.
    pub fn snapshot_meta(&self, index: Index) -> Option<SnapshotMeta> {
        Some(SnapshotMeta {
            index,
            term: self.log.term(index)?,
            state: self.log.state(index)?,
            origin: self.origin,
            terms: self.log.terms(index),
            membership: self.membership_at(index).clone(),
        })
    }

    /// Where the log may be cut so that `keep_bytes` of it stay for followers
    /// that lag, given the state machine holds `durable` durably.
    pub fn compaction_target(&self, keep_bytes: u64, durable: Index) -> Option<Index> {
        let target = self
            .log
            .index_keeping(keep_bytes)
            .min(durable)
            .min(self.applied);
        (target > self.log.floor_index()).then_some(target)
    }

    fn membership_at(&self, index: Index) -> &Membership {
        self.memberships
            .iter()
            .rev()
            .find(|(at, _)| *at <= index)
            .map_or(&self.floor_membership, |(_, m)| m)
    }

    fn random(&mut self, low: u64, high: u64) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        low + self.rng % (high - low).max(1)
    }

    fn reset_election(&mut self) {
        let wait = self.random(self.cfg.election_min_ms, self.cfg.election_max_ms);
        self.election_deadline = self.patience_from(self.now.saturating_add(wait));
    }

    /// A wait stretched by how slow this node's disk has lately been.
    fn patience_from(&self, wait: u64) -> u64 {
        wait.saturating_add(self.slow_ms.saturating_mul(3))
    }

    /// How long an unanswered append or snapshot chunk is given.
    fn patience(&self) -> u64 {
        self.patience_from(self.cfg.election_max_ms)
    }

    fn send(out: &mut Vec<Effect>, to: NodeId, message: Message) {
        out.push(Effect::Send { to, message });
    }

    fn dirty(&self) -> bool {
        self.hard_dirty || self.unstable <= self.log.last_index() || self.truncate.is_some()
    }

    /// Sends once everything decided so far is on disk.
    fn send_durable(&mut self, out: &mut Vec<Effect>, to: NodeId, message: Message) {
        let need = if self.dirty() {
            self.saves_issued + 1
        } else if self.ticket.is_some() {
            self.saves_issued
        } else {
            0
        };
        if need > self.saves_done {
            self.held.push_back((need, to, message));
        } else {
            Self::send(out, to, message);
        }
    }

    // ---- driver entry points -------------------------------------------

    pub fn tick(&mut self, now: u64, out: &mut Vec<Effect>) {
        self.now = now;
        if self.lead.is_some() {
            self.tick_leader(out);
        } else if now >= self.election_deadline {
            if self.can_campaign() {
                self.campaign(true, false, out);
            } else {
                self.reset_election();
            }
        }
        self.flush(out);
    }

    pub fn step(&mut self, now: u64, from: NodeId, message: Message, out: &mut Vec<Effect>) {
        self.now = now;
        if message.term().is_some_and(|term| term > MAX_TERM) {
            return;
        }
        self.on_message(from, message, out);
        self.flush(out);
    }

    /// Appends a command to the leader's log. The entry is committed once it
    /// comes back in an [`Effect::Apply`] with the returned term; an entry of
    /// another term at that index means it was lost.
    /// `term` is the one in which this server led with everything applied
    /// when `data` was made. What was made in another builds on a state that
    /// others may have changed since, and is refused.
    pub fn propose(
        &mut self,
        now: u64,
        term: Term,
        data: Bytes,
        out: &mut Vec<Effect>,
    ) -> Result<(Index, Term), Rejected> {
        self.now = now;
        self.check_proposal(data.len())?;
        if term != self.term || !self.leadership().is_leader {
            return Err(Rejected::NotReady);
        }
        let position = self.append_new(Payload::Command(data));
        self.replicate_all(out);
        self.flush(out);
        Ok(position)
    }

    pub fn change_membership(
        &mut self,
        now: u64,
        change: Change,
        out: &mut Vec<Effect>,
    ) -> Result<(Index, Term), Rejected> {
        self.now = now;
        self.check_proposal(0)?;
        let Some(lead) = &self.lead else {
            return Err(Rejected::NotLeader {
                leader: self.leader,
            });
        };
        if self.commit < lead.first_index {
            return Err(Rejected::NotReady);
        }
        if self
            .memberships
            .back()
            .is_some_and(|(index, _)| *index > self.commit)
        {
            return Err(Rejected::ChangeInProgress);
        }
        let mut next = self.membership.clone();
        let asked_only = matches!(change, Change::MayRemove { .. });
        match change {
            Change::AddLearner { id, address, key } => {
                if next.members.contains_key(&id) {
                    return Err(Rejected::AlreadyMember);
                }
                if next.removed.contains(&id) {
                    return Err(Rejected::Removed);
                }
                next.members.insert(
                    id,
                    Member {
                        address,
                        voter: false,
                        key,
                    },
                );
            }
            Change::Promote { id } => {
                let Some(member) = next.members.get_mut(&id) else {
                    return Err(Rejected::UnknownMember);
                };
                if member.voter {
                    return Err(Rejected::AlreadyMember);
                }
                let progress = lead.peers.get(&id).ok_or(Rejected::UnknownMember)?;
                // A learner that never answered has matched nothing and was heard
                // from never, which must not pass for "close and recent".
                let confirmed = matches!(progress.flow, Flow::Replicate);
                let recent = self.now.saturating_sub(progress.last_ack) < self.cfg.election_min_ms;
                let lag = self.log.bytes_after(progress.matched);
                // Below the floor it needs an image, however short the log is.
                let whole = progress.matched >= self.log.floor_index().max(1);
                if !confirmed || !recent || !whole || lag > self.cfg.promote_lag_bytes {
                    return Err(Rejected::NotCaughtUp);
                }
                member.voter = true;
            }
            Change::Remove { id } | Change::MayRemove { id } => {
                if next.members.remove(&id).is_none() {
                    return Err(Rejected::UnknownMember);
                }
                next.removed.insert(id);
                let left = next.voters().filter(|id| *id != self.cfg.id);
                let silent: Vec<_> = left.filter(|id| !self.answers(*id)).collect();
                if next.voters().count() - silent.len() < next.quorum() {
                    // A new leader does not know yet who answers.
                    let new = now.saturating_sub(lead.since) < self.cfg.election_min_ms;
                    return Err(if new {
                        Rejected::NotReady
                    } else {
                        Rejected::NoMajority { silent }
                    });
                }
                if asked_only {
                    return Ok((self.commit, self.term));
                }
                if id == self.cfg.id {
                    return Err(Rejected::IsLeader);
                }
            }
        }
        let position = self.append_new(Payload::Membership(next));
        self.replicate_all(out);
        self.flush(out);
        Ok(position)
    }

    /// Asks for an index that, once applied locally, makes local reads
    /// linearizable. Answered by [`Effect::ReadReady`] or [`Effect::ReadFailed`].
    pub fn read_index(&mut self, now: u64, id: u64, out: &mut Vec<Effect>) {
        self.now = now;
        if self.lead.is_some() {
            self.register_read(id, None, out);
        } else if let (Some(leader), false) = (self.leader, self.failed) {
            Self::send(out, leader, Message::ReadIndex { id });
        } else {
            out.push(Effect::ReadFailed { id });
        }
        self.flush(out);
    }

    fn answers(&self, id: NodeId) -> bool {
        let peer = self.lead.as_ref().and_then(|lead| lead.peers.get(&id));
        peer.is_some_and(|p| {
            p.heard && self.now.saturating_sub(p.last_ack) < self.cfg.election_min_ms
        })
    }

    /// The voter to hand leadership to: of those that answer, the one that
    /// lags least.
    pub fn heir(&self) -> Option<NodeId> {
        let peers = &self.lead.as_ref()?.peers;
        self.membership
            .voters()
            .filter(|id| self.answers(*id))
            .max_by_key(|id| peers.get(id).map(|p| p.matched))
    }

    /// Hands leadership to `to` once it holds the whole log. Proposals are
    /// refused until the transfer succeeded or an election timeout passed.
    pub fn transfer(
        &mut self,
        now: u64,
        to: NodeId,
        out: &mut Vec<Effect>,
    ) -> Result<(), Rejected> {
        self.now = now;
        let deadline = now.saturating_add(self.patience());
        let last = self.log.last_index();
        let term = self.term;
        let Some(lead) = &mut self.lead else {
            return Err(Rejected::NotLeader {
                leader: self.leader,
            });
        };
        if !self.membership.is_voter(to) || to == self.cfg.id {
            return Err(Rejected::NotVoter);
        }
        let caught_up = lead.peers.get(&to).is_some_and(|p| p.matched == last);
        lead.transfer = Some((to, deadline, caught_up));
        if caught_up {
            Self::send(out, to, Message::TimeoutNow { term });
        } else {
            self.send_append(to, false, out);
        }
        self.flush(out);
        Ok(())
    }

    pub fn saved(&mut self, now: u64, generation: u64, out: &mut Vec<Effect>) {
        self.now = now;
        let Some(ticket) = self.ticket.take_if(|t| t.generation == generation) else {
            return;
        };
        self.saves_done = generation;
        self.persisted = self.persisted.max(ticket.last);
        let took = now.saturating_sub(ticket.started);
        // The wait that is running was chosen for a faster disk.
        let slower = took.saturating_sub(self.slow_ms);
        self.election_deadline = self
            .election_deadline
            .saturating_add(slower.saturating_mul(3));
        self.slow_ms = took.max(self.slow_ms - self.slow_ms / 8);
        while self
            .held
            .front()
            .is_some_and(|(need, ..)| *need <= generation)
        {
            if let Some((_, to, message)) = self.held.pop_front() {
                Self::send(out, to, message);
            }
        }
        if self.role == Role::Candidate
            && self
                .own_vote_at
                .take_if(|need| *need <= generation)
                .is_some()
        {
            self.votes.insert(self.cfg.id);
            if self.has_quorum() {
                self.become_leader(out);
            }
        }
        if let Some((meta, need)) = &mut self.installing
            && need.is_some_and(|need| need <= generation)
        {
            *need = None;
            out.push(Effect::SnapshotInstall(meta.clone()));
        }
        self.advance_commit(out);
        self.flush(out);
    }

    /// The log store failed. The node stops voting, leading and
    /// acknowledging until it is restarted on working storage.
    pub fn storage_failed(&mut self, now: u64, out: &mut Vec<Effect>) {
        self.now = now;
        self.failed = true;
        self.ticket = None;
        self.held.clear();
        if self.role != Role::Follower {
            self.become_follower(self.term, None, out);
        }
        self.flush(out);
    }

    pub fn loaded(&mut self, now: u64, token: Load, entries: Vec<Entry>, out: &mut Vec<Effect>) {
        self.now = now;
        match token {
            Load::Apply => {
                self.loading_apply = false;
                let fits = entries
                    .first()
                    .is_some_and(|e| e.index == self.applied.saturating_add(1))
                    && entries
                        .last()
                        .is_some_and(|e| e.index <= self.commit.min(self.persisted));
                if fits && self.applying.is_none() && self.installing.is_none() {
                    self.applying = entries.last().map(|e| e.index);
                    out.push(Effect::Apply(entries));
                }
            }
            Load::Peer(to) => self.loaded_for_peer(to, entries, out),
        }
        self.flush(out);
    }

    pub fn applied(&mut self, now: u64, index: Index, out: &mut Vec<Effect>) {
        self.now = now;
        if self.applying == Some(index) {
            self.applying = None;
            self.applied = index;
        }
        self.flush(out);
    }

    /// Drops the log up to `index`, which the state machine holds durably.
    pub fn compact(&mut self, now: u64, index: Index, out: &mut Vec<Effect>) {
        self.now = now;
        let index = index.min(self.applied).min(self.persisted);
        if index > self.log.floor_index() && self.installing.is_none() {
            self.floor_membership = self.membership_at(index).clone();
            while self.memberships.front().is_some_and(|(at, _)| *at <= index) {
                self.memberships.pop_front();
            }
            self.log.compact_to(index);
            self.floor_dirty = true;
        }
        self.flush(out);
    }

    /// `opened` is the index the opened snapshot holds and the length of
    /// its image; `None` if opening failed.
    pub fn snapshot_opened(
        &mut self,
        now: u64,
        to: NodeId,
        opened: Option<(Index, u64)>,
        out: &mut Vec<Effect>,
    ) {
        self.now = now;
        let meta = opened.and_then(|(index, size)| Some((self.snapshot_meta(index)?, size)));
        let max_bytes = self.cfg.snapshot_chunk_bytes;
        match self.lead.as_mut().and_then(|lead| lead.peers.get_mut(&to)) {
            Some(progress) if matches!(progress.flow, Flow::Snapshot(Snap::Opening)) => {
                match meta {
                    Some((meta, size)) => {
                        progress.flow = Flow::Snapshot(Snap::Reading {
                            meta,
                            size,
                            offset: 0,
                        });
                        out.push(Effect::SnapshotRead {
                            to,
                            offset: 0,
                            max_bytes,
                        });
                    }
                    None => {
                        progress.flow = Flow::Probe { paused: true };
                        out.push(Effect::SnapshotClose { to });
                    }
                }
            }
            _ => out.push(Effect::SnapshotClose { to }),
        }
        self.flush(out);
    }

    /// The chunk at `offset`; `done` with the last one. `None` if reading failed.
    pub fn snapshot_chunk(
        &mut self,
        now: u64,
        to: NodeId,
        offset: u64,
        chunk: Option<(Bytes, bool)>,
        out: &mut Vec<Effect>,
    ) {
        self.now = now;
        let term = self.term;
        if let Some(progress) = self.lead.as_mut().and_then(|lead| lead.peers.get_mut(&to))
            && let Flow::Snapshot(Snap::Reading {
                meta,
                size,
                offset: expected,
            }) = &progress.flow
            && *expected == offset
        {
            let size = *size;
            match chunk {
                Some((data, done)) => {
                    let meta = meta.clone();
                    progress.flow = Flow::Snapshot(Snap::Sent {
                        meta: meta.clone(),
                        size,
                        offset: offset.saturating_add(data.len() as u64),
                        done,
                        at: now,
                    });
                    Self::send(
                        out,
                        to,
                        Message::Snapshot {
                            term,
                            meta,
                            size,
                            offset,
                            data,
                            done,
                        },
                    );
                }
                None => {
                    progress.flow = Flow::Probe { paused: true };
                    out.push(Effect::SnapshotClose { to });
                }
            }
        }
        self.flush(out);
    }

    pub fn snapshot_written(&mut self, now: u64, ok: bool, out: &mut Vec<Effect>) {
        self.now = now;
        let written = self.incoming.as_mut().and_then(|incoming| {
            let (len, done) = incoming.writing.take()?;
            incoming.next = incoming.next.saturating_add(len);
            Some((incoming.meta.index, incoming.next, done))
        });
        match written {
            Some(_) if !ok => self.incoming = None,
            Some((index, offset, done)) => {
                if let Some(leader) = self.leader {
                    let term = self.term;
                    Self::send(
                        out,
                        leader,
                        Message::SnapshotReply {
                            term,
                            index,
                            offset,
                            done: false,
                        },
                    );
                }
                if done && let Some(Incoming { meta, .. }) = self.incoming.take() {
                    if self.holds(&meta) {
                        self.compare_image(&meta, out);
                    } else {
                        self.intent_dirty = Some(Some(meta.clone()));
                        self.installing = Some((meta, Some(self.saves_issued + 1)));
                    }
                }
            }
            None => {}
        }
        self.flush(out);
    }

    pub fn snapshot_installed(&mut self, now: u64, ok: bool, out: &mut Vec<Effect>) {
        self.now = now;
        let Some((meta, None)) = self.installing.take_if(|(_, need)| need.is_none()) else {
            return;
        };
        self.intent_dirty = Some(None);
        if ok {
            self.log.reset(&meta);
            self.memberships.clear();
            self.membership = meta.membership.clone();
            self.floor_membership = meta.membership;
            self.origin = meta.origin;
            self.commit = meta.index;
            self.applied = meta.index;
            self.applying = None;
            self.persisted = meta.index;
            self.unstable = meta.index.saturating_add(1);
            self.truncate = Some(meta.index);
            self.floor_dirty = true;
            if let Some(ticket) = &mut self.ticket {
                ticket.last = ticket.last.min(meta.index);
            }
            self.confirm_snapshot(meta.index, out);
        }
        self.flush(out);
    }

    // ---- internals -------------------------------------------------------

    /// Whether this server never held anything: it joins, and starts with an
    /// image. The first entry of a log says nothing about what the state was
    /// before it, and a cluster may have been founded on some.
    fn blank(&self) -> bool {
        self.log.floor_index() == 0 && self.floor_membership.members.is_empty()
    }

    /// Whether the log already contains everything a snapshot at `meta` does.
    fn holds(&self, meta: &SnapshotMeta) -> bool {
        let held = meta.index <= self.commit || self.log.term(meta.index) == Some(meta.term);
        // The state a cluster was founded on may be at index 0.
        held && !self.blank()
    }

    /// The leader, if the last image is one it sent as the leader it is now.
    /// Another one has compared nothing with it yet.
    fn image_sender(&self) -> Option<NodeId> {
        let (term, from) = self.image_from?;
        ((term, Some(from)) == (self.term, self.leader)).then_some(from)
    }

    /// Answers an image of which the log already holds the entries.
    fn compare_image(&mut self, meta: &SnapshotMeta, out: &mut Vec<Effect>) {
        match (self.log.term(meta.index), self.log.state(meta.index)) {
            // From before what this log can still be compared at.
            (None, _) => {}
            own if own == (Some(meta.term), Some(meta.state)) => {
                self.confirm_snapshot(meta.index, out);
            }
            _ => {
                if let Some(from) = self.image_sender() {
                    self.turn_away(from, meta.index);
                }
            }
        }
    }

    fn confirm_snapshot(&mut self, index: Index, out: &mut Vec<Effect>) {
        if let Some(leader) = self.image_sender() {
            let reply = Message::SnapshotReply {
                term: self.term,
                index,
                offset: 0,
                done: true,
            };
            self.send_durable(out, leader, reply);
        }
    }

    fn flush(&mut self, out: &mut Vec<Effect>) {
        if self.leader.is_some() {
            self.led_at = self.now;
        }
        self.maybe_apply(out);
        self.maybe_save(out);
        self.log
            .evict(self.applied.min(self.persisted), self.cfg.cache_bytes);
        let leadership = self.leadership();
        if leadership != self.announced {
            self.announced = leadership;
            out.push(Effect::Leadership(leadership));
        }
    }

    fn maybe_apply(&mut self, out: &mut Vec<Effect>) {
        if self.applying.is_some() || self.installing.is_some() {
            return;
        }
        let target = self.commit.min(self.persisted);
        if self.applied >= target {
            return;
        }
        let from = self.applied.saturating_add(1);
        match self.log.slice(from, target, self.cfg.max_message_bytes) {
            Some(entries) => {
                self.applying = entries.last().map(|e| e.index);
                out.push(Effect::Apply(entries));
            }
            None if !self.loading_apply => {
                self.loading_apply = true;
                out.push(Effect::Load {
                    token: Load::Apply,
                    from,
                    to: target.min(self.log.buffer_first() - 1),
                    max_bytes: self.cfg.max_message_bytes,
                });
            }
            None => {}
        }
    }

    fn maybe_save(&mut self, out: &mut Vec<Effect>) {
        if self.ticket.is_some() || self.failed {
            return;
        }
        if !(self.dirty() || self.floor_dirty || self.intent_dirty.is_some()) {
            return;
        }
        let last = self.log.last_index();
        let entries = self
            .log
            .slice(self.unstable, last, usize::MAX)
            .unwrap_or_default();
        self.saves_issued += 1;
        let save = Save {
            generation: self.saves_issued,
            hard: self.hard_dirty.then_some(HardState {
                term: self.term,
                vote: self.vote,
            }),
            truncate_after: self.truncate.take(),
            entries,
            floor: self.floor_dirty.then(|| SnapshotMeta {
                index: self.log.floor_index(),
                term: self.log.term(self.log.floor_index()).unwrap_or_default(),
                state: self.log.state(self.log.floor_index()).unwrap_or_default(),
                origin: self.origin,
                terms: self.log.terms(self.log.floor_index()),
                membership: self.floor_membership.clone(),
            }),
            intent: self.intent_dirty.take(),
        };
        self.hard_dirty = false;
        self.floor_dirty = false;
        self.unstable = last + 1;
        self.ticket = Some(Ticket {
            generation: self.saves_issued,
            last,
            started: self.now,
        });
        out.push(Effect::Save(save));
    }

    fn can_campaign(&self) -> bool {
        self.membership.is_voter(self.cfg.id) && !self.failed && self.installing.is_none()
    }

    fn has_quorum(&self) -> bool {
        self.votes
            .iter()
            .filter(|id| self.membership.is_voter(**id))
            .count()
            >= self.membership.quorum()
    }

    fn campaign(&mut self, pre: bool, transfer: bool, out: &mut Vec<Effect>) {
        self.leader = None;
        self.reset_election();
        if self.term >= MAX_TERM {
            return;
        }
        if pre {
            self.role = Role::PreCandidate;
            self.votes = BTreeSet::from([self.cfg.id]);
            if self.has_quorum() {
                return self.campaign(false, transfer, out);
            }
        } else {
            self.term += 1;
            self.vote = Some(self.cfg.id);
            self.hard_dirty = true;
            self.role = Role::Candidate;
            self.votes.clear();
            self.own_vote_at = Some(self.saves_issued + 1);
        }
        let request = Message::Vote {
            term: if pre {
                self.term.saturating_add(1)
            } else {
                self.term
            },
            last_index: self.log.last_index(),
            last_term: self.log.last_term(),
            last_state: self.log.last_state(),
            pre,
            transfer,
        };
        let voters: Vec<NodeId> = self
            .membership
            .voters()
            .filter(|id| *id != self.cfg.id)
            .collect();
        for to in voters {
            if pre {
                Self::send(out, to, request.clone());
            } else {
                self.send_durable(out, to, request.clone());
            }
        }
    }

    fn become_follower(&mut self, term: Term, leader: Option<NodeId>, out: &mut Vec<Effect>) {
        if term > self.term {
            self.term = term;
            self.vote = None;
            self.hard_dirty = true;
        }
        if let Some(lead) = self.lead.take() {
            for read in lead.reads {
                Self::fail_read(&read, out);
            }
            for (to, progress) in lead.peers {
                if progress.in_snapshot() {
                    out.push(Effect::SnapshotClose { to });
                }
            }
        }
        self.role = Role::Follower;
        self.leader = leader;
        self.votes.clear();
        self.own_vote_at = None;
        self.reset_election();
    }

    fn become_leader(&mut self, out: &mut Vec<Effect>) {
        let next = self.log.last_index().saturating_add(1);
        self.role = Role::Leader;
        self.foreign = None;
        self.leader = Some(self.cfg.id);
        self.lead = Some(Leader {
            peers: self
                .membership
                .members
                .keys()
                .filter(|id| **id != self.cfg.id)
                .map(|id| (*id, Progress::new(next, self.now)))
                .collect(),
            first_index: next,
            since: self.now,
            seq: 0,
            heartbeat_due: 0,
            quorum_due: self.now.saturating_add(self.cfg.election_min_ms),
            reads: VecDeque::new(),
            transfer: None,
        });
        self.append_new(Payload::Noop);
        self.broadcast_heartbeat(out);
        self.replicate_all(out);
    }

    fn check_proposal(&self, len: usize) -> Result<(), Rejected> {
        if self.failed {
            return Err(Rejected::Failed);
        }
        let Some(lead) = &self.lead else {
            return Err(Rejected::NotLeader {
                leader: self.leader,
            });
        };
        if lead.transfer.is_some() {
            return Err(Rejected::Transferring);
        }
        if len > self.cfg.max_entry_bytes {
            return Err(Rejected::TooLarge);
        }
        let pending = self.log.bytes_after(self.applied.min(self.persisted)) + len as u64;
        if pending > self.cfg.max_pending_bytes as u64 {
            return Err(Rejected::Busy);
        }
        Ok(())
    }

    fn append_new(&mut self, payload: Payload) -> (Index, Term) {
        let entry = Entry {
            index: self.log.last_index().saturating_add(1),
            term: self.term,
            state: self.log.last_state().after(&payload),
            payload,
        };
        let position = (entry.index, entry.term);
        self.append_entry(entry);
        if let Some(lead) = &mut self.lead {
            let next = position.0 + 1;
            lead.peers
                .retain(|id, _| self.membership.members.contains_key(id));
            for id in self
                .membership
                .members
                .keys()
                .filter(|id| **id != self.cfg.id)
            {
                lead.peers
                    .entry(*id)
                    .or_insert_with(|| Progress::new(next, self.now));
            }
        }
        position
    }

    fn append_entry(&mut self, entry: Entry) {
        if let Payload::Membership(membership) = &entry.payload {
            self.memberships
                .push_back((entry.index, membership.clone()));
            self.membership = membership.clone();
        }
        self.log.append(entry);
    }

    fn truncate_from(&mut self, index: Index) {
        let before = index.saturating_sub(1);
        self.log.truncate_from(index);
        while self.memberships.back().is_some_and(|(at, _)| *at >= index) {
            self.memberships.pop_back();
        }
        self.membership = self
            .memberships
            .back()
            .map_or_else(|| self.floor_membership.clone(), |(_, m)| m.clone());
        if index < self.unstable {
            self.truncate = Some(self.truncate.map_or(before, |t| t.min(before)));
            self.unstable = index;
        }
        self.persisted = self.persisted.min(before);
        if let Some(ticket) = &mut self.ticket {
            ticket.last = ticket.last.min(before);
        }
    }

    fn on_message(&mut self, from: NodeId, message: Message, out: &mut Vec<Effect>) {
        match message {
            Message::Vote {
                term,
                last_index,
                last_term,
                last_state,
                pre,
                transfer,
            } => {
                // Whoever holds another state after the same entry is not
                // to say how it goes on.
                let same = self.log.term(last_index) != Some(last_term)
                    || self.log.state(last_index) == Some(last_state);
                let last = (last_term, last_index);
                self.on_vote(from, term, last, same, (pre, transfer), out);
            }
            Message::VoteReply { term, granted, pre } => {
                self.on_vote_reply(from, term, granted, pre, out);
            }
            Message::Append {
                term,
                prev_index,
                prev_term,
                prev_state,
                entries,
                commit,
            } => {
                if self.accept_leader(from, term, out) {
                    let prev = (prev_index, prev_term, prev_state);
                    self.on_append(from, prev, entries, commit, out);
                }
            }
            Message::AppendReply {
                term,
                success,
                index,
                hint,
            } => {
                if term > self.term {
                    self.become_follower(term, None, out);
                } else if term == self.term {
                    self.on_append_reply(from, success, index, hint, out);
                }
            }
            Message::Heartbeat {
                term,
                first,
                commit,
                state,
                seq,
            } => {
                if self.accept_leader(from, term, out) {
                    // Its term begins where something else was agreed on.
                    if first <= self.commit && self.log.term(self.commit) < Some(term) {
                        return self.turn_away(from, self.commit);
                    }
                    // It names no entry that this server has not confirmed.
                    if commit > self.log.last_index() {
                        self.set_back = true;
                        return self.storage_failed(self.now, out);
                    }
                    let own = self.log.state(commit).filter(|_| !self.blank());
                    let same = own.zip(state).map(|(own, state)| own == state);
                    if same == Some(false) {
                        return self.turn_away(from, commit);
                    }
                    if same.is_some() {
                        self.commit = self.commit.max(commit);
                    }
                    let reply = Message::HeartbeatReply {
                        term,
                        seq,
                        apart: same.is_none().then(|| Held {
                            index: self.commit,
                            term: self.log.term(self.commit).unwrap_or_default(),
                            origin: self.origin,
                        }),
                    };
                    Self::send(out, from, reply);
                }
            }
            Message::HeartbeatReply { term, seq, apart } => {
                if term > self.term {
                    self.become_follower(term, None, out);
                } else if term == self.term {
                    // What was not compared confirms no round.
                    self.on_heartbeat_reply(from, apart.map_or(seq, |_| 0), out);
                }
            }
            Message::Snapshot {
                term,
                meta,
                size,
                offset,
                data,
                done,
            } => {
                if self.accept_leader(from, term, out) {
                    let chunk = Chunk {
                        size,
                        offset,
                        data,
                        done,
                    };
                    self.on_snapshot(from, meta, chunk, out);
                }
            }
            Message::SnapshotReply {
                term,
                index,
                offset,
                done,
            } => {
                if term > self.term {
                    self.become_follower(term, None, out);
                } else if term == self.term {
                    self.on_snapshot_reply(from, index, offset, done, out);
                }
            }
            Message::TimeoutNow { term } => {
                if term == self.term && self.leader == Some(from) && self.can_campaign() {
                    self.campaign(false, true, out);
                }
            }
            Message::ReadIndex { id } => {
                if self.lead.is_some() {
                    self.register_read(id, Some(from), out);
                } else {
                    Self::send(out, from, Message::ReadIndexReply { id, index: None });
                }
            }
            Message::ReadIndexReply { id, index } => out.push(match index {
                Some(index) => Effect::ReadReady { id, index },
                None => Effect::ReadFailed { id },
            }),
        }
    }

    fn on_vote(
        &mut self,
        from: NodeId,
        term: Term,
        last: (Term, Index),
        same: bool,
        (pre, transfer): (bool, bool),
        out: &mut Vec<Effect>,
    ) {
        // A server that hears its leader does not help depose it, so a
        // server that was cut off or removed cannot disturb the others.
        let heard = self.now.saturating_sub(self.last_contact) < self.cfg.election_min_ms;
        let loyal = self.lead.is_some() || (self.leader.is_some() && heard);
        if (loyal && !transfer) || self.failed {
            return;
        }
        let current = same && (self.log.last_term(), self.log.last_index()) <= last;
        if pre {
            let granted = term > self.term && current;
            let term = if granted { term } else { self.term };
            Self::send(out, from, Message::VoteReply { term, granted, pre });
            return;
        }
        if term > self.term {
            self.become_follower(term, None, out);
        }
        let granted = term == self.term && current && self.vote.is_none_or(|vote| vote == from);
        if granted {
            self.vote = Some(from);
            self.hard_dirty = true;
            self.reset_election();
        }
        let reply = Message::VoteReply {
            term: self.term,
            granted,
            pre,
        };
        self.send_durable(out, from, reply);
    }

    fn on_vote_reply(
        &mut self,
        from: NodeId,
        term: Term,
        granted: bool,
        pre: bool,
        out: &mut Vec<Effect>,
    ) {
        if pre {
            if self.role != Role::PreCandidate {
                return;
            }
            if granted && term == self.term.saturating_add(1) {
                self.votes.insert(from);
                if self.has_quorum() {
                    self.campaign(false, false, out);
                }
            } else if !granted && term > self.term {
                self.become_follower(term, None, out);
            }
        } else if term > self.term {
            self.become_follower(term, None, out);
        } else if term == self.term && self.role == Role::Candidate && granted {
            self.votes.insert(from);
            if self.has_quorum() {
                self.become_leader(out);
            }
        }
    }

    /// Whether `from` leads at `term` as far as this server can tell.
    fn accept_leader(&mut self, from: NodeId, term: Term, out: &mut Vec<Effect>) -> bool {
        if term < self.term {
            let reply = Message::AppendReply {
                term: self.term,
                success: false,
                index: 0,
                hint: 0,
            };
            Self::send(out, from, reply);
            return false;
        }
        if self.lead.is_some() && term == self.term {
            return false;
        }
        if self
            .foreign
            .is_some_and(|(at, leader, _)| (at, leader) == (term, from))
        {
            return false;
        }
        if term > self.term || self.role != Role::Follower {
            self.become_follower(term, Some(from), out);
        }
        self.leader = Some(from);
        self.foreign = None;
        self.last_contact = self.now;
        self.reset_election();
        true
    }

    /// Stops following `from` for as long as it leads: at `index` its state
    /// is another than the one held here. Nothing it sends is confirmed, and
    /// what is held stays.
    fn turn_away(&mut self, from: NodeId, index: Index) {
        self.foreign = Some((self.term, from, index));
        self.leader = None;
    }

    /// See [`InstallError::Foreign`](crate::InstallError::Foreign).
    pub fn foreign_image(&mut self) {
        if let Some(from) = self.image_sender() {
            self.turn_away(from, self.commit);
        }
    }

    /// The first index at which the leader's log, before and after each of
    /// `entries`, names another state than the one here, or another term for
    /// what is committed here: such a leader lacks entries that were agreed
    /// on, and leads by votes of servers that forgot them.
    fn differs(
        &self,
        (index, term, state): (Index, Term, Digest),
        entries: &[Entry],
    ) -> Option<Index> {
        let held = |index, term, state| match self.log.term(index) {
            None => true,
            Some(own) if own != term => index > self.commit,
            Some(_) => self.log.state(index) == Some(state),
        };
        if !held(index, term, state) {
            return Some(index);
        }
        let mut state = state;
        let wrong = entries.iter().find(|entry| {
            state = state.after(&entry.payload);
            entry.state != state || !held(entry.index, entry.term, state)
        });
        wrong.map(|entry| entry.index)
    }

    fn on_append(
        &mut self,
        from: NodeId,
        prev: (Index, Term, Digest),
        entries: Vec<Entry>,
        commit: Index,
        out: &mut Vec<Effect>,
    ) {
        if self.failed || self.installing.is_some() {
            return;
        }
        let term = self.term;
        let (prev_index, prev_term, _) = prev;
        if self.blank()
            || (prev_index > self.commit && self.log.term(prev_index) != Some(prev_term))
        {
            let hint = if prev_index > self.log.last_index() {
                self.log.last_index()
            } else {
                self.log
                    .run_start(prev_index)
                    .saturating_sub(1)
                    .max(self.commit)
            };
            let reply = Message::AppendReply {
                term,
                success: false,
                index: prev_index,
                hint,
            };
            Self::send(out, from, reply);
            return;
        }
        if let Some(index) = self.differs(prev, &entries) {
            return self.turn_away(from, index);
        }
        let mut entries = entries;
        let pending = self.log.bytes_after(self.applied.min(self.persisted));
        if !entries.is_empty() && pending > self.cfg.max_pending_bytes as u64 {
            // Nothing new is taken while that much waits. What is held
            // already is still confirmed: after a restart the backlog can
            // only be applied once the leader has said how far it is committed.
            let held = entries
                .iter()
                .take_while(|entry| self.log.term(entry.index) == Some(entry.term))
                .count();
            entries.truncate(held);
            let confirmed = prev_index.saturating_add(held as u64);
            if commit.min(confirmed) <= self.commit {
                return;
            }
        }
        let matched = prev_index.saturating_add(entries.len() as u64);
        if matched < self.log.floor_index() {
            // All of it lies before what this log can still be compared at.
            let reply = Message::AppendReply {
                term,
                success: false,
                index: prev_index,
                hint: self.commit,
            };
            return Self::send(out, from, reply);
        }
        for entry in entries {
            if entry.index <= self.commit {
                continue;
            }
            match self.log.term(entry.index) {
                Some(term) if term == entry.term => continue,
                Some(_) => self.truncate_from(entry.index),
                None => {}
            }
            if entry.index != self.log.last_index().saturating_add(1) {
                return;
            }
            self.append_entry(entry);
        }
        self.commit = self.commit.max(commit.min(matched));
        let reply = Message::AppendReply {
            term,
            success: true,
            index: matched,
            hint: 0,
        };
        self.send_durable(out, from, reply);
    }

    fn on_append_reply(
        &mut self,
        from: NodeId,
        success: bool,
        index: Index,
        hint: Index,
        out: &mut Vec<Effect>,
    ) {
        let now = self.now;
        let last = self.log.last_index();
        let term = self.term;
        let Some(lead) = &mut self.lead else { return };
        let Some(progress) = lead.peers.get_mut(&from) else {
            return;
        };
        progress.hear(now);
        if success {
            if index > last {
                return;
            }
            progress.acknowledge(index);
            if matches!(progress.flow, Flow::Probe { .. }) {
                progress.next = progress.matched.saturating_add(1);
                progress.flow = Flow::Replicate;
            }
            if let Some((to, _, sent)) = &mut lead.transfer
                && *to == from
                && !*sent
                && progress.matched == last
            {
                *sent = true;
                Self::send(out, from, Message::TimeoutNow { term });
            }
            self.advance_commit(out);
        } else {
            // A hint beyond what was sent: the follower has compacted its log
            // past it. One that is beyond this log as well is asked again at
            // the pace of the heartbeats.
            let next = if hint > index {
                hint.min(last).saturating_add(1)
            } else {
                index.min(hint.saturating_add(1))
            };
            let paused = hint > last;
            match progress.flow {
                Flow::Replicate if index > progress.matched => progress.probe(next, paused),
                Flow::Probe { .. } if progress.next == index.saturating_add(1) => {
                    progress.probe(next, paused);
                }
                _ => return,
            }
        }
        self.send_append(from, false, out);
    }

    fn on_heartbeat_reply(&mut self, from: NodeId, seq: u64, out: &mut Vec<Effect>) {
        let now = self.now;
        let Some(lead) = &mut self.lead else { return };
        let Some(progress) = lead.peers.get_mut(&from) else {
            return;
        };
        progress.hear(now);
        progress.acked_seq = progress.acked_seq.max(seq);
        if let Flow::Probe { paused } = &mut progress.flow {
            *paused = false;
        }
        self.check_reads(out);
        self.send_append(from, false, out);
    }

    fn on_snapshot(
        &mut self,
        from: NodeId,
        meta: SnapshotMeta,
        chunk: Chunk,
        out: &mut Vec<Effect>,
    ) {
        let Chunk {
            size,
            offset,
            data,
            done,
        } = chunk;
        if self.failed || self.installing.is_some() {
            return;
        }
        // Whatever a leader sends, this server stages no more than it is
        // set to, and of one image no more than the leader said at first.
        let end = offset.saturating_add(data.len() as u64);
        if size > self.cfg.max_snapshot_bytes || end > size || (done && end != size) {
            if self.incoming.as_ref().is_some_and(|i| i.writing.is_none()) {
                self.incoming = None;
            }
            self.oversized = self.oversized.max(size);
            return;
        }
        if !self.blank() && meta.origin != self.origin {
            return self.turn_away(from, meta.index);
        }
        if self.holds(&meta) {
            self.incoming = None;
            self.image_from = Some((self.term, from));
            return self.compare_image(&meta, out);
        }
        match &mut self.incoming {
            Some(incoming) if incoming.writing.is_some() => return,
            Some(incoming)
                if incoming.meta == meta && incoming.size == size && incoming.next == offset => {}
            _ if offset == 0 => {
                self.incoming = Some(Incoming {
                    meta: meta.clone(),
                    size,
                    next: 0,
                    writing: None,
                });
            }
            other => {
                let offset = other.as_ref().map_or(0, |incoming| incoming.next);
                let reply = Message::SnapshotReply {
                    term: self.term,
                    index: meta.index,
                    offset,
                    done: false,
                };
                return Self::send(out, from, reply);
            }
        }
        self.image_from = Some((self.term, from));
        if let Some(incoming) = &mut self.incoming {
            incoming.writing = Some((data.len() as u64, done));
        }
        out.push(Effect::SnapshotWrite {
            meta,
            offset,
            data,
            done,
        });
    }

    fn on_snapshot_reply(
        &mut self,
        from: NodeId,
        index: Index,
        offset: u64,
        done: bool,
        out: &mut Vec<Effect>,
    ) {
        let now = self.now;
        let max_bytes = self.cfg.snapshot_chunk_bytes;
        let Some(progress) = self
            .lead
            .as_mut()
            .and_then(|lead| lead.peers.get_mut(&from))
        else {
            return;
        };
        progress.hear(now);
        let abort = match &progress.flow {
            Flow::Snapshot(Snap::Sent {
                meta,
                size,
                offset: sent,
                done: last,
                ..
            }) if meta.index == index => {
                if done {
                    false
                } else if offset == *sent && *last {
                    progress.flow = Flow::Snapshot(Snap::Installing {
                        meta: meta.clone(),
                        total: offset,
                        since: now,
                    });
                    return;
                } else if offset == *sent {
                    progress.flow = Flow::Snapshot(Snap::Reading {
                        meta: meta.clone(),
                        size: *size,
                        offset,
                    });
                    out.push(Effect::SnapshotRead {
                        to: from,
                        offset,
                        max_bytes,
                    });
                    return;
                } else {
                    true
                }
            }
            Flow::Snapshot(Snap::Installing { meta, total, .. }) if meta.index == index => {
                if !done && offset == *total {
                    return;
                }
                !done
            }
            _ => return,
        };
        out.push(Effect::SnapshotClose { to: from });
        if abort {
            progress.probe(progress.next, true);
        } else {
            progress.acknowledge(index);
            progress.probe(index.saturating_add(1), false);
            self.advance_commit(out);
            self.send_append(from, false, out);
        }
    }

    fn tick_leader(&mut self, out: &mut Vec<Effect>) {
        let now = self.now;
        let patience = self.patience();
        let window = self.cfg.election_min_ms;
        let install_timeout = self.cfg.install_timeout_ms;
        let Some(lead) = &mut self.lead else { return };
        if now >= lead.quorum_due {
            lead.quorum_due = now.saturating_add(window);
            let active = 1 + self
                .membership
                .voters()
                .filter(|id| {
                    lead.peers
                        .get(id)
                        .is_some_and(|p| now.saturating_sub(p.last_ack) < window)
                })
                .count();
            if active < self.membership.quorum() || !self.membership.is_voter(self.cfg.id) {
                return self.become_follower(self.term, None, out);
            }
        }
        if lead
            .transfer
            .is_some_and(|(_, deadline, _)| now >= deadline)
        {
            lead.transfer = None;
        }
        for (to, progress) in &mut lead.peers {
            let silent = now.saturating_sub(progress.last_ack) > patience;
            let stuck = match &progress.flow {
                Flow::Replicate => progress
                    .inflight
                    .front()
                    .is_some_and(|sent| now.saturating_sub(sent.2) > patience),
                Flow::Snapshot(Snap::Sent { at, .. }) => now.saturating_sub(*at) > patience,
                Flow::Snapshot(Snap::Installing { since, .. }) => {
                    silent || now.saturating_sub(*since) > install_timeout
                }
                _ => false,
            };
            if stuck {
                if progress.in_snapshot() {
                    out.push(Effect::SnapshotClose { to: *to });
                }
                progress.probe(progress.matched.saturating_add(1), true);
            }
        }
        if now >= lead.heartbeat_due {
            self.broadcast_heartbeat(out);
        }
    }

    fn broadcast_heartbeat(&mut self, out: &mut Vec<Effect>) {
        let Some(lead) = &mut self.lead else { return };
        lead.seq += 1;
        lead.heartbeat_due = self.now.saturating_add(self.cfg.heartbeat_ms);
        for (to, progress) in &lead.peers {
            let commit = self.commit.min(progress.matched);
            Self::send(
                out,
                *to,
                Message::Heartbeat {
                    term: self.term,
                    first: lead.first_index,
                    commit,
                    state: self.log.state(commit),
                    seq: lead.seq,
                },
            );
            // The end of the image once more: a follower that installs it does not answer,
            // one that has it confirms, and one that started again or could not says that
            // it has none of it.
            if let Flow::Snapshot(Snap::Installing { meta, total, .. }) = &progress.flow {
                Self::send(
                    out,
                    *to,
                    Message::Snapshot {
                        term: self.term,
                        meta: meta.clone(),
                        size: *total,
                        offset: *total,
                        data: Bytes::new(),
                        done: true,
                    },
                );
            }
        }
    }

    fn replicate_all(&mut self, out: &mut Vec<Effect>) {
        let peers: Vec<NodeId> = self
            .lead
            .iter()
            .flat_map(|lead| lead.peers.keys().copied())
            .collect();
        for to in peers {
            self.send_append(to, false, out);
        }
    }

    /// Sends `to` what it lacks, as far as its flow allows. `force` sends an
    /// empty append to a follower that lacks nothing, to move its commit index.
    fn send_append(&mut self, to: NodeId, force: bool, out: &mut Vec<Effect>) {
        let last = self.log.last_index();
        let learner = !self.membership.is_voter(to);
        let Some(progress) = self.lead.as_mut().and_then(|lead| lead.peers.get_mut(&to)) else {
            return;
        };
        loop {
            let (probing, budget) = match progress.flow {
                Flow::Probe { paused: false } => (true, self.cfg.max_message_bytes),
                Flow::Replicate if progress.inflight_bytes < self.cfg.window_bytes => {
                    let free = self.cfg.window_bytes - progress.inflight_bytes;
                    (false, free.min(self.cfg.max_message_bytes))
                }
                _ => return,
            };
            // One that joins has no state to apply the first entry to.
            if progress.next <= self.log.floor_index() || (learner && progress.next == 1) {
                progress.probe(progress.next, true);
                progress.flow = Flow::Snapshot(Snap::Opening);
                out.push(Effect::SnapshotOpen { to });
                return;
            }
            if progress.next > last && !force && !probing {
                return;
            }
            let prev_index = progress.next - 1;
            let (Some(prev_term), Some(prev_state)) =
                (self.log.term(prev_index), self.log.state(prev_index))
            else {
                return;
            };
            let Some(entries) = self.log.slice(progress.next, last, budget) else {
                progress.flow = Flow::Loading { probe: probing };
                out.push(Effect::Load {
                    token: Load::Peer(to),
                    from: progress.next,
                    to: last.min(self.log.buffer_first() - 1),
                    max_bytes: budget,
                });
                return;
            };
            let sent = entries.last().map(|e| e.index);
            if probing {
                progress.flow = Flow::Probe { paused: true };
            } else if let Some(sent) = sent {
                let bytes = entries.iter().map(Entry::size).sum();
                progress.next = sent + 1;
                progress.inflight.push_back((sent, bytes, self.now));
                progress.inflight_bytes += bytes;
            }
            let commit = self.commit;
            let term = self.term;
            Self::send(
                out,
                to,
                Message::Append {
                    term,
                    prev_index,
                    prev_term,
                    prev_state,
                    entries,
                    commit,
                },
            );
            if probing || sent.is_none() {
                return;
            }
        }
    }

    fn loaded_for_peer(&mut self, to: NodeId, entries: Vec<Entry>, out: &mut Vec<Effect>) {
        let Some(progress) = self.lead.as_mut().and_then(|lead| lead.peers.get_mut(&to)) else {
            return;
        };
        let Flow::Loading { probe } = progress.flow else {
            return;
        };
        let prev_index = progress.next - 1;
        let usable = entries.first().is_some_and(|e| e.index == progress.next);
        let prev = self.log.term(prev_index).zip(self.log.state(prev_index));
        match prev.filter(|_| usable) {
            Some((prev_term, prev_state)) => {
                if probe {
                    progress.flow = Flow::Probe { paused: true };
                } else if let Some(sent) = entries.last() {
                    let bytes = entries.iter().map(Entry::size).sum();
                    progress.flow = Flow::Replicate;
                    progress.next = sent.index + 1;
                    progress.inflight.push_back((sent.index, bytes, self.now));
                    progress.inflight_bytes += bytes;
                }
                let (term, commit) = (self.term, self.commit);
                Self::send(
                    out,
                    to,
                    Message::Append {
                        term,
                        prev_index,
                        prev_term,
                        prev_state,
                        entries,
                        commit,
                    },
                );
            }
            None => progress.probe(progress.next, false),
        }
        self.send_append(to, false, out);
    }

    fn advance_commit(&mut self, out: &mut Vec<Effect>) {
        let Some(lead) = &self.lead else { return };
        let mut matched: Vec<Index> = self
            .membership
            .voters()
            .map(|id| match lead.peers.get(&id) {
                Some(progress) => progress.matched,
                None if id == self.cfg.id => self.persisted,
                None => 0,
            })
            .collect();
        matched.sort_unstable_by(|a, b| b.cmp(a));
        let Some(index) = matched.get(self.membership.quorum() - 1).copied() else {
            return;
        };
        if index <= self.commit || self.log.term(index) != Some(self.term) {
            return;
        }
        let last = self.log.last_index();
        let idle: Vec<NodeId> = lead
            .peers
            .iter()
            .filter(|(_, p)| {
                matches!(p.flow, Flow::Replicate) && p.next > last && p.inflight.is_empty()
            })
            .map(|(id, _)| *id)
            .collect();
        self.commit = index;
        self.check_reads(out);
        for to in idle {
            self.send_append(to, true, out);
        }
    }

    fn register_read(&mut self, id: u64, from: Option<NodeId>, out: &mut Vec<Effect>) {
        let Some(lead) = &mut self.lead else { return };
        let read = Read {
            id,
            from,
            index: self.commit.max(lead.first_index),
            seq: lead.seq + 1,
        };
        if lead.reads.len() >= self.cfg.max_reads {
            return Self::fail_read(&read, out);
        }
        lead.reads.push_back(read);
        self.broadcast_heartbeat(out);
        self.check_reads(out);
    }

    fn check_reads(&mut self, out: &mut Vec<Effect>) {
        let Some(lead) = &mut self.lead else { return };
        let quorum = self.membership.quorum();
        while let Some(read) = lead.reads.front() {
            let acks = 1 + self
                .membership
                .voters()
                .filter(|id| lead.peers.get(id).is_some_and(|p| p.acked_seq >= read.seq))
                .count();
            if acks < quorum || self.commit < read.index {
                break;
            }
            match read.from {
                Some(to) => {
                    Self::send(
                        out,
                        to,
                        Message::ReadIndexReply {
                            id: read.id,
                            index: Some(read.index),
                        },
                    );
                }
                None => out.push(Effect::ReadReady {
                    id: read.id,
                    index: read.index,
                }),
            }
            lead.reads.pop_front();
        }
    }

    fn fail_read(read: &Read, out: &mut Vec<Effect>) {
        match read.from {
            Some(to) => Self::send(
                out,
                to,
                Message::ReadIndexReply {
                    id: read.id,
                    index: None,
                },
            ),
            None => out.push(Effect::ReadFailed { id: read.id }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATE: Digest = Digest([1; 16]);

    /// The first of `voters` servers, none of which has done anything since
    /// entry 5 of term 1.
    fn server(voters: NodeId) -> Raft {
        let mut membership = Membership::default();
        for id in 1..=voters {
            let member = Membership::single(id, String::new(), KeyPin([id as u8; 48]));
            membership.members.extend(member.members);
        }
        let floor = SnapshotMeta {
            index: 5,
            term: 1,
            state: STATE,
            membership,
            ..SnapshotMeta::default()
        };
        let recovered = Recovered {
            hard: HardState {
                term: 1,
                vote: None,
            },
            floor,
            entries: Vec::new(),
            memberships: Vec::new(),
            intent: None,
        };
        Raft::new(Config::new(1, 1), recovered, (5, STATE), 0).unwrap()
    }

    /// Does `call`, lets the disk take what it is given, and returns what is
    /// sent.
    fn sent(
        raft: &mut Raft,
        now: u64,
        call: impl FnOnce(&mut Raft, &mut Vec<Effect>),
    ) -> Vec<Message> {
        let mut out = Vec::new();
        call(raft, &mut out);
        let mut messages = Vec::new();
        while !out.is_empty() {
            for effect in std::mem::take(&mut out) {
                match effect {
                    Effect::Send { message, .. } => messages.push(message),
                    Effect::Save(save) => raft.saved(now, save.generation, &mut out),
                    Effect::Apply(entries) => {
                        let last = entries.last().unwrap().index;
                        raft.applied(now, last, &mut out);
                    }
                    _ => {}
                }
            }
        }
        messages
    }

    /// Server 1 of three, elected in term 2 with the vote of server 2, and
    /// when.
    fn elected() -> (Raft, u64) {
        let mut raft = server(3);
        let began = 5000;
        sent(&mut raft, began, |raft, out| raft.tick(began, out));
        for pre in [true, false] {
            let vote = Message::VoteReply {
                term: 2,
                granted: true,
                pre,
            };
            sent(&mut raft, began, |raft, out| raft.step(began, 2, vote, out));
        }
        assert_eq!(raft.status().role, Role::Leader);
        (raft, began)
    }

    #[test]
    fn leadership_goes_to_who_holds_the_whole_log_and_takes_no_write_meanwhile() {
        let (mut raft, now) = elected();
        let told = |messages: Vec<Message>| {
            let told = |message: &Message| matches!(message, Message::TimeoutNow { .. });
            messages.iter().any(told)
        };
        let holds = |index| Message::AppendReply {
            term: 2,
            success: true,
            index,
            hint: 0,
        };
        assert_eq!(raft.heir(), None);
        let last = raft.last().1;
        for (from, index) in [(2, last), (3, last - 1)] {
            sent(&mut raft, now, |raft, out| {
                raft.step(now, from, holds(index), out);
            });
        }
        assert_eq!(raft.heir(), Some(2));
        let next = sent(&mut raft, now, |raft, out| {
            raft.transfer(now, 3, out).unwrap();
        });
        assert!(!told(next));
        let refused = raft.propose(now, 2, Bytes::from_static(b"x"), &mut Vec::new());
        assert_eq!(refused, Err(Rejected::Transferring));
        assert!(told(sent(&mut raft, now, |raft, out| {
            raft.step(now, 3, holds(last), out);
        })));
    }

    /// Each round of an answer and the next question would follow the last
    /// at once.
    #[test]
    fn a_follower_that_cannot_compare_is_asked_at_the_pace_of_heartbeats() {
        for (hint, asked) in [(6, Some(6)), (9, None)] {
            let (mut raft, now) = elected();
            let refusal = Message::AppendReply {
                term: 2,
                success: false,
                index: 5,
                hint,
            };
            let first = |messages: Vec<Message>| {
                messages.iter().find_map(|message| match message {
                    Message::Append { prev_index, .. } => Some(*prev_index),
                    _ => None,
                })
            };
            let next = sent(&mut raft, now, |raft, out| raft.step(now, 3, refusal, out));
            assert_eq!(first(next), asked);
            let heard = Message::HeartbeatReply {
                term: 2,
                seq: 0,
                apart: None,
            };
            let next = sent(&mut raft, now, |raft, out| raft.step(now, 3, heard, out));
            assert_eq!(first(next), Some(6));
        }
    }

    /// Who leads anew has heard of nobody: a voter that only has not answered
    /// yet is not called silent, and one that is silent not alive.
    #[test]
    fn a_new_leader_waits_before_it_says_who_is_silent() {
        let (mut raft, began) = elected();
        let reply = Message::AppendReply {
            term: 2,
            success: true,
            index: 6,
            hint: 0,
        };
        sent(&mut raft, began, |raft, out| {
            raft.step(began, 2, reply, out);
        });
        let remove = |raft: &mut Raft, now| {
            let mut out = Vec::new();
            raft.change_membership(now, Change::MayRemove { id: 2 }, &mut out)
        };
        assert_eq!(remove(&mut raft, began + 1), Err(Rejected::NotReady));
        let later = began + 2500;
        let silent = vec![3];
        assert_eq!(
            remove(&mut raft, later),
            Err(Rejected::NoMajority { silent })
        );
        let heard = Message::HeartbeatReply {
            term: 2,
            seq: 1,
            apart: None,
        };
        sent(&mut raft, later, |raft, out| {
            raft.step(later, 3, heard, out);
        });
        assert!(remove(&mut raft, later).is_ok());
    }

    fn command(index: Index, term: Term, state: Digest) -> Entry {
        let payload = Payload::Command(Bytes::from_static(b"x"));
        Entry {
            index,
            term,
            state: state.after(&payload),
            payload,
        }
    }

    /// Server 1 of three after entries 6 to 8 of term 2, which server 2 led,
    /// were agreed on, with the state after them.
    fn agreed() -> (Raft, Digest) {
        let mut raft = server(3);
        let mut state = STATE;
        let entries = (6..9).map(|index| {
            let entry = command(index, 2, state);
            state = entry.state;
            entry
        });
        let append = Message::Append {
            term: 2,
            prev_index: 5,
            prev_term: 1,
            prev_state: STATE,
            entries: entries.collect(),
            commit: 8,
        };
        sent(&mut raft, 10, |raft, out| raft.step(10, 2, append, out));
        assert_eq!((raft.status().commit, raft.status().applied), (8, 8));
        (raft, state)
    }

    fn heartbeat(term: Term, first: Index, commit: Index, state: Option<Digest>) -> Message {
        Message::Heartbeat {
            term,
            first,
            commit,
            state,
            seq: 7,
        }
    }

    /// An answer that confirms something would count for the leadership of a
    /// server whose state is not this one's.
    #[test]
    fn a_leader_without_what_was_agreed_on_gets_no_answer_in_its_term() {
        let append = |prev_index, prev_term, prev_state, entries| Message::Append {
            term: 3,
            prev_index,
            prev_term,
            prev_state,
            entries,
            commit: prev_index,
        };
        let (_, state) = agreed();
        let other = Digest([9; 16]);
        let (six, seven) = (command(6, 3, STATE), command(7, 3, STATE));
        for (what, message) in [
            ("another state", append(8, 2, other, vec![])),
            ("another term", append(8, 3, state, vec![])),
            (
                "an entry of another term",
                append(5, 1, STATE, vec![six, seven]),
            ),
            ("a term from before", heartbeat(3, 8, 0, None)),
            (
                "another state in a heartbeat",
                heartbeat(3, 9, 8, Some(other)),
            ),
        ] {
            let (mut raft, _) = agreed();
            let mut ask =
                |from, message| sent(&mut raft, 20, |raft, out| raft.step(20, from, message, out));
            assert_eq!(ask(3, message), [], "{what}");
            assert_eq!(ask(3, heartbeat(3, 9, 8, Some(state))), [], "{what}");
            assert_eq!(ask(3, append(8, 2, state, vec![])), [], "{what}");
            let next = ask(2, heartbeat(4, 9, 8, Some(state)));
            assert_eq!(
                next,
                [Message::HeartbeatReply {
                    term: 4,
                    seq: 7,
                    apart: None
                }],
                "{what}"
            );
            assert_eq!(raft.foreign(), None);
            assert_eq!(
                (raft.last(), raft.state_at(8)),
                ((2, 8), Some(state)),
                "{what}"
            );
        }
    }

    #[test]
    fn what_cannot_be_compared_is_not_confirmed() {
        let (mut raft, state) = agreed();
        sent(&mut raft, 20, |raft, out| raft.compact(20, 8, out));
        assert_eq!(raft.status().first_index, 9);
        let mut ask = |message| sent(&mut raft, 20, |raft, out| raft.step(20, 3, message, out));
        let apart = Some(Held {
            index: 8,
            term: 2,
            origin: Digest::default(),
        });
        let silent = Message::HeartbeatReply {
            term: 3,
            seq: 7,
            apart,
        };
        assert_eq!(ask(heartbeat(3, 9, 6, Some(STATE))), [silent]);
        let below = Message::Append {
            term: 3,
            prev_index: 6,
            prev_term: 2,
            prev_state: STATE,
            entries: vec![],
            commit: 6,
        };
        let refusal = Message::AppendReply {
            term: 3,
            success: false,
            index: 6,
            hint: 8,
        };
        assert_eq!(ask(below), [refusal]);
        let at = Message::Append {
            term: 3,
            prev_index: 8,
            prev_term: 2,
            prev_state: state,
            entries: vec![],
            commit: 8,
        };
        let confirmed = Message::AppendReply {
            term: 3,
            success: true,
            index: 8,
            hint: 0,
        };
        assert_eq!(ask(at), [confirmed]);
    }

    #[test]
    fn a_follower_says_what_became_of_an_image_except_while_it_installs_it() {
        for ok in [false, true] {
            let (mut raft, _) = agreed();
            let meta = SnapshotMeta {
                index: 20,
                term: 2,
                state: Digest([4; 16]),
                origin: raft.origin,
                terms: vec![(20, 2)],
                membership: raft.membership.clone(),
            };
            let image = |offset, data| Message::Snapshot {
                term: 2,
                meta: meta.clone(),
                size: 1,
                offset,
                data: Bytes::from_static(data),
                done: true,
            };
            let ask =
                |raft: &mut Raft| sent(raft, 20, |raft, out| raft.step(20, 2, image(1, b""), out));
            let answer = |done| Message::SnapshotReply {
                term: 2,
                index: 20,
                offset: 0,
                done,
            };
            assert_eq!(ask(&mut raft), [answer(false)]);
            sent(&mut raft, 20, |raft, out| {
                raft.step(20, 2, image(0, b"x"), out);
            });
            sent(&mut raft, 20, |raft, out| {
                raft.snapshot_written(20, true, out);
            });
            assert_eq!(ask(&mut raft), []);
            sent(&mut raft, 30, |raft, out| {
                raft.snapshot_installed(30, ok, out);
            });
            assert_eq!(ask(&mut raft), [answer(ok)]);
        }
    }

    /// The state machine refuses an image after its sender stopped leading.
    #[test]
    fn only_the_sender_of_an_image_is_turned_away_for_it() {
        for sender_leads in [true, false] {
            let (mut raft, _) = agreed();
            let meta = SnapshotMeta {
                index: 20,
                term: 2,
                state: Digest([4; 16]),
                origin: raft.origin,
                terms: vec![(6, 2)],
                membership: raft.membership.clone(),
            };
            let image = Message::Snapshot {
                term: 2,
                meta,
                size: 1,
                offset: 0,
                data: Bytes::from_static(b"x"),
                done: true,
            };
            sent(&mut raft, 20, |raft, out| raft.step(20, 2, image, out));
            sent(&mut raft, 20, |raft, out| {
                raft.snapshot_written(20, true, out);
            });
            let (term, leader) = if sender_leads { (2, 2) } else { (3, 3) };
            let still = heartbeat(term, if sender_leads { 6 } else { 9 }, 8, None);
            sent(&mut raft, 20, |raft, out| raft.step(20, leader, still, out));
            sent(&mut raft, 30, |raft, out| {
                raft.snapshot_installed(30, false, out);
                raft.foreign_image();
            });
            let away = sender_leads.then_some((2, 8));
            assert_eq!(raft.foreign(), away);
            assert_eq!(raft.leadership().leader, (!sender_leads).then_some(3));
        }
    }

    /// Only then does a member vouch for another without asking a majority.
    #[test]
    fn a_leader_counts_as_there_for_as_long_as_followers_wait_for_one() {
        let (mut raft, state) = agreed();
        let patience = raft.patience();
        let there = 10 + patience;
        sent(&mut raft, there, |raft, out| raft.tick(there, out));
        assert!(!raft.status().leaderless);
        sent(&mut raft, there + 1, |raft, out| raft.tick(there + 1, out));
        assert!(raft.status().leaderless);
        let later = there + 2;
        let heard = heartbeat(9, 9, 8, Some(state));
        sent(&mut raft, later, |raft, out| {
            raft.step(later, 3, heard, out);
        });
        assert!(!raft.status().leaderless);
        // One that was turned away still leads the others.
        let foreign = heartbeat(9, 9, 8, Some(STATE));
        sent(&mut raft, later, |raft, out| {
            raft.step(later, 3, foreign, out);
        });
        let long = later + 10 * patience;
        let still = heartbeat(9, 9, 8, Some(state));
        sent(&mut raft, long, |raft, out| raft.step(long, 3, still, out));
        assert!(raft.foreign().is_some() && !raft.status().leaderless);
    }

    #[test]
    fn a_follower_that_compared_nothing_confirms_no_read() {
        let apart = Held {
            index: 5,
            term: 1,
            origin: Digest::default(),
        };
        for (apart, reads) in [(Some(apart), false), (None, true)] {
            let (mut raft, now) = elected();
            let step = |raft: &mut Raft, message| {
                let mut out = Vec::new();
                raft.step(now, 2, message, &mut out);
                out.iter().any(|e| matches!(e, Effect::ReadReady { .. }))
            };
            let index = Message::AppendReply {
                term: 2,
                success: true,
                index: 6,
                hint: 0,
            };
            step(&mut raft, index);
            sent(&mut raft, now, |raft, out| raft.read_index(now, 1, out));
            let reply = Message::HeartbeatReply {
                term: 2,
                seq: 9,
                apart,
            };
            assert_eq!(step(&mut raft, reply), reads);
        }
    }
}
