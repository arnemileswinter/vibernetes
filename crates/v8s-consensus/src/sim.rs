//! Deterministic simulation: several cores, a network that delays, drops,
//! duplicates and partitions, disks that are slow and lose unsynced work on a
//! crash, clocks that run at different rates, all driven by one seeded
//! scheduler in virtual time. Every run checks the Raft safety properties as
//! it goes and the linearizability of what clients saw at the end.

mod history;
mod scenarios;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bytes::Bytes;

use self::history::{Call, Op, linearizable};
use crate::core::{Change, Config, Effect, Load, Raft, RecoverError, Role, Save};
use crate::entry::{Digest, Entry, Index, KeyPin, Membership, NodeId, Payload, SnapshotMeta, Term};
use crate::message::Message;
use crate::reads::Reads;
use crate::storage::{LogStore, Memory};
use crate::vouch::Word;

#[derive(Clone, Copy, Debug, Default)]
pub struct Faults {
    pub partitions: bool,
    pub crashes: bool,
    pub loss_permille: u64,
    pub duplicate_permille: u64,
    pub slow_disks: bool,
    pub skew: bool,
    pub membership: bool,
    pub compaction: bool,
    pub transfers: bool,
    /// The leader hands over, waits for that no longer than a server that is
    /// told to stop, and is gone.
    pub stops: bool,
    /// Sabotage: a crash loses the last write the disk acknowledged.
    pub lying_disk: bool,
    /// Every sync of every disk takes about this long, always, and the
    /// servers run with the timing they ship with. Zero: off.
    pub steady_disk_ms: u64,
    /// How often a write takes long from the leader that makes it to the log.
    pub late_permille: u64,
    /// One follower restarts on the disk it had a while before.
    pub set_back: bool,
    /// How often a state machine takes a whole image for a damaged one.
    pub refused_permille: u64,
    /// Removed servers go on and claim in every election to hold a log
    /// longer than anybody's.
    pub liars: bool,
    /// Sabotage: a member has a word for another only while it can confirm
    /// it with the majority.
    pub only_confirmed_words: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub seed: u64,
    pub voters: usize,
    pub spares: usize,
    /// How many of the voters, the last ones, lack the state from before the
    /// first entry of the log.
    pub hollow: usize,
    /// Whether those had it once and lost it, and not only never got it.
    pub hollow_lost_it: bool,
    pub clients: usize,
    pub chaos_ms: u64,
    pub faults: Faults,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub terms: u64,
    /// Leaderships that began before the final settling.
    pub chaos_terms: u64,
    pub writes: u64,
    /// Writes made under an earlier leadership of the server that led again
    /// when they were proposed.
    pub outlived: u64,
    pub reads: u64,
    pub unknown: u64,
    pub committed: u64,
    pub crashes: u64,
    pub installs: u64,
    pub changes: u64,
    pub transfers: u64,
    /// Leaders that were told to stop, and those of them that saw another
    /// one lead before they were gone.
    pub stops: u64,
    pub handed: u64,
    pub loads: u64,
    /// Servers that found at start that they lack state, and ended for good.
    pub gone: u64,
    /// Whole images a state machine did not take.
    pub refused: u64,
    /// Messages of servers that nobody the receiver knows had a word for.
    pub unheard: u64,
    /// Lies about a log that a server heard.
    pub lies: u64,
    /// Runs that broke a promise after a server that was set back took part
    /// in an election.
    pub limit: u64,
}

const KEYS: u64 = 3;
/// How long a server that is told to stop waits for another one to lead.
const STOP_MS: u64 = 2000;
/// What the ids of a server that joins again and again are apart.
const LIVES: u64 = 100;
/// A register and its value that the servers of the first configuration hold
/// before the first entry of the log, and that is in no entry.
const FOUNDING: (u64, u64) = (u64::MAX, u64::MAX);
/// The name of the founding state.
const FOUNDED: Digest = Digest([0xF0; 16]);
const TICK_MS: u64 = 10;
const OP_TIMEOUT_MS: u64 = 4000;
const SETTLE_MS: u64 = 20_000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn between(&mut self, low: u64, high: u64) -> u64 {
        low + self.below(high - low + 1)
    }

    fn chance(&mut self, permille: u64) -> bool {
        self.below(1000) < permille
    }
}

/// The pin of the key a server is admitted with: another one each time.
fn key_pin(id: NodeId, admission: u64) -> KeyPin {
    let mut pin = [0; 48];
    for (at, chunk) in pin.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&mix(mix(id, admission), at as u64).to_le_bytes());
    }
    KeyPin(pin)
}

fn mix(a: u64, b: u64) -> u64 {
    let mut z = a ^ b.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 32)).wrapping_mul(0xD6E8_FEB8_6659_FD93);
    z ^ (z >> 32)
}

fn entry_hash(entry: &Entry) -> u64 {
    let mut hash = mix(entry.term, 1);
    match &entry.payload {
        Payload::Noop => {}
        Payload::Command(data) => {
            for byte in data {
                hash = mix(hash, u64::from(*byte));
            }
        }
        Payload::Membership(m) => {
            for (id, member) in &m.members {
                hash = mix(mix(hash, *id), u64::from(member.voter) + 2);
                for byte in member.key.0 {
                    hash = mix(hash, u64::from(byte));
                }
            }
        }
    }
    hash
}

/// The replicated state: a few registers.
#[derive(Clone, Default, PartialEq, Eq)]
struct Machine {
    kv: BTreeMap<u64, u64>,
    applied: Index,
    state: Digest,
    /// How many writes made it what it is.
    writes: u64,
}

impl Machine {
    fn digest(&self) -> u64 {
        self.kv
            .iter()
            .fold(7, |hash, (k, v)| mix(mix(hash, *k), *v))
    }

    fn encode(&self) -> Bytes {
        let mut out = self.applied.to_le_bytes().to_vec();
        out.extend_from_slice(&self.writes.to_le_bytes());
        for (k, v) in &self.kv {
            out.extend_from_slice(&k.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.into()
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let word = |at: usize| Some(u64::from_le_bytes(raw.get(at..at + 8)?.try_into().ok()?));
        if !raw.len().is_multiple_of(16) {
            return None;
        }
        let mut machine = Self {
            kv: BTreeMap::new(),
            applied: word(0)?,
            state: Digest::default(),
            writes: word(8)?,
        };
        for at in (16..raw.len()).step_by(16) {
            machine.kv.insert(word(at)?, word(at + 8)?);
        }
        Some(machine)
    }
}

fn command(term: Term, key: u64, value: u64, padding: usize) -> Bytes {
    let mut out = key.to_le_bytes().to_vec();
    out.extend_from_slice(&value.to_le_bytes());
    out.extend_from_slice(&term.to_le_bytes());
    out.resize(24 + padding, 0xAA);
    out.into()
}

/// Key, value, and the term it was made in.
fn parse(data: &[u8]) -> (u64, u64, Term) {
    let word = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
    (word(0), word(8), word(16))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    Pending,
    Done,
    /// Certainly without effect.
    Failed,
    Unknown,
}

struct Record {
    client: usize,
    key: u64,
    write: Option<u64>,
    read: Option<u64>,
    invoke: u64,
    complete: u64,
    outcome: Outcome,
}

struct Node {
    id: NodeId,
    raft: Option<Raft>,
    disk: Memory,
    /// The disk as it was before the last completed save.
    disk_before: Memory,
    /// Disk and state machine as they were when somebody made a copy.
    copy: Option<(Memory, Machine)>,
    set_back: bool,
    /// Images it took.
    installs: u64,
    /// The members as it was told when it was let in.
    known: Membership,
    saving: Option<Save>,
    machine: Machine,
    durable: Machine,
    incarnation: u64,
    rate_permille: u64,
    slow_disk: bool,
    machine_busy_until: u64,
    sources: BTreeMap<NodeId, Bytes>,
    sink: Vec<u8>,
    proposals: BTreeMap<Index, (Term, usize)>,
    /// The process's own; clients wait for it as for a server.
    asked: Reads<usize>,
    read_waits: Vec<(Index, usize)>,
    was_leader: bool,
    /// Told to stop, and gone by then.
    stopping: Option<u64>,
    /// Lacks the state from before the log.
    hollow: bool,
    /// Ended for that reason; whoever starts it again gets nowhere.
    gone: bool,
}

enum Ev {
    /// See [`Faults::set_back`].
    Copy,
    SetBack,
    Tick(usize),
    /// What a leader made of a write reaches the log.
    Propose {
        node: usize,
        incarnation: u64,
        term: Term,
        data: Bytes,
        record: Record,
    },
    Deliver {
        to: NodeId,
        from: NodeId,
        message: Message,
    },
    Saved {
        node: usize,
        incarnation: u64,
        generation: u64,
    },
    Loaded {
        node: usize,
        incarnation: u64,
        token: Load,
        from: Index,
        to: Index,
        max_bytes: usize,
    },
    Applied {
        node: usize,
        incarnation: u64,
        entries: Vec<Entry>,
    },
    SnapOpened {
        node: usize,
        incarnation: u64,
        to: NodeId,
    },
    SnapRead {
        node: usize,
        incarnation: u64,
        to: NodeId,
        offset: u64,
        max_bytes: usize,
    },
    SnapWritten {
        node: usize,
        incarnation: u64,
        offset: u64,
        data: Bytes,
    },
    SnapInstalled {
        node: usize,
        incarnation: u64,
        meta: SnapshotMeta,
    },
    Client(usize),
    Timeout(usize),
    Fault,
    Admin,
}

/// What becomes of the one server that still holds what was agreed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Holder {
    /// The others go on from what it holds.
    Agrees,
    /// It follows nobody and keeps what it holds.
    Apart,
    /// The leader's log no longer reaches back to where they part, and an
    /// image does not say what it lacks.
    Replaced,
}

pub struct World {
    opt: Options,
    rng: Rng,
    time: u64,
    seq: u64,
    queue: BTreeMap<(u64, u64), Ev>,
    nodes: Vec<Node>,
    blocked: BTreeSet<(usize, usize)>,
    chaos: bool,
    /// Term, entry hash and resulting state digest of every committed index.
    committed: Vec<(Term, u64, u64)>,
    committed_values: HashSet<u64>,
    dropped_values: HashSet<u64>,
    written: HashMap<(Index, Term), u64>,
    /// Every key pin a server was ever proposed with.
    issued: BTreeSet<(NodeId, KeyPin)>,
    /// Every member whose removal committed.
    removed: BTreeSet<NodeId>,
    /// The votes of servers that were set back.
    forgetful: BTreeSet<(Term, NodeId)>,
    /// A leader was elected with the vote of a server that was set back, or
    /// such a server became a voter.
    tainted: bool,
    admissions: u64,
    /// The pins of the last committed configuration, and those that a
    /// committed configuration dropped.
    pinned: BTreeMap<NodeId, KeyPin>,
    retired: BTreeSet<KeyPin>,
    leaders: BTreeMap<Term, NodeId>,
    records: Vec<Record>,
    next_value: u64,
    next_read: u64,
    violation: Option<String>,
    /// What was agreed on is lost for a reason that is no fault of the
    /// protocol: only what [`World::never`] reports counts from then on.
    excused: bool,
    /// The content that belongs to each name of a state.
    named: BTreeMap<[u8; 16], u64>,
    stats: Stats,
}

impl World {
    pub fn new(opt: Options) -> Self {
        let mut rng = Rng(opt.seed);
        let membership = Membership {
            members: (1..=opt.voters as u64)
                .map(|id| {
                    (
                        id,
                        crate::entry::Member {
                            address: String::new(),
                            voter: true,
                            key: key_pin(id, 0),
                        },
                    )
                })
                .collect(),
            removed: BTreeSet::new(),
        };
        let pinned: BTreeMap<NodeId, KeyPin> = membership
            .members
            .iter()
            .map(|(id, member)| (*id, member.key))
            .collect();
        let nodes = (0..opt.voters + opt.spares)
            .map(|n| {
                let hollow = n < opt.voters && n >= opt.voters - opt.hollow;
                let floor = if n < opt.voters {
                    let named = if hollow && !opt.hollow_lost_it {
                        Digest::default()
                    } else {
                        FOUNDED
                    };
                    SnapshotMeta {
                        index: 0,
                        term: 0,
                        state: named,
                        origin: named,
                        terms: Vec::new(),
                        membership: membership.clone(),
                    }
                } else {
                    SnapshotMeta::default()
                };
                let disk = Memory::new(floor);
                let mut machine = Machine::default();
                if n < opt.voters && !hollow {
                    machine.kv.insert(FOUNDING.0, FOUNDING.1);
                    machine.state = FOUNDED;
                }
                Node {
                    id: n as u64 + 1,
                    raft: None,
                    disk_before: disk.fork(),
                    copy: None,
                    set_back: false,
                    installs: 0,
                    known: Membership::default(),
                    disk,
                    saving: None,
                    durable: machine.clone(),
                    machine,
                    incarnation: 0,
                    rate_permille: if opt.faults.skew {
                        rng.between(700, 1400)
                    } else {
                        1000
                    },
                    slow_disk: false,
                    machine_busy_until: 0,
                    sources: BTreeMap::new(),
                    sink: Vec::new(),
                    proposals: BTreeMap::new(),
                    asked: Reads::new(n as u64 + 1, 0),
                    read_waits: Vec::new(),
                    was_leader: false,
                    stopping: None,
                    hollow,
                    gone: false,
                }
            })
            .collect();
        let mut world = Self {
            opt,
            rng,
            time: 0,
            seq: 0,
            queue: BTreeMap::new(),
            nodes,
            blocked: BTreeSet::new(),
            chaos: true,
            committed: Vec::new(),
            committed_values: HashSet::new(),
            dropped_values: HashSet::new(),
            written: HashMap::new(),
            issued: pinned.iter().map(|(id, key)| (*id, *key)).collect(),
            admissions: 0,
            removed: BTreeSet::new(),
            tainted: false,
            forgetful: BTreeSet::new(),
            pinned,
            retired: BTreeSet::new(),
            leaders: BTreeMap::new(),
            records: Vec::new(),
            next_value: 1,
            next_read: 1,
            violation: None,
            excused: false,
            named: BTreeMap::new(),
            stats: Stats::default(),
        };
        for n in 0..world.nodes.len() {
            world.restart(n);
            let at = world.rng.below(TICK_MS);
            world.schedule(at, Ev::Tick(n));
        }
        for client in 0..world.opt.clients {
            let at = world.rng.between(600, 900);
            world.schedule(at, Ev::Client(client));
        }
        world.schedule(1000, Ev::Fault);
        world.schedule(500, Ev::Admin);
        if world.opt.faults.set_back {
            let at = world.rng.between(2000, 5000);
            world.schedule(at, Ev::Copy);
            world.schedule(at + 3000, Ev::SetBack);
        }
        world
    }

    fn config(&self, id: NodeId) -> Config {
        let seed = self.opt.seed ^ id.wrapping_mul(0x5851_F42D_4C95_7F2D);
        if self.opt.faults.steady_disk_ms > 0 {
            return Config::new(id, seed);
        }
        Config {
            heartbeat_ms: 50,
            election_min_ms: 300,
            election_max_ms: 600,
            max_message_bytes: 600,
            window_bytes: 2400,
            cache_bytes: 1500,
            max_pending_bytes: 20_000,
            max_entry_bytes: 4096,
            snapshot_chunk_bytes: 24,
            install_timeout_ms: 600_000,
            max_reads: 64,
            promote_lag_bytes: 2000,
            ..Config::new(id, seed)
        }
    }

    fn schedule(&mut self, delay: u64, event: Ev) {
        self.seq += 1;
        self.queue.insert((self.time + delay, self.seq), event);
    }

    /// Holds a configuration that committed against the keys servers were
    /// admitted with: each member has the key it was proposed with, and a
    /// key that a configuration dropped is never a member's again.
    fn repin(&mut self, agreed: &Membership) -> Result<(), String> {
        for (id, member) in &agreed.members {
            if !self.issued.contains(&(*id, member.key)) {
                return Err(format!("member {id} is pinned to a key it never had"));
            }
            if self.retired.contains(&member.key) {
                return Err(format!(
                    "the key of the removed member {id} is pinned again"
                ));
            }
        }
        for (id, key) in &self.pinned {
            if agreed.members.get(id).map(|member| member.key) != Some(*key) {
                self.retired.insert(*key);
            }
        }
        self.pinned = agreed.members.iter().map(|(id, m)| (*id, m.key)).collect();
        if !agreed.removed.is_superset(&self.removed) {
            return Err("a configuration forgot a removed member".to_owned());
        }
        self.removed.clone_from(&agreed.removed);
        Ok(())
    }

    fn fail(&mut self, what: impl std::fmt::Display) {
        if self.tainted && !self.excused {
            self.stats.limit = 1;
            self.excused = true;
            let (seed, time) = (self.opt.seed, self.time);
            println!("seed {seed} at {time} ms, after a server was set back: {what}");
        }
        if !self.excused {
            self.never(what);
        }
    }

    /// Reports what must not happen whatever became of the disks.
    fn never(&mut self, what: impl std::fmt::Display) {
        if self.violation.is_none() {
            self.violation = Some(format!(
                "seed {} at {} ms: {what}",
                self.opt.seed, self.time
            ));
        }
    }

    fn clock(&self, n: usize) -> u64 {
        self.time * self.nodes[n].rate_permille / 1000
    }

    fn alive(&self, n: usize, incarnation: u64) -> bool {
        self.nodes[n].raft.is_some() && self.nodes[n].incarnation == incarnation
    }

    fn with_raft(&mut self, n: usize, call: impl FnOnce(&mut Raft, u64, &mut Vec<Effect>)) {
        let now = self.clock(n);
        let Some(mut raft) = self.nodes[n].raft.take() else {
            return;
        };
        let mut out = Vec::new();
        call(&mut raft, now, &mut out);
        self.observe(n, &raft);
        if raft.set_back() {
            if !self.nodes[n].set_back {
                self.never(format!("node {} takes its disk for an old one", n + 1));
            }
            self.nodes[n].gone = true;
            self.stats.gone += 1;
            self.nodes[n].incarnation += 1;
            return;
        }
        self.nodes[n].raft = Some(raft);
        for effect in out {
            self.effect(n, effect);
        }
    }

    fn observe(&mut self, n: usize, raft: &Raft) {
        if raft.foreign().is_some() && !self.differ() {
            self.never(format!("node {} turned a leader away", n + 1));
        }
        if self.nodes[n].set_back {
            self.forgetful.extend(raft.vote());
        }
        let status = raft.status();
        let leads = status.role == Role::Leader;
        let state = self.nodes[n].hollow == self.hollow_majority();
        if !state && status.role == Role::Leader {
            self.fail(format!("node {} leads those who hold another state", n + 1));
        }
        if leads && !self.nodes[n].was_leader {
            self.stats.terms += 1;
            // Such a vote may be against what the voter had promised.
            self.tainted |= self.forgetful.contains(&(status.term, status.id));
            if self.removed.contains(&status.id) {
                self.fail(format!("{} was removed and leads", status.id));
            }
            if let Some(other) = self.leaders.insert(status.term, status.id) {
                self.fail(format!(
                    "election safety: {other} and {} lead term {}",
                    status.id, status.term
                ));
            }
            if status.last_index < self.committed.len() as u64 {
                self.fail(format!(
                    "leader completeness: leader {} ends at {}",
                    status.id, status.last_index
                ));
            }
            for index in status.first_index.max(1)..=self.committed.len() as u64 {
                if raft.term_at(index) != Some(self.committed[index as usize - 1].0) {
                    self.fail(format!(
                        "leader completeness: leader {} differs at {index}",
                        status.id
                    ));
                    break;
                }
            }
        }
        self.nodes[n].was_leader = leads;
    }

    fn effect(&mut self, n: usize, effect: Effect) {
        let incarnation = self.nodes[n].incarnation;
        match effect {
            Effect::Send { to, message } => self.transmit(n, to, &message),
            Effect::Save(save) => {
                for entry in &save.entries {
                    let hash = entry_hash(entry);
                    if *self
                        .written
                        .entry((entry.index, entry.term))
                        .or_insert(hash)
                        != hash
                    {
                        self.fail(format!(
                            "log matching: two entries at {} term {}",
                            entry.index, entry.term
                        ));
                    }
                }
                let generation = save.generation;
                self.nodes[n].saving = Some(save);
                let steady = self.opt.faults.steady_disk_ms;
                let delay = if steady > 0 {
                    self.rng.between(steady, steady + steady / 4)
                } else if self.nodes[n].slow_disk {
                    self.rng.between(200, 2000)
                } else {
                    self.rng.between(1, 12)
                };
                self.schedule(
                    delay,
                    Ev::Saved {
                        node: n,
                        incarnation,
                        generation,
                    },
                );
            }
            Effect::Load {
                token,
                from,
                to,
                max_bytes,
            } => {
                let delay = self.rng.between(1, 10);
                self.schedule(
                    delay,
                    Ev::Loaded {
                        node: n,
                        incarnation,
                        token,
                        from,
                        to,
                        max_bytes,
                    },
                );
            }
            Effect::Apply(entries) => {
                let delay = self.machine_slot(n);
                self.schedule(
                    delay,
                    Ev::Applied {
                        node: n,
                        incarnation,
                        entries,
                    },
                );
            }
            Effect::SnapshotOpen { to } => {
                let delay = self.rng.between(1, 10);
                self.schedule(
                    delay,
                    Ev::SnapOpened {
                        node: n,
                        incarnation,
                        to,
                    },
                );
            }
            Effect::SnapshotRead {
                to,
                offset,
                max_bytes,
            } => {
                self.schedule(
                    1,
                    Ev::SnapRead {
                        node: n,
                        incarnation,
                        to,
                        offset,
                        max_bytes,
                    },
                );
            }
            Effect::SnapshotClose { to } => {
                self.nodes[n].sources.remove(&to);
            }
            Effect::SnapshotWrite { offset, data, .. } => {
                let delay = self.rng.between(1, 5);
                self.schedule(
                    delay,
                    Ev::SnapWritten {
                        node: n,
                        incarnation,
                        offset,
                        data,
                    },
                );
            }
            Effect::SnapshotInstall(meta) => {
                let delay = self.machine_slot(n) + self.rng.between(1, 50);
                self.nodes[n].machine_busy_until = self.time + delay;
                self.schedule(
                    delay,
                    Ev::SnapInstalled {
                        node: n,
                        incarnation,
                        meta,
                    },
                );
            }
            Effect::ReadReady { id, index } => {
                let waiting = self.nodes[n].asked.answered(id).into_iter();
                let waiting: Vec<_> = waiting.map(|record| (index, record)).collect();
                self.nodes[n].read_waits.extend(waiting);
                self.finish_reads(n);
                self.ask(n);
            }
            Effect::ReadFailed { id } => {
                for record in self.nodes[n].asked.answered(id) {
                    self.finish(record, Outcome::Failed, None);
                }
                self.ask(n);
            }
            Effect::Leadership(_) => {}
        }
    }

    /// Delay after which the state machine is free; its work is strictly in order.
    fn machine_slot(&mut self, n: usize) -> u64 {
        let at = self.nodes[n].machine_busy_until.max(self.time) + self.rng.between(1, 5);
        self.nodes[n].machine_busy_until = at;
        at - self.time
    }

    /// The node that has the id `id`, unless it joined anew since then.
    fn place(&self, id: NodeId) -> Option<usize> {
        self.nodes.iter().position(|node| node.id == id)
    }

    /// Makes `n`, which was removed, a new server without anything.
    fn renew(&mut self, n: usize) {
        self.crash(n);
        let node = &mut self.nodes[n];
        node.id += LIVES;
        node.disk = Memory::new(SnapshotMeta::default());
        node.disk_before = node.disk.fork();
        node.durable = Machine::default();
        node.machine = Machine::default();
        node.set_back = false;
        node.gone = false;
        node.known = Membership::default();
        self.restart(n);
    }

    fn linked(&self, a: usize, b: usize) -> bool {
        a == b || !(self.blocked.contains(&(a, b)) || self.blocked.contains(&(b, a)))
    }

    /// Whether `n` hears the server `from`, which no configuration needs to
    /// name: what the transport does, with a read barrier in no time.
    fn hears(&self, n: usize, from: NodeId) -> bool {
        let Some(raft) = &self.nodes[n].raft else {
            return false;
        };
        let own = match raft.membership() {
            none if none.members.is_empty() => &self.nodes[n].known,
            own => own,
        };
        let asked = own.members.keys().filter_map(|id| self.place(*id));
        own.members.contains_key(&from)
            || asked
                .filter(|other| *other != n && self.linked(n, *other))
                .any(|other| self.word(other, from).opens(own.removed.contains(&from)))
    }

    fn word(&self, n: usize, of: NodeId) -> Word {
        let Some(raft) = &self.nodes[n].raft else {
            return Word::No;
        };
        let leader = raft.leadership().leader;
        let confirming = leader.and_then(|id| self.place(id)).filter(|leader| {
            let Some(leads) = self.nodes[*leader].raft.as_ref() else {
                return false;
            };
            let term = leads.leadership().term;
            let follows = |id: NodeId| {
                self.place(id).is_some_and(|voter| {
                    let raft = self.nodes[voter].raft.as_ref();
                    self.linked(*leader, voter)
                        && raft.is_some_and(|raft| raft.leadership().term == term)
                })
            };
            let voters = leads.membership().voters().filter(|id| follows(*id));
            self.leads(*leader).is_some()
                && self.linked(n, *leader)
                && voters.count() >= leads.membership().quorum()
        });
        // Past the barrier a member holds what the leader holds.
        let holds = confirming.and_then(|leader| self.nodes[leader].raft.as_ref());
        let listed = holds.unwrap_or(raft).membership().members.contains_key(&of);
        let led = !raft.status().leaderless || self.opt.faults.only_confirmed_words;
        Word::of(listed, confirming.is_some(), led)
    }

    fn transmit(&mut self, from: usize, to: NodeId, message: &Message) {
        let copies = if self.chaos && self.rng.chance(self.opt.faults.loss_permille) {
            0
        } else if self.chaos && self.rng.chance(self.opt.faults.duplicate_permille) {
            2
        } else {
            1
        };
        for _ in 0..copies {
            let delay = self.rng.between(1, 25);
            let message = message.clone();
            self.schedule(
                delay,
                Ev::Deliver {
                    to,
                    from: self.nodes[from].id,
                    message,
                },
            );
        }
    }

    fn finish(&mut self, record: usize, outcome: Outcome, read: Option<u64>) {
        let time = self.time;
        let entry = &mut self.records[record];
        if entry.outcome != Outcome::Pending {
            return;
        }
        entry.outcome = outcome;
        entry.complete = time;
        entry.read = read;
        let (client, value) = (entry.client, entry.write);
        match (outcome, value) {
            (Outcome::Done, Some(_)) => self.stats.writes += 1,
            (Outcome::Done, None) => self.stats.reads += 1,
            (Outcome::Unknown, _) => self.stats.unknown += 1,
            (Outcome::Failed, Some(value)) => {
                if self.committed_values.contains(&value) {
                    self.fail(format!("write {value} was reported lost but is committed"));
                }
                self.dropped_values.insert(value);
            }
            _ => {}
        }
        if client != usize::MAX {
            let think = self.rng.between(1, 60);
            self.schedule(think, Ev::Client(client));
        }
    }

    fn ask(&mut self, n: usize) {
        let now = self.clock(n);
        let node = &mut self.nodes[n];
        let Some(raft) = &node.raft else { return };
        if let Some(id) = node.asked.next(now, raft.leadership()) {
            self.with_raft(n, |raft, now, out| raft.read_index(now, id, out));
        }
    }

    fn finish_reads(&mut self, n: usize) {
        let applied = self.nodes[n].machine.applied;
        let waits = std::mem::take(&mut self.nodes[n].read_waits);
        for (index, record) in waits {
            if applied >= index {
                let value = self.nodes[n]
                    .machine
                    .kv
                    .get(&self.records[record].key)
                    .copied();
                self.finish(record, Outcome::Done, value);
            } else {
                self.nodes[n].read_waits.push((index, record));
            }
        }
    }

    fn step(&mut self) -> bool {
        let Some(((time, _), event)) = self.queue.pop_first() else {
            return false;
        };
        self.time = time;
        match event {
            Ev::Tick(n) => {
                self.with_raft(n, Raft::tick);
                self.ask(n);
                self.finish_stop(n);
                self.schedule(TICK_MS, Ev::Tick(n));
            }
            Ev::Deliver { to, from, message } => {
                let (Some(to), Some(source)) = (self.place(to), self.place(from)) else {
                    return true;
                };
                if !self.hears(to, from) {
                    self.stats.unheard += 1;
                    return true;
                }
                if !self.blocked.contains(&(source, to)) {
                    let mut message = message;
                    if self.opt.faults.liars
                        && self.removed.contains(&from)
                        && let Message::Vote {
                            term,
                            last_index,
                            last_term,
                            ..
                        } = &mut message
                    {
                        (*last_index, *last_term) = (1 << 40, *term);
                        self.stats.lies += 1;
                    }
                    self.with_raft(to, |raft, now, out| raft.step(now, from, message, out));
                }
            }
            Ev::Saved {
                node,
                incarnation,
                generation,
            } => {
                if self.alive(node, incarnation)
                    && let Some(save) = self.nodes[node].saving.take()
                {
                    self.nodes[node].disk_before = self.nodes[node].disk.fork();
                    self.nodes[node].disk.save(&save).unwrap();
                    self.with_raft(node, |raft, now, out| raft.saved(now, generation, out));
                }
            }
            Ev::Loaded {
                node,
                incarnation,
                token,
                from,
                to,
                max_bytes,
            } => {
                if self.alive(node, incarnation) {
                    self.stats.loads += 1;
                    let entries = self.nodes[node].disk.read(from, to, max_bytes).unwrap();
                    self.with_raft(node, |raft, now, out| raft.loaded(now, token, entries, out));
                }
            }
            Ev::Applied {
                node,
                incarnation,
                entries,
            } => {
                if self.alive(node, incarnation) {
                    self.apply(node, entries);
                }
            }
            Ev::SnapOpened {
                node,
                incarnation,
                to,
            } => {
                if self.alive(node, incarnation) {
                    let source = self.nodes[node].machine.encode();
                    let index = self.nodes[node].machine.applied;
                    let size = source.len() as u64;
                    self.nodes[node].sources.insert(to, source);
                    self.with_raft(node, |raft, now, out| {
                        raft.snapshot_opened(now, to, Some((index, size)), out);
                    });
                }
            }
            Ev::SnapRead {
                node,
                incarnation,
                to,
                offset,
                max_bytes,
            } => {
                if self.alive(node, incarnation) {
                    let chunk = self.nodes[node].sources.get(&to).map(|source| {
                        let start = (offset as usize).min(source.len());
                        let end = (start + max_bytes).min(source.len());
                        (source.slice(start..end), end == source.len())
                    });
                    self.with_raft(node, |raft, now, out| {
                        raft.snapshot_chunk(now, to, offset, chunk, out);
                    });
                }
            }
            Ev::SnapWritten {
                node,
                incarnation,
                offset,
                data,
            } => {
                if self.alive(node, incarnation) {
                    let sink = &mut self.nodes[node].sink;
                    if offset == 0 {
                        sink.clear();
                    }
                    let ok = sink.len() as u64 == offset;
                    sink.extend_from_slice(&data);
                    if !ok {
                        self.fail(format!(
                            "node {} got a snapshot chunk out of order",
                            node + 1
                        ));
                    }
                    self.with_raft(node, |raft, now, out| raft.snapshot_written(now, true, out));
                }
            }
            Ev::SnapInstalled {
                node,
                incarnation,
                meta,
            } => {
                if self.alive(node, incarnation) {
                    self.install(node, &meta);
                }
            }
            Ev::Client(client) => self.client(client),
            Ev::Propose {
                node,
                incarnation,
                term,
                data,
                record,
            } => {
                let alive = self.nodes[node].incarnation == incarnation;
                self.propose(node, term, data, record, alive);
            }
            Ev::Timeout(record) => {
                let outcome = if self.records[record].write.is_some() {
                    Outcome::Unknown
                } else {
                    Outcome::Failed
                };
                self.finish(record, outcome, None);
            }
            Ev::Copy => {
                for node in &mut self.nodes {
                    node.copy = Some((node.disk.fork(), node.durable.clone()));
                }
            }
            Ev::SetBack => {
                let n = self.rng.below(self.nodes.len() as u64) as usize;
                if self.nodes[n].was_leader {
                    self.schedule(10, Ev::SetBack);
                } else {
                    self.set_back(n);
                }
            }
            Ev::Fault => {
                if self.chaos {
                    self.fault();
                    let next = self.rng.between(100, 1500);
                    self.schedule(next, Ev::Fault);
                }
            }
            Ev::Admin => {
                self.admin();
                let next = self.rng.between(50, 400);
                self.schedule(next, Ev::Admin);
            }
        }
        self.violation.is_none()
    }

    fn apply(&mut self, n: usize, entries: Vec<Entry>) {
        let Some(last) = entries.last().map(|e| e.index) else {
            return;
        };
        for entry in entries {
            let machine = &mut self.nodes[n].machine;
            if entry.index != machine.applied + 1 {
                let applied = machine.applied;
                return self.fail(format!(
                    "node {} applies {} after {applied}",
                    n + 1,
                    entry.index
                ));
            }
            machine.applied = entry.index;
            machine.state = entry.state;
            machine.writes += u64::from(matches!(entry.payload, Payload::Command(_)));
            let mut value = None;
            if let Payload::Command(data) = &entry.payload {
                let (key, written, made) = parse(data);
                if made != entry.term {
                    return self.fail(format!(
                        "write {written} was made in term {made} and is in the log in {}",
                        entry.term
                    ));
                }
                machine.kv.insert(key, written);
                value = Some(written);
            }
            let seen = (entry.term, entry_hash(&entry), machine.digest());
            self.name(n);
            if self.excused {
                continue;
            }
            match self.committed.get(entry.index as usize - 1) {
                Some(first) if *first == seen => {}
                Some(_) => {
                    return self.fail(format!(
                        "state machine safety: node {} at {}",
                        n + 1,
                        entry.index
                    ));
                }
                None if entry.index as usize == self.committed.len() + 1 => {
                    self.committed.push(seen);
                    self.stats.committed += 1;
                    if let Payload::Membership(agreed) = &entry.payload
                        && let Err(what) = self.repin(agreed)
                    {
                        return self.fail(what);
                    }
                    if let Some(value) = value {
                        self.committed_values.insert(value);
                        if self.dropped_values.contains(&value) {
                            return self
                                .fail(format!("write {value} was reported lost but is committed"));
                        }
                    }
                }
                None => {
                    return self.fail(format!(
                        "node {} applies {} out of nowhere",
                        n + 1,
                        entry.index
                    ));
                }
            }
            if let Some((term, record)) = self.nodes[n].proposals.remove(&entry.index) {
                let outcome = if term == entry.term {
                    Outcome::Done
                } else {
                    Outcome::Failed
                };
                self.finish(record, outcome, None);
            }
        }
        self.with_raft(n, |raft, now, out| raft.applied(now, last, out));
        self.finish_reads(n);
    }

    /// Whether some server's state is not one that led to that of the others.
    fn differ(&self) -> bool {
        let nodes = &mut self.nodes.iter();
        self.tainted || nodes.any(|node| node.hollow || node.set_back)
    }

    /// One name stands for one state, on every server.
    fn name(&mut self, n: usize) {
        let machine = &self.nodes[n].machine;
        let (state, digest) = (machine.state, machine.digest());
        if *self.named.entry(state.0).or_insert(digest) != digest {
            self.never(format!("node {} holds two states of one name", n + 1));
        }
    }

    fn install(&mut self, n: usize, meta: &SnapshotMeta) {
        let Some(mut machine) = Machine::decode(&self.nodes[n].sink) else {
            return self.fail(format!("node {} received a damaged snapshot", n + 1));
        };
        machine.state = meta.state;
        let expected = match (meta.index as usize).checked_sub(1) {
            Some(before) => self.committed.get(before).map(|c| c.2),
            None => self.named.get(&FOUNDED.0).copied(),
        };
        if self.rng.chance(self.opt.faults.refused_permille) {
            self.stats.refused += 1;
            return self.with_raft(n, |raft, now, out| raft.snapshot_installed(now, false, out));
        }
        if machine.writes < self.nodes[n].machine.writes {
            self.stats.refused += 1;
            if !self.differ() {
                self.never(format!("node {} refuses the state of its leader", n + 1));
            }
            return self.with_raft(n, |raft, now, out| {
                raft.snapshot_installed(now, false, out);
                raft.foreign_image();
            });
        }
        let whole = machine.applied == meta.index && expected == Some(machine.digest());
        if !whole && !self.excused {
            return self.fail(format!(
                "snapshot install: node {} at {}",
                n + 1,
                meta.index
            ));
        }
        // Every term but the founding one began with an entry of its own.
        let mut terms = vec![(0, 0)];
        for (index, (term, ..)) in (1..=meta.index).zip(&self.committed) {
            if terms.last().is_some_and(|last| last.1 != *term) {
                terms.push((index, *term));
            }
        }
        if meta.terms != terms && !self.excused {
            return self.fail(format!(
                "node {} is told other terms: {:?}",
                n + 1,
                meta.terms
            ));
        }
        if machine.applied < self.nodes[n].machine.applied && !self.excused {
            return self.fail(format!("snapshot install moves node {} backwards", n + 1));
        }
        self.stats.installs += 1;
        self.nodes[n].hollow = false;
        self.nodes[n].durable = machine.clone();
        self.nodes[n].machine = machine;
        self.nodes[n].installs += 1;
        self.name(n);
        // What became of proposals the snapshot covers is not visible here.
        let covered: Vec<Index> = self.nodes[n]
            .proposals
            .range(..=meta.index)
            .map(|(i, _)| *i)
            .collect();
        for index in covered {
            if let Some((_, record)) = self.nodes[n].proposals.remove(&index) {
                self.finish(record, Outcome::Unknown, None);
            }
        }
        self.with_raft(n, |raft, now, out| raft.snapshot_installed(now, true, out));
        self.finish_reads(n);
    }

    fn client(&mut self, client: usize) {
        if !self.chaos {
            return;
        }
        let n = self.rng.below(self.nodes.len() as u64) as usize;
        let key = self.rng.below(KEYS);
        let write = self.rng.chance(500);
        let mut record = Record {
            client,
            key,
            write: None,
            read: None,
            invoke: self.time,
            complete: 0,
            outcome: Outcome::Pending,
        };
        let id = self.records.len();
        if write {
            let value = self.next_value;
            self.next_value += 1;
            let padding = if self.rng.chance(50) {
                1500
            } else {
                self.rng.below(120) as usize
            };
            let Some(term) = self.leads(n) else {
                let retry = self.rng.between(5, 80);
                return self.schedule(retry, Ev::Client(client));
            };
            record.write = Some(value);
            let late = if self.rng.chance(self.opt.faults.late_permille) {
                self.rng.between(100, 6000)
            } else {
                self.rng.below(3)
            };
            let event = Ev::Propose {
                node: n,
                incarnation: self.nodes[n].incarnation,
                term,
                data: command(term, key, value, padding),
                record,
            };
            return self.schedule(late, event);
        } else {
            if self.nodes[n].raft.is_none() {
                let retry = self.rng.between(5, 80);
                return self.schedule(retry, Ev::Client(client));
            }
            self.records.push(record);
            let now = self.clock(n);
            self.nodes[n].asked.push(now, id);
            self.ask(n);
        }
        self.schedule(OP_TIMEOUT_MS, Ev::Timeout(id));
    }

    /// The term in which `n` leads with everything applied.
    fn leads(&self, n: usize) -> Option<Term> {
        let leadership = self.nodes[n].raft.as_ref()?.leadership();
        leadership.is_leader.then_some(leadership.term)
    }

    fn propose(&mut self, n: usize, term: Term, data: Bytes, record: Record, alive: bool) {
        if self.leads(n).is_some_and(|now| now != term) {
            self.stats.outlived += 1;
        }
        let mut position = None;
        if alive {
            self.with_raft(n, |raft, now, out| {
                position = raft.propose(now, term, data, out).ok();
            });
        }
        let Some((index, term)) = position else {
            let retry = self.rng.between(5, 80);
            return self.schedule(retry, Ev::Client(record.client));
        };
        let id = self.records.len();
        self.records.push(record);
        self.nodes[n].proposals.insert(index, (term, id));
        self.schedule(OP_TIMEOUT_MS, Ev::Timeout(id));
    }

    fn crash(&mut self, n: usize) {
        let node = &mut self.nodes[n];
        if node.raft.take().is_none() {
            return;
        }
        self.stats.crashes += 1;
        node.incarnation += 1;
        node.was_leader = false;
        node.stopping = None;
        // A write in flight either made it to the platter or it did not.
        let landed = self.rng.chance(500);
        if let Some(save) = node.saving.take() {
            if landed {
                node.disk.save(&save).unwrap();
            }
        } else if self.opt.faults.lying_disk {
            node.set_back = true;
            node.disk = node.disk_before.fork();
        }
        node.machine = node.durable.clone();
        node.sources.clear();
        node.sink.clear();
        node.read_waits.clear();
        self.next_read += 1 << 32;
        node.asked = Reads::new(node.id, self.next_read);
        node.machine_busy_until = 0;
        // Whoever waited on a proposal here never hears of it.
        let orphans: Vec<usize> = std::mem::take(&mut node.proposals)
            .into_values()
            .map(|p| p.1)
            .collect();
        for record in orphans {
            self.finish(record, Outcome::Unknown, None);
        }
    }

    fn stop(&mut self) {
        let Some(n) = (0..self.nodes.len()).find(|n| self.leads(*n).is_some()) else {
            return;
        };
        if self.nodes[n].stopping.is_some() {
            return;
        }
        self.stats.stops += 1;
        self.with_raft(n, |raft, now, out| {
            if let Some(heir) = raft.heir() {
                let _ = raft.transfer(now, heir, out);
            }
        });
        self.nodes[n].stopping = Some(self.time + STOP_MS);
    }

    fn finish_stop(&mut self, n: usize) {
        let node = &self.nodes[n];
        let (Some(until), Some(raft)) = (node.stopping, &node.raft) else {
            return;
        };
        let handed = raft.leadership().leader.is_some_and(|l| l != node.id);
        if handed || self.time >= until {
            self.stats.handed += u64::from(handed);
            self.crash(n);
        }
    }

    fn hollow_majority(&self) -> bool {
        2 * self.opt.hollow > self.opt.voters
    }

    fn set_back(&mut self, n: usize) {
        self.crash(n);
        let node = &mut self.nodes[n];
        if let Some((disk, machine)) = node.copy.take() {
            node.disk = disk;
            node.durable = machine.clone();
            node.machine = machine;
            node.set_back = true;
        }
        self.restart(n);
    }

    fn restart(&mut self, n: usize) {
        if self.nodes[n].raft.is_some() || self.nodes[n].gone {
            return;
        }
        let recovered = self.nodes[n].disk.load().unwrap();
        let durable = &self.nodes[n].machine;
        let applied = (durable.applied, durable.state);
        match Raft::new(
            self.config(self.nodes[n].id),
            recovered,
            applied,
            self.clock(n),
        ) {
            Ok(raft) => self.nodes[n].raft = Some(raft),
            Err(RecoverError::OtherState { .. }) if self.nodes[n].hollow => {
                self.nodes[n].gone = true;
                self.stats.gone += 1;
            }
            Err(e) => self.fail(format!("node {} cannot recover: {e}", n + 1)),
        }
    }

    fn fault(&mut self) {
        let faults = self.opt.faults;
        let count = self.nodes.len();
        let n = self.rng.below(count as u64) as usize;
        match self.rng.below(10) {
            0 | 1 if faults.partitions => {
                // Cut one node off, in one direction or both.
                let (inbound, outbound) = (self.rng.chance(700), self.rng.chance(700));
                for other in (0..count).filter(|other| *other != n) {
                    if inbound {
                        self.blocked.insert((other, n));
                    }
                    if outbound {
                        self.blocked.insert((n, other));
                    }
                }
            }
            2 if faults.partitions => {
                // Split the cluster in two.
                let side: Vec<bool> = (0..count).map(|_| self.rng.chance(500)).collect();
                for a in 0..count {
                    for b in 0..count {
                        if side[a] != side[b] {
                            self.blocked.insert((a, b));
                        }
                    }
                }
            }
            3 | 4 if faults.partitions => self.blocked.clear(),
            5 if faults.stops => self.stop(),
            5 | 6 if faults.crashes => self.crash(n),
            7 | 8 => {
                if let Some(dead) =
                    (0..count).find(|n| self.nodes[*n].raft.is_none() && !self.nodes[*n].gone)
                {
                    self.restart(dead);
                }
            }
            9 if faults.slow_disks => self.nodes[n].slow_disk = !self.nodes[n].slow_disk,
            _ => {}
        }
    }

    fn admin(&mut self) {
        let faults = self.opt.faults;
        let n = self.rng.below(self.nodes.len() as u64) as usize;
        // The state machine makes its work durable now and then, not per entry.
        if self.nodes[n].raft.is_some() && self.rng.chance(400) {
            self.nodes[n].durable = self.nodes[n].machine.clone();
            if faults.compaction && self.rng.chance(600) {
                let keep = self.rng.below(4000);
                let durable = self.nodes[n].durable.applied;
                self.with_raft(n, |raft, now, out| {
                    if let Some(target) = raft.compaction_target(keep, durable) {
                        raft.compact(now, target, out);
                    }
                });
            }
        }
        if !self.chaos {
            return;
        }
        let Some(leader) = (0..self.nodes.len()).find(|n| self.nodes[*n].was_leader) else {
            return;
        };
        let Some(status) = self.nodes[leader].raft.as_ref().map(Raft::status) else {
            return;
        };
        let n = self.rng.below(self.nodes.len() as u64) as usize;
        let target = self.nodes[n].id;
        if faults.membership && self.rng.chance(150) {
            let change = match status.membership.members.get(&target) {
                None if status.membership.removed.contains(&target) => return self.renew(n),
                None => {
                    self.admissions += 1;
                    let key = key_pin(target, self.admissions);
                    self.issued.insert((target, key));
                    Change::AddLearner {
                        id: target,
                        address: String::new(),
                        key,
                    }
                }
                Some(member) if !member.voter => Change::Promote { id: target },
                Some(_) if status.membership.voters().count() > 2 && self.rng.chance(400) => {
                    Change::Remove { id: target }
                }
                Some(_) => return,
            };
            let promoted = matches!(change, Change::Promote { .. });
            if matches!(change, Change::AddLearner { .. }) {
                self.nodes[n].known = status.membership.clone();
            }
            let mut accepted = false;
            self.with_raft(leader, |raft, now, out| {
                accepted = raft.change_membership(now, change, out).is_ok();
            });
            self.stats.changes += u64::from(accepted);
            if promoted && accepted {
                self.voter_is_whole(n, status.first_index);
            }
        } else if faults.transfers && self.rng.chance(60) {
            let mut accepted = false;
            self.with_raft(leader, |raft, now, out| {
                accepted = raft.transfer(now, target, out).is_ok();
            });
            self.stats.transfers += u64::from(accepted);
        }
    }

    /// Whoever gets a vote holds, durably, a state that goes back to the
    /// founding one, and a log that goes on from it into what the leader's
    /// still has: with the leader gone, all that was committed is there.
    fn voter_is_whole(&mut self, n: usize, first_index: Index) {
        let log = self.nodes[n].disk.load().unwrap();
        let last = log.floor.index + log.entries.len() as u64;
        let founded = self.nodes[n].durable.kv.get(&FOUNDING.0) == Some(&FOUNDING.1);
        if !founded || last + 1 < first_index {
            // A learner is promoted for what it confirmed before.
            self.tainted |= self.nodes[n].set_back;
            self.fail(format!(
                "node {} becomes a voter without the whole state: founding state {founded}, log up to {last}, \
                 the leader's from {first_index}",
                n + 1
            ));
        }
    }

    fn run_for(&mut self, duration: u64) -> bool {
        let until = self.time + duration;
        while self
            .queue
            .first_key_value()
            .is_some_and(|((at, _), _)| *at <= until)
        {
            if !self.step() {
                return false;
            }
        }
        self.time = until;
        true
    }

    /// Runs a cluster whose majority lacks the state: whatever they agree on,
    /// the others keep what they hold and take nothing on top of it.
    pub fn run_with_hollow_majority(mut self) -> Result<Stats, String> {
        self.run_for(self.opt.chaos_ms);
        self.chaos = false;
        self.blocked.clear();
        for n in 0..self.nodes.len() {
            self.nodes[n].slow_disk = false;
            self.restart(n);
        }
        self.run_for(SETTLE_MS);
        for n in 0..self.nodes.len() {
            let node = &self.nodes[n];
            if !node.hollow && (node.machine.applied > 0 || node.machine.state != FOUNDED) {
                self.fail(format!("node {} gave up its state", n + 1));
            }
        }
        match self.violation {
            Some(violation) => Err(violation),
            None => Ok(self.stats),
        }
    }

    /// All servers but one are set back to an earlier disk and go on without
    /// that one, which comes back while they serve. Says what became of it,
    /// if it kept its promise: what it held as agreed on, it holds, unless
    /// it took an image in its place.
    pub fn run_with_the_others_set_back(mut self) -> Result<Holder, String> {
        let begin = self.rng.between(1500, 2500);
        self.run_for(begin);
        let holder = self.rng.below(self.nodes.len() as u64) as usize;
        let others: Vec<_> = (0..self.nodes.len()).filter(|n| *n != holder).collect();
        for n in &others {
            let node = &mut self.nodes[*n];
            node.copy = Some((node.disk.fork(), node.durable.clone()));
        }
        let since = self.rng.between(100, 3000);
        self.run_for(since);
        self.excused = true;
        for n in others {
            self.blocked.extend([(holder, n), (n, holder)]);
            self.set_back(n);
        }
        let without = self.rng.between(500, 15_000);
        self.run_for(without);
        // A later term begins above what the one that is away holds.
        if self.rng.chance(500) {
            let leads = |node: &Node| {
                node.raft
                    .as_ref()
                    .is_some_and(|raft| raft.status().role == Role::Leader)
            };
            if let Some(leader) =
                (0..self.nodes.len()).find(|n| *n != holder && leads(&self.nodes[*n]))
            {
                self.crash(leader);
                self.run_for(2000);
                self.restart(leader);
                self.run_for(without);
            }
        }
        let (held, before) = (
            self.nodes[holder].machine.clone(),
            self.nodes[holder].installs,
        );
        self.blocked.clear();
        self.run_for(4000);
        self.chaos = false;
        self.run_for(SETTLE_MS);
        if let Some(violation) = self.violation {
            return Err(violation);
        }
        let node = &self.nodes[holder];
        let raft = node
            .raft
            .as_ref()
            .ok_or("the one that held everything ended")?;
        let content = (node.machine.applied, node.machine.digest());
        if node.installs > before {
            return Ok(Holder::Replaced);
        }
        if raft.foreign().is_some() || !self.nodes.iter().any(|node| node.was_leader) {
            return if content == (held.applied, held.digest()) {
                Ok(Holder::Apart)
            } else {
                Err("it follows nobody and holds something else".to_owned())
            };
        }
        for (n, other) in self.nodes.iter().enumerate() {
            let Some(raft) = &other.raft else { continue };
            let after = raft.state_at(held.applied);
            if after.is_some_and(|state| state != held.state)
                || (other.machine.applied, other.machine.digest()) != content
            {
                return Err(format!(
                    "node {} goes on with another state: at {} of term {}, the one that held \
                     everything is at {} and had {}",
                    n + 1,
                    other.machine.applied,
                    raft.status().term,
                    content.0,
                    held.applied
                ));
            }
        }
        Ok(Holder::Agrees)
    }

    fn cut(&mut self, a: usize, b: usize, cut: bool) {
        for link in [(a, b), (b, a)] {
            if cut {
                self.blocked.insert(link);
            } else {
                self.blocked.remove(&link);
            }
        }
    }

    fn leader(&self) -> Option<usize> {
        (0..self.nodes.len()).find(|n| self.leads(*n).is_some())
    }

    fn change(&mut self, change: &Change) {
        for _ in 0..200 {
            let mut accepted = false;
            if let Some(leader) = self.leader() {
                self.with_raft(leader, |raft, now, out| {
                    accepted = raft.change_membership(now, change.clone(), out).is_ok();
                });
            }
            self.run_for(50);
            if accepted {
                return;
            }
        }
        self.fail("a change of the members was never taken");
    }

    /// One of three members is away while a fourth joins and leads, and
    /// comes back when another one is down and the fourth alone holds all
    /// of the log. Says whether anybody leads then.
    pub fn run_with_a_member_that_returns(mut self) -> Result<bool, String> {
        self.run_for(2000);
        let first = self.leader().ok_or("nobody led")?;
        let (away, down, behind, new) = ((first + 1) % 3, first, (first + 2) % 3, 3);
        for other in [down, behind, new] {
            self.cut(away, other, true);
        }
        let key = key_pin(4, 1);
        self.issued.insert((4, key));
        self.nodes[new].known = self.nodes[first]
            .raft
            .as_ref()
            .ok_or("down")?
            .membership()
            .clone();
        self.change(&Change::AddLearner {
            id: 4,
            address: String::new(),
            key,
        });
        self.change(&Change::Promote { id: 4 });
        for _ in 0..200 {
            if self.leader() == Some(new) {
                break;
            }
            if let Some(leader) = self.leader() {
                self.with_raft(leader, |raft, now, out| {
                    let _ = raft.transfer(now, 4, out);
                });
            }
            self.run_for(100);
        }
        if self.leader() != Some(new) {
            return Err(format!("the new member never led: {:?}", self.violation));
        }
        self.cut(new, behind, true);
        self.with_raft(new, |raft, now, out| {
            let term = raft.leadership().term;
            let _ = raft.propose(now, term, command(term, 0, u64::MAX - 1, 0), out);
        });
        self.run_for(60);
        self.crash(down);
        self.chaos = false;
        self.blocked.clear();
        self.run_for(SETTLE_MS);
        match self.violation.take() {
            Some(violation) => Err(violation),
            None => Ok(self.leader().is_some()),
        }
    }

    /// Runs the chaos, then lets the cluster settle, power-cycles it, and
    /// checks that it converged on a state that explains what clients saw.
    pub fn run(mut self) -> Result<Stats, String> {
        self.run_for(self.opt.chaos_ms);
        self.stats.chaos_terms = self.stats.terms;
        // Settling is about convergence, on ordinary disks and timing.
        self.opt.faults.steady_disk_ms = 0;
        self.chaos = false;
        self.blocked.clear();
        for n in 0..self.nodes.len() {
            self.nodes[n].slow_disk = false;
            self.restart(n);
        }
        self.run_for(SETTLE_MS);
        for n in 0..self.nodes.len() {
            self.crash(n);
        }
        for n in 0..self.nodes.len() {
            self.restart(n);
        }
        self.run_for(SETTLE_MS);
        self.verify_settled();
        self.verify_history();
        match self.violation {
            Some(violation) => Err(violation),
            None => Ok(self.stats),
        }
    }

    /// Whether servers that ended for good leave no majority of the members
    /// in the longest log, which only an operator can help.
    fn short(&self) -> bool {
        let gone = |id| self.place(id).is_none_or(|n| self.nodes[n].gone);
        let rafts = self.nodes.iter().filter_map(|node| node.raft.as_ref());
        rafts
            .filter(|raft| !self.removed.contains(&raft.status().id))
            .max_by_key(|raft| raft.last())
            .is_some_and(|raft| {
                let members = raft.membership();
                members.voters().filter(|id| !gone(*id)).count() < members.quorum()
            })
    }

    fn verify_settled(&mut self) {
        if self.violation.is_some() {
            return;
        }
        if self.short() {
            return;
        }
        let leaders: Vec<usize> = (0..self.nodes.len())
            .filter(|n| {
                self.nodes[*n]
                    .raft
                    .as_ref()
                    .is_some_and(|r| r.leadership().is_leader)
            })
            .collect();
        let [leader] = leaders[..] else {
            return self.fail(format!("liveness: leaders after settling: {leaders:?}"));
        };
        // One last write must go through and reach every member.
        let value = self.next_value;
        let id = self.records.len();
        let mut position = None;
        self.with_raft(leader, |raft, now, out| {
            let term = raft.leadership().term;
            let data = command(term, 0, value, 0);
            position = raft.propose(now, term, data, out).ok();
        });
        let Some((index, term)) = position else {
            return self.fail("liveness: the settled leader refuses a write");
        };
        self.records.push(Record {
            client: usize::MAX,
            key: 0,
            write: Some(value),
            read: None,
            invoke: self.time,
            complete: 0,
            outcome: Outcome::Pending,
        });
        self.nodes[leader].proposals.insert(index, (term, id));
        if !self.run_for(SETTLE_MS) {
            return;
        }
        if self.records[id].outcome != Outcome::Done {
            return self.fail("liveness: the last write did not commit");
        }
        let Some(status) = self.nodes[leader].raft.as_ref().map(Raft::status) else {
            return;
        };
        let total = self.committed.len() as u64;
        let digest = self.nodes[leader].machine.digest();
        for id in status.membership.members.keys() {
            let Some(node) = self.place(*id).map(|n| &self.nodes[n]) else {
                return self.fail(format!("member {id} was removed and is one again"));
            };
            if node.gone && node.set_back {
                continue;
            }
            if node.hollow {
                if node.machine.applied > 0 {
                    return self.fail(format!("member {id} goes on without the state"));
                }
                continue;
            }
            if node.machine.applied != total || node.machine.digest() != digest {
                let applied = node.machine.applied;
                return self.fail(format!(
                    "convergence: member {id} is at {applied} of {total}"
                ));
            }
            let own = node.raft.as_ref().map(Raft::status);
            if own.is_some_and(|own| own.membership != status.membership) {
                return self.fail(format!(
                    "convergence: member {id} holds another configuration"
                ));
            }
        }
        // Every acknowledged write is in the state every member converged on.
        let mut model = BTreeMap::from([(FOUNDING.1, FOUNDING.0)]);
        for record in &self.records {
            if let (Some(value), Outcome::Done) = (record.write, record.outcome)
                && !self.committed_values.contains(&value)
            {
                return self.fail(format!("acknowledged write {value} is lost"));
            }
            if let Some(value) = record.write {
                model.insert(value, record.key);
            }
        }
        for (key, value) in &self.nodes[leader].machine.kv {
            if model.get(value) != Some(key) {
                return self.fail(format!(
                    "register {key} holds {value}, which nobody wrote there"
                ));
            }
        }
    }

    fn verify_history(&mut self) {
        if self.violation.is_some() {
            return;
        }
        for key in 0..KEYS {
            let calls: Vec<Call> = self
                .records
                .iter()
                .filter(|record| record.key == key && record.outcome != Outcome::Failed)
                .map(|record| Call {
                    invoke: record.invoke,
                    complete: (record.outcome == Outcome::Done).then_some(record.complete),
                    op: match record.write {
                        Some(value) => Op::Write(value),
                        None => Op::Read(record.read),
                    },
                })
                .collect();
            if !linearizable(&calls) {
                if std::env::var_os("V8S_SIM_TRACE").is_some() {
                    for call in &calls {
                        println!("{call:?}");
                    }
                }
                return self.fail(format!("history of register {key} is not linearizable"));
            }
        }
    }
}
