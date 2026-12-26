#![allow(clippy::unwrap_used, reason = "test helpers")]

//! Whole nodes over an in-memory transport: the driver, its workers and the
//! public API. Most run on tokio's paused clock, which also moves on while the thread
//! of a log saves: a test that a jump past a timeout would fail runs on the real one.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use v8s_consensus::core::{Change, Config, Recovered, Rejected, Role, Save};
use v8s_consensus::{
    ChangeError, Digest, Entry, Identity, Index, InstallError, LogStore, MachineError, Membership,
    Memory, Message, Node, NodeId, Options, ProposeError, ReadError, Reply, SnapshotMeta,
    SnapshotSink, SnapshotSource, StateMachine, StorageError, Term, Transport, TransportError,
    cluster,
};

#[derive(Default)]
struct Hub {
    nodes: Mutex<BTreeMap<NodeId, Node>>,
    cut: Mutex<BTreeSet<NodeId>>,
}

struct Link {
    hub: Arc<Hub>,
    id: NodeId,
}

impl Transport for Link {
    fn send(&self, to: NodeId, message: Message) {
        let cut = self.hub.cut.lock().unwrap();
        if cut.contains(&to) || cut.contains(&self.id) {
            return;
        }
        if let Some(node) = self.hub.nodes.lock().unwrap().get(&to).cloned() {
            let from = self.id;
            tokio::spawn(async move { node.receive(from, message).await });
        }
    }

    fn set_members(&self, _: &Membership) {}

    async fn request(&self, address: &str, change: Change) -> Result<Reply, TransportError> {
        let id: NodeId = address.parse().unwrap();
        let node = self.hub.nodes.lock().unwrap().get(&id).cloned();
        match node {
            Some(node) => Ok(node.serve(change).await),
            None => Err(TransportError::Timeout),
        }
    }
}

type Table = BTreeMap<Bytes, Bytes>;

/// What goes wrong once while a state machine takes an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trouble {
    /// There is no room to stage it.
    Staging,
    /// It is not one the state machine can hold.
    Image,
    /// The storage fails before the new state is durable.
    StorageBefore,
    /// The storage says it failed, but the new state is durable.
    StorageAfter,
}

/// Registers set by `key=value` commands. What `sync` and `install` wrote
/// survives a restart; the rest is replayed from the log.
#[derive(Clone, Default)]
struct Kv {
    live: Arc<Mutex<(Index, Table, Digest)>>,
    disk: Arc<Mutex<(Index, Table, Digest)>>,
    /// While set, nothing is applied: a disk that takes its time.
    stalled: Arc<std::sync::atomic::AtomicBool>,
    trouble: Arc<Mutex<Option<Trouble>>>,
}

impl Kv {
    fn troubled(&self, by: Trouble) -> bool {
        self.trouble
            .lock()
            .unwrap()
            .take_if(|trouble| *trouble == by)
            .is_some()
    }

    fn get(&self, key: &str) -> Option<String> {
        let live = self.live.lock().unwrap();
        live.1
            .get(key.as_bytes())
            .map(|v| String::from_utf8(v.to_vec()).unwrap())
    }

    fn applied(&self) -> Index {
        self.live.lock().unwrap().0
    }

    /// The machine as a restarted process finds it.
    fn reopen(&self) -> Self {
        let disk = self.disk.lock().unwrap().clone();
        Self {
            live: Arc::new(Mutex::new(disk.clone())),
            disk: Arc::new(Mutex::new(disk)),
            stalled: Arc::default(),
            trouble: Arc::default(),
        }
    }

    fn stall(&self, stalled: bool) {
        let order = std::sync::atomic::Ordering::Release;
        self.stalled.store(stalled, order);
    }
}

fn term(node: &Node) -> Term {
    node.leadership().borrow().term
}

/// The key the server `id` has.
fn pin(id: NodeId) -> v8s_consensus::KeyPin {
    v8s_consensus::KeyPin([id as u8; 48])
}

struct Image(Bytes);

impl SnapshotSource for Image {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read(&mut self, max_bytes: usize) -> Result<Option<Bytes>, MachineError> {
        let take = max_bytes.min(self.0.len());
        Ok((take > 0).then(|| self.0.split_to(take)))
    }
}

struct Staged(Vec<u8>, Kv);

impl SnapshotSink for Staged {
    fn write(&mut self, chunk: Bytes) -> Result<(), MachineError> {
        if self.1.troubled(Trouble::Staging) {
            return Err(MachineError::new("no space left on device"));
        }
        self.0.extend_from_slice(&chunk);
        Ok(())
    }
}

impl StateMachine for Kv {
    type Source = Image;
    type Sink = Staged;

    async fn durable(&mut self) -> Result<(Index, Digest), MachineError> {
        let disk = self.disk.lock().unwrap();
        Ok((disk.0, disk.2))
    }

    async fn apply(
        &mut self,
        index: Index,
        state: Digest,
        command: Option<Bytes>,
    ) -> Result<(), MachineError> {
        while self.stalled.load(std::sync::atomic::Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut live = self.live.lock().unwrap();
        assert_eq!(index, live.0 + 1, "entries are applied in order, once");
        live.0 = index;
        live.2 = state;
        if let Some(command) = command {
            let at = command.iter().position(|b| *b == b'=').unwrap();
            live.1.insert(command.slice(..at), command.slice(at + 1..));
        }
        Ok(())
    }

    async fn sync(&mut self) -> Result<Index, MachineError> {
        let live = self.live.lock().unwrap().clone();
        *self.disk.lock().unwrap() = live.clone();
        Ok(live.0)
    }

    async fn snapshot(&mut self) -> Result<(Index, Image), MachineError> {
        while self.stalled.load(std::sync::atomic::Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let live = self.live.lock().unwrap();
        let mut image = Vec::new();
        for (key, value) in &live.1 {
            for part in [key, value] {
                image.extend_from_slice(&(part.len() as u32).to_le_bytes());
                image.extend_from_slice(part);
            }
        }
        Ok((live.0, Image(image.into())))
    }

    fn sink(&mut self) -> Result<Staged, MachineError> {
        Ok(Staged(Vec::new(), self.clone()))
    }

    async fn install(
        &mut self,
        index: Index,
        state: Digest,
        image: Staged,
    ) -> Result<(), InstallError> {
        if self.troubled(Trouble::Image) {
            let error = MachineError::new("sealed with another key");
            return Err(InstallError::Image(error));
        }
        let failed = || InstallError::Storage(MachineError::new("the sync failed"));
        if self.troubled(Trouble::StorageBefore) {
            return Err(failed());
        }
        let mut raw = Bytes::from(image.0);
        let mut table = Table::new();
        let part = |raw: &mut Bytes| {
            let len = u32::from_le_bytes(raw.split_to(4)[..].try_into().unwrap()) as usize;
            raw.split_to(len)
        };
        while !raw.is_empty() {
            let key = part(&mut raw);
            table.insert(key, part(&mut raw));
        }
        *self.disk.lock().unwrap() = (index, table.clone(), state);
        if self.troubled(Trouble::StorageAfter) {
            return Err(failed());
        }
        *self.live.lock().unwrap() = (index, table, state);
        Ok(())
    }
}

/// A log store that can be made to fail.
struct Flaky {
    inner: Memory,
    broken: Arc<Mutex<bool>>,
    /// While set, nothing is saved: a disk that takes its time.
    stuck: Arc<std::sync::atomic::AtomicBool>,
}

impl LogStore for Flaky {
    fn identity(&mut self) -> Result<Option<Identity>, StorageError> {
        self.inner.identity()
    }

    fn set_identity(&mut self, identity: Identity) -> Result<(), StorageError> {
        self.inner.set_identity(identity)
    }

    fn load(&mut self) -> Result<Recovered, StorageError> {
        self.inner.load()
    }

    fn save(&mut self, save: &Save) -> Result<(), StorageError> {
        while self.stuck.load(std::sync::atomic::Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(1));
        }
        if *self.broken.lock().unwrap() {
            return Err(StorageError::Engine("disk on fire".into()));
        }
        self.inner.save(save)
    }

    fn read(
        &mut self,
        from: Index,
        to: Index,
        max_bytes: usize,
    ) -> Result<Vec<Entry>, StorageError> {
        self.inner.read(from, to, max_bytes)
    }
}

struct Server {
    node: Node,
    kv: Kv,
    log: Memory,
    broken: Arc<Mutex<bool>>,
    stuck: Arc<std::sync::atomic::AtomicBool>,
}

struct Cluster {
    hub: Arc<Hub>,
    servers: BTreeMap<NodeId, Server>,
    /// Jobs that may wait for each worker of a server.
    worker_queue: usize,
}

fn options(id: NodeId) -> Options {
    let mut options = Options::new(Config {
        heartbeat_ms: 50,
        election_min_ms: 300,
        election_max_ms: 600,
        max_message_bytes: 512,
        window_bytes: 2048,
        cache_bytes: 1024,
        snapshot_chunk_bytes: 64,
        ..Config::new(id, id * 7919)
    });
    options.tick = Duration::from_millis(10);
    options.compact_above_bytes = 4096;
    options.keep_bytes = 1024;
    options.sync_interval = Duration::from_secs(2);
    options.request_timeout = Duration::from_secs(3);
    options
}

impl Cluster {
    async fn new(voters: u64) -> Self {
        Self::with_queue(voters, 64).await
    }

    async fn with_queue(voters: u64, worker_queue: usize) -> Self {
        let membership = Membership {
            members: (1..=voters)
                .map(|id| {
                    (
                        id,
                        v8s_consensus::Member {
                            address: id.to_string(),
                            voter: true,
                            key: pin(id),
                        },
                    )
                })
                .collect(),
            ..Membership::default()
        };
        let mut cluster = Self {
            hub: Arc::default(),
            servers: BTreeMap::new(),
            worker_queue,
        };
        for id in 1..=voters {
            let floor = SnapshotMeta {
                index: 0,
                term: 0,
                state: Digest::default(),
                origin: Digest::default(),
                terms: Vec::new(),
                membership: membership.clone(),
            };
            cluster.start(id, Memory::new(floor), Kv::default()).await;
        }
        cluster
    }

    async fn start(&mut self, id: NodeId, log: Memory, kv: Kv) {
        let broken = Arc::new(Mutex::new(false));
        let stuck = Arc::<std::sync::atomic::AtomicBool>::default();
        let store = Flaky {
            inner: log.clone(),
            broken: broken.clone(),
            stuck: stuck.clone(),
        };
        let link = Arc::new(Link {
            hub: self.hub.clone(),
            id,
        });
        let mut options = options(id);
        options.worker_queue = self.worker_queue;
        let node = Node::start(options, Box::new(store), kv.clone(), link)
            .await
            .unwrap();
        self.hub.nodes.lock().unwrap().insert(id, node.clone());
        self.servers.insert(
            id,
            Server {
                node,
                kv,
                log,
                broken,
                stuck,
            },
        );
    }

    async fn stop(&mut self, id: NodeId) -> (Memory, Kv) {
        let server = self.servers.remove(&id).unwrap();
        self.hub.nodes.lock().unwrap().remove(&id);
        server.node.shutdown().await;
        (server.log, server.kv)
    }

    async fn leader(&self) -> NodeId {
        loop {
            for (id, server) in &self.servers {
                if server.node.leadership().borrow().is_leader {
                    return *id;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn node(&self, id: NodeId) -> &Node {
        &self.servers[&id].node
    }

    async fn put(&self, key: &str, value: &str) -> Index {
        loop {
            let leader = self.leader().await;
            match self
                .node(leader)
                .propose(term(self.node(leader)), format!("{key}={value}").into())
                .await
            {
                Ok(index) => return index,
                Err(ProposeError::NotLeader { .. } | ProposeError::Lost | ProposeError::Busy) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    async fn settled(&self, index: Index) {
        while self.servers.values().any(|s| s.kv.applied() < index) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn writes_go_through_the_leader_and_reach_everyone() {
    let cluster = Cluster::new(3).await;
    let leader = cluster.leader().await;
    let index = cluster.put("a", "1").await;
    cluster.settled(index).await;
    for server in cluster.servers.values() {
        assert_eq!(server.kv.get("a").as_deref(), Some("1"));
    }
    let follower = *cluster.servers.keys().find(|id| **id != leader).unwrap();
    let refused = cluster
        .node(follower)
        .propose(term(cluster.node(follower)), "a=2".into())
        .await;
    assert_eq!(
        refused,
        Err(ProposeError::NotLeader {
            leader: Some((leader, leader.to_string()))
        })
    );
    let watch = cluster.node(follower).leadership();
    assert_eq!(
        (watch.borrow().leader, watch.borrow().is_leader),
        (Some(leader), false)
    );
}

#[tokio::test(start_paused = true)]
async fn a_read_barrier_on_a_follower_sees_every_acknowledged_write() {
    let cluster = Cluster::new(3).await;
    let leader = cluster.leader().await;
    let follower = *cluster.servers.keys().find(|id| **id != leader).unwrap();
    for round in 0..50 {
        let value = round.to_string();
        let index = cluster.put("k", &value).await;
        let barrier = cluster.node(follower).read_barrier().await.unwrap();
        assert!(barrier >= index);
        assert_eq!(cluster.servers[&follower].kv.get("k"), Some(value));
    }
    // Without a quorum nobody can vouch for a read.
    for id in cluster.servers.keys().filter(|id| **id != follower) {
        cluster.hub.cut.lock().unwrap().insert(*id);
    }
    assert!(cluster.node(follower).read_barrier().await.is_err());
    assert!(cluster.node(leader).read_barrier().await.is_err());
}

#[tokio::test(start_paused = true)]
async fn leadership_moves_on_request_and_the_watch_follows() {
    let cluster = Cluster::new(3).await;
    let first = cluster.leader().await;
    let index = cluster.put("a", "1").await;
    cluster.settled(index).await;
    let target = *cluster.servers.keys().find(|id| **id != first).unwrap();
    let mut watch = cluster.node(target).leadership();
    cluster
        .node(first)
        .transfer_leadership(Some(target))
        .await
        .unwrap();
    watch.wait_for(|l| l.is_leader).await.unwrap();
    assert!(!cluster.node(first).leadership().borrow().is_leader);
    assert_eq!(cluster.leader().await, target);
    cluster.put("a", "2").await;
}

/// Nothing says that a question was lost: with a leader that is gone, and
/// with a connection that broke.
#[tokio::test(start_paused = true)]
async fn a_read_whose_question_was_lost_does_not_wait_until_it_gives_up() {
    for comes_back in [false, true] {
        let cluster = Cluster::new(3).await;
        let leader = cluster.leader().await;
        let index = cluster.put("a", "1").await;
        cluster.settled(index).await;
        let follower = *cluster.servers.keys().find(|id| **id != leader).unwrap();
        let node = cluster.node(follower).clone();
        let mut leadership = node.leadership();
        cluster.hub.cut.lock().unwrap().insert(leader);
        let asked = tokio::time::Instant::now();
        let first = tokio::spawn({
            let node = node.clone();
            async move { node.read_barrier().await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let second = tokio::spawn(async move { node.read_barrier().await });
        if comes_back {
            cluster.hub.cut.lock().unwrap().clear();
        } else {
            let another =
                |l: &v8s_consensus::core::Leadership| l.leader.is_some_and(|now| now != leader);
            leadership.wait_for(another).await.unwrap();
        }
        let known = tokio::time::Instant::now();
        assert!(first.await.unwrap().unwrap() >= index);
        assert!(second.await.unwrap().unwrap() >= index);
        let waited = if comes_back { asked } else { known }.elapsed();
        assert!(
            waited < Duration::from_millis(1500),
            "{comes_back} {waited:?}"
        );
    }
}

/// An answer can wait longer in a queue than the process that asked lives,
/// and its successor counts its questions anew.
#[tokio::test]
async fn an_answer_to_an_earlier_process_confirms_no_read() {
    let mut cluster = Cluster::new(3).await;
    let leader = cluster.leader().await;
    let follower = *cluster.servers.keys().find(|id| **id != leader).unwrap();
    let (log, kv) = cluster.stop(follower).await;
    let index = cluster.put("a", "1").await;
    cluster.start(follower, log, kv).await;
    let node = cluster.node(follower).clone();
    let mut leadership = node.leadership();
    leadership.wait_for(|l| l.leader.is_some()).await.unwrap();
    cluster.hub.cut.lock().unwrap().insert(leader);
    let read = tokio::spawn({
        let node = node.clone();
        async move { node.read_barrier().await }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    for id in 1..=20 {
        let index = Some(0);
        node.receive(leader, Message::ReadIndexReply { id, index })
            .await;
    }
    assert!(read.await.unwrap().unwrap() >= index);
}

#[tokio::test(start_paused = true)]
async fn a_leader_that_stops_hands_over_to_a_voter_that_answers() {
    const WITHIN: Duration = Duration::from_secs(2);
    let mut cluster = Cluster::new(3).await;
    let first = cluster.leader().await;
    let index = cluster.put("a", "1").await;
    cluster.settled(index).await;
    let mut others: Vec<_> = cluster.servers.keys().copied().collect();
    others.retain(|id| *id != first);
    // Of two that hold the same, the one that would be chosen is away.
    cluster.hub.cut.lock().unwrap().insert(others[1]);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(cluster.node(others[0]).hand_over(WITHIN).await, None);
    let asked = tokio::time::Instant::now();
    let heir = cluster.node(first).hand_over(WITHIN).await;
    assert_eq!(heir, Some(others[0]));
    assert!(asked.elapsed() < Duration::from_millis(500));
    cluster.hub.cut.lock().unwrap().clear();
    cluster.stop(first).await;
    let index = cluster.put("a", "2").await;
    cluster.settled(index).await;

    // Nobody is there to take it.
    let second = cluster.leader().await;
    let left = cluster.servers.keys().copied().find(|id| *id != second);
    cluster.hub.cut.lock().unwrap().extend(left);
    let asked = tokio::time::Instant::now();
    assert_eq!(cluster.node(second).hand_over(WITHIN).await, None);
    assert!(asked.elapsed() <= WITHIN);

    let alone = Cluster::new(1).await;
    alone.leader().await;
    let asked = tokio::time::Instant::now();
    assert_eq!(alone.node(1).hand_over(WITHIN).await, None);
    assert_eq!(asked.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn a_server_joins_as_learner_from_a_snapshot_is_promoted_and_one_is_removed() {
    let mut cluster = Cluster::new(1).await;
    let mut last = 0;
    for round in 0..200 {
        last = cluster
            .put(&format!("key{}", round % 20), &"x".repeat(40))
            .await;
    }
    // Long enough for the leader to sync its state and cut the log.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let status = cluster.node(1).status().await.unwrap();
    assert!(status.first_index > 100, "log was cut: {status:?}");

    cluster.start(2, Memory::default(), Kv::default()).await;
    // Asked of the newcomer, which knows no leader yet.
    let lost = cluster.node(2).promote(2).await;
    assert!(
        matches!(lost, Err(ChangeError::NotLeader { leader: None })),
        "{lost:?}"
    );
    cluster
        .node(1)
        .add_learner(2, "2".into(), pin(2))
        .await
        .unwrap();
    cluster.settled(last).await;
    assert_eq!(cluster.servers[&2].kv.get("key7"), Some("x".repeat(40)));
    let status = cluster.node(2).status().await.unwrap();
    assert!(
        status.first_index > 100,
        "caught up from a snapshot: {status:?}"
    );
    assert_eq!(status.role, Role::Follower);

    // Promotion asked of the learner itself is forwarded to the leader.
    loop {
        match cluster.node(2).promote(2).await {
            Ok(()) => break,
            Err(ChangeError::Rejected(_) | ChangeError::NotLeader { .. }) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("{e}"),
        }
    }
    cluster.start(3, Memory::default(), Kv::default()).await;
    cluster
        .node(1)
        .add_learner(3, "3".into(), pin(3))
        .await
        .unwrap();
    loop {
        match cluster.node(1).promote(3).await {
            Ok(()) => break,
            Err(ChangeError::Rejected(Rejected::NotCaughtUp | Rejected::ChangeInProgress)) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("{e}"),
        }
    }
    let status = cluster.node(1).status().await.unwrap();
    assert_eq!(status.membership.voters().count(), 3);

    // The leader does not remove itself; it steps aside and says so.
    let leader = cluster.leader().await;
    let moved = cluster.node(leader).remove(leader).await;
    assert!(
        matches!(moved, Err(ChangeError::NotLeader { .. })),
        "{moved:?}"
    );
    let next = cluster.leader().await;
    assert_ne!(next, leader);
    loop {
        match cluster.node(next).remove(leader).await {
            Ok(()) => break,
            Err(ChangeError::Rejected(Rejected::NotReady)) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("{e}"),
        }
    }
    cluster.stop(leader).await;
    let index = cluster.put("after", "removal").await;
    cluster.settled(index).await;
    let status = cluster.node(next).status().await.unwrap();
    assert_eq!(status.membership.members.len(), 2);
}

/// A log that begins at zero over a state that does not: the entries alone
/// would make the newcomer a voter with nothing from before them.
#[tokio::test(start_paused = true)]
async fn a_newcomer_gets_the_state_from_before_the_log() {
    let mut cluster = Cluster::new(0).await;
    let (mut log, kv) = (Memory::default(), Kv::default());
    let identity = Identity {
        cluster: 7,
        node: 1,
    };
    let named = Digest([9; 16]);
    cluster::bootstrap(&mut log, identity, (0, named), "1".into(), pin(1)).unwrap();
    let before = Table::from([(Bytes::from("before"), Bytes::from("the log"))]);
    *kv.live.lock().unwrap() = (0, before.clone(), named);
    *kv.disk.lock().unwrap() = (0, before, named);
    cluster.start(1, log, kv).await;
    cluster.put("after", "it").await;
    assert_eq!(cluster.node(1).status().await.unwrap().first_index, 1);

    cluster.start(2, Memory::default(), Kv::default()).await;
    let added = cluster.node(1).add_learner(2, "2".into(), pin(2)).await;
    added.unwrap();
    let voting = async {
        while let Err(e) = cluster.node(1).promote(2).await {
            let early = Rejected::NotCaughtUp;
            assert!(
                matches!(&e, ChangeError::Rejected(r) if *r == early || *r == Rejected::ChangeInProgress),
                "{e}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let voting = tokio::time::timeout(Duration::from_secs(60), voting).await;
    voting.expect("the newcomer never gets the state");
    let kv = &cluster.servers[&2].kv;
    assert_eq!(kv.get("before").as_deref(), Some("the log"));
    assert_eq!(kv.get("after").as_deref(), Some("it"));
}

/// Two servers without the state elect one of them and agree with each
/// other. The one that holds it does not follow, and keeps what it has.
#[tokio::test(start_paused = true)]
async fn the_server_that_holds_the_state_follows_no_leader_without_it() {
    let mut cluster = Cluster::new(0).await;
    let mut membership = Membership::default();
    for id in 1..=3 {
        let member = Membership::single(id, id.to_string(), pin(id));
        membership.members.extend(member.members);
    }
    let named = Digest([9; 16]);
    for id in 1..=3 {
        let state = if id == 1 { named } else { Digest::default() };
        let floor = SnapshotMeta {
            index: 0,
            term: 0,
            state,
            origin: state,
            terms: Vec::new(),
            membership: membership.clone(),
        };
        let kv = Kv::default();
        if id == 1 {
            let before = Table::from([(Bytes::from("before"), Bytes::from("the log"))]);
            *kv.live.lock().unwrap() = (0, before.clone(), named);
            *kv.disk.lock().unwrap() = (0, before, named);
        }
        cluster.start(id, Memory::new(floor), kv).await;
    }
    cluster.put("without", "it").await;
    let seen = async {
        while cluster.node(1).status().await.unwrap().foreign.is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let seen = tokio::time::timeout(Duration::from_secs(60), seen).await;
    seen.expect("it takes that leader for one like any other");
    // Whatever else that leader sends.
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let status = cluster.node(1).status().await.unwrap();
        assert!(status.foreign.is_some() && status.leader.is_none());
        let told = *cluster.node(1).leadership().borrow();
        assert_eq!(told.foreign, status.foreign);
    }
    let (log, kv) = cluster.stop(1).await;
    assert_eq!(kv.get("before").as_deref(), Some("the log"));
    assert_eq!(kv.applied(), 0);
    // A server that lost the state does not start on the log of it.
    let link = Arc::new(Link {
        hub: cluster.hub.clone(),
        id: 1,
    });
    let start = Node::start(options(1), Box::new(log), Kv::default(), link).await;
    let refused = start.err().unwrap();
    assert!(
        refused.to_string().contains("Keep the data directory"),
        "{refused}"
    );
}

/// Whoever is asked: the leader itself, which hands over and passes the
/// question on, or a follower, for which the leader hands over.
#[tokio::test]
async fn a_leader_is_removed_by_asking_any_member_once() {
    for of_the_leader in [true, false] {
        let mut cluster = Cluster::new(3).await;
        cluster.put("before", "1").await;
        let leader = cluster.leader().await;
        let follower = *cluster.servers.keys().find(|id| **id != leader).unwrap();
        let asked = if of_the_leader { leader } else { follower };
        cluster::remove(cluster.node(asked), leader, Duration::from_secs(30))
            .await
            .unwrap();
        cluster.stop(leader).await;
        let index = cluster.put("after", "2").await;
        cluster.settled(index).await;
        let members = cluster.node(follower).status().await.unwrap().membership;
        assert_eq!(members.members.len(), 2);
        assert!(!members.members.contains_key(&leader));
    }
}

/// A state machine that takes minutes over one entry is slow, not broken:
/// its member fails nothing and goes on when it is done.
#[tokio::test(start_paused = true)]
async fn a_state_machine_that_stalls_is_waited_for() {
    let cluster = Cluster::new(3).await;
    let first = cluster.put("before", "1").await;
    cluster.settled(first).await;
    let leader = cluster.leader().await;
    for server in cluster.servers.values() {
        server.kv.stall(true);
    }
    // Far more than the workers' queues hold, each write a batch of its own.
    let mut writes = Vec::new();
    for n in 0..600 {
        let node = cluster.node(leader).clone();
        writes.push(tokio::spawn(async move {
            node.propose(term(&node), format!("k{n}=v").into()).await
        }));
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_secs(120)).await;
    for (id, server) in &cluster.servers {
        let status = server.node.status().await.unwrap();
        assert!(!status.failed, "server {id}: {status:?}");
        assert_eq!(*server.node.failure().borrow(), None, "server {id}");
    }
    for server in cluster.servers.values() {
        server.kv.stall(false);
    }
    let mut done = 0;
    for write in writes {
        match write.await.unwrap() {
            Ok(_) => done += 1,
            Err(ProposeError::Unhealthy) => panic!("slowness taken for a fault"),
            Err(_) => {}
        }
    }
    assert!(done > 0);
    let last = cluster.put("after", "1").await;
    cluster.settled(last).await;
    for (id, server) in &cluster.servers {
        assert_eq!(server.kv.get("after").as_deref(), Some("1"), "server {id}");
        assert_eq!(*server.node.failure().borrow(), None, "server {id}");
    }
}

/// A disk that does not come back from a write for minutes holds up its
/// server and nothing else, and the server goes on when the write is done.
#[tokio::test(start_paused = true)]
async fn a_disk_that_stalls_is_waited_for() {
    let order = std::sync::atomic::Ordering::Release;
    let cluster = Cluster::new(3).await;
    let first = cluster.put("before", "1").await;
    cluster.settled(first).await;
    let slow = cluster.leader().await;
    cluster.servers[&slow].stuck.store(true, order);
    for n in 0..2000 {
        let asked = cluster
            .node(slow)
            .propose(term(cluster.node(slow)), format!("k{n}=v").into());
        let asked = tokio::time::timeout(Duration::from_millis(5), asked).await;
        assert_ne!(
            asked,
            Ok(Err(ProposeError::Unhealthy)),
            "slowness taken for a fault"
        );
    }
    tokio::time::sleep(Duration::from_secs(120)).await;
    let status = cluster.node(slow).status().await.unwrap();
    assert!(!status.failed, "{status:?}");
    assert_eq!(*cluster.node(slow).failure().borrow(), None);
    cluster.servers[&slow].stuck.store(false, order);
    let last = cluster.put("after", "1").await;
    cluster.settled(last).await;
    for (id, server) in &cluster.servers {
        assert_eq!(server.kv.get("after").as_deref(), Some("1"), "server {id}");
        assert_eq!(*server.node.failure().borrow(), None, "server {id}");
    }
}

/// More work than a worker's queue holds waits with the driver, which
/// tells callers to come back and takes on nothing new; no work is lost
/// and nothing has failed when the worker has caught up.
#[tokio::test(start_paused = true)]
async fn work_beyond_a_workers_queue_waits_and_callers_come_back() {
    let order = std::sync::atomic::Ordering::Release;
    let mut cluster = Cluster::with_queue(7, 1).await;
    let first = cluster.put("before", "1").await;
    cluster.settled(first).await;
    let leader = cluster.leader().await;
    let behind: Vec<NodeId> = cluster
        .servers
        .keys()
        .copied()
        .filter(|id| *id != leader)
        .collect();
    let mut stopped = Vec::new();
    for id in &behind[..3] {
        stopped.push((*id, cluster.stop(*id).await));
    }
    // More than the leader keeps in memory: each of the three needs a read
    // from the leader's disk, or an image of its state.
    for round in 0..200 {
        cluster
            .put(&format!("key{}", round % 20), &"x".repeat(40))
            .await;
    }
    let leader = cluster.leader().await;
    cluster.servers[&leader].stuck.store(true, order);
    cluster.servers[&leader].kv.stall(true);
    let held = tokio::spawn({
        let node = cluster.node(leader).clone();
        async move { node.propose(term(&node), "held=1".into()).await }
    });
    for (id, (log, kv)) in stopped {
        cluster.start(id, log, kv.reopen()).await;
    }
    // What makes work is put off, writes and reads alike.
    let mut put_off = false;
    for _ in 0..2000 {
        let node = cluster.node(leader);
        let moment = Duration::from_millis(10);
        let write = tokio::time::timeout(moment, node.propose(term(node), "more=1".into())).await;
        assert_ne!(
            write,
            Ok(Err(ProposeError::Unhealthy)),
            "slowness taken for a fault"
        );
        let read = tokio::time::timeout(moment, node.read_barrier()).await;
        put_off = write == Ok(Err(ProposeError::Busy)) && read == Ok(Err(ReadError::Busy));
        if put_off {
            break;
        }
    }
    assert!(put_off, "no worker's queue ever overflowed");
    // What only looks is answered.
    let status = cluster.node(leader).status().await.unwrap();
    assert!(!status.failed, "{status:?}");
    assert_eq!(*cluster.node(leader).failure().borrow(), None);

    cluster.servers[&leader].stuck.store(false, order);
    cluster.servers[&leader].kv.stall(false);
    assert_ne!(held.await.unwrap(), Err(ProposeError::Unhealthy));
    let last = cluster.put("after", "1").await;
    cluster.settled(last).await;
    for (id, server) in &cluster.servers {
        assert_eq!(server.kv.get("after").as_deref(), Some("1"), "server {id}");
        assert_eq!(server.kv.get("key7"), Some("x".repeat(40)), "server {id}");
        assert_eq!(*server.node.failure().borrow(), None, "server {id}");
    }
}

/// A cluster of three with one server stopped for so long that it needs an
/// image of the state, and what that server holds.
async fn one_far_behind() -> (Cluster, NodeId, Memory, Kv) {
    let mut cluster = Cluster::new(3).await;
    let first = cluster.put("before", "1").await;
    cluster.settled(first).await;
    let leader = cluster.leader().await;
    let behind = *cluster.servers.keys().find(|id| **id != leader).unwrap();
    let (log, kv) = cluster.stop(behind).await;
    for round in 0..200 {
        cluster
            .put(&format!("key{}", round % 20), &"x".repeat(40))
            .await;
    }
    // Long enough for the others to sync their state and cut their logs.
    tokio::time::sleep(Duration::from_secs(5)).await;
    for id in cluster.servers.keys() {
        let status = cluster.node(*id).status().await.unwrap();
        assert!(status.first_index > 100, "log was cut: {status:?}");
    }
    (cluster, behind, log, kv.reopen())
}

#[tokio::test(start_paused = true)]
async fn an_image_that_cannot_be_staged_or_held_is_sent_again() {
    for trouble in [Trouble::Staging, Trouble::Image] {
        let (mut cluster, behind, log, kv) = one_far_behind().await;
        *kv.trouble.lock().unwrap() = Some(trouble);
        cluster.start(behind, log, kv).await;
        let last = cluster.put("after", "1").await;
        cluster.settled(last).await;
        let server = &cluster.servers[&behind];
        assert_eq!(*server.kv.trouble.lock().unwrap(), None, "{trouble:?}");
        assert_eq!(server.kv.get("key7"), Some("x".repeat(40)));
        assert_eq!(*server.node.failure().borrow(), None, "{trouble:?}");
    }
}

/// A sync that failed says nothing of what is on the disk. The server stops
/// taking part, its log goes on saying what was being installed, and its
/// next start tells from the state which of the two it is.
#[tokio::test(start_paused = true)]
async fn a_server_whose_storage_fails_during_an_install_goes_on_after_a_restart() {
    for trouble in [Trouble::StorageBefore, Trouble::StorageAfter] {
        let (mut cluster, behind, log, kv) = one_far_behind().await;
        *kv.trouble.lock().unwrap() = Some(trouble);
        cluster.start(behind, log, kv).await;
        let failed = cluster.node(behind).clone();
        let failure = tokio::time::timeout(Duration::from_secs(60), failed.failed())
            .await
            .expect("the failure went unnoticed");
        assert_eq!(failure.part, v8s_consensus::Part::Storage, "{trouble:?}");
        assert!(cluster.node(behind).status().await.unwrap().failed);
        // The others go on without it, and it does not touch its log again.
        for n in 0..20 {
            cluster.put("meanwhile", &n.to_string()).await;
        }
        let (mut log, kv) = cluster.stop(behind).await;
        let intent = log.load().unwrap().intent.unwrap();
        let installed = kv.disk.lock().unwrap().0 == intent.index;
        assert_eq!(installed, trouble == Trouble::StorageAfter);

        cluster.start(behind, log, kv.reopen()).await;
        let last = cluster.put("after", "1").await;
        cluster.settled(last).await;
        for (id, server) in &cluster.servers {
            assert_eq!(server.kv.get("key7"), Some("x".repeat(40)), "server {id}");
            assert_eq!(server.kv.get("meanwhile").as_deref(), Some("19"));
            assert_eq!(*server.node.failure().borrow(), None, "server {id}");
        }
        let mut log = cluster.servers[&behind].log.clone();
        while log.load().unwrap().intent.is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_server_whose_disk_fails_steps_down_and_stays_up() {
    let cluster = Cluster::new(3).await;
    let leader = cluster.leader().await;
    *cluster.servers[&leader].broken.lock().unwrap() = true;
    // The write that hits the broken disk is committed by the other two.
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        cluster
            .node(leader)
            .propose(term(cluster.node(leader)), "a=1".into()),
    )
    .await;
    let mut watch = cluster.node(leader).leadership();
    watch.wait_for(|l| !l.is_leader).await.unwrap();
    let status = cluster.node(leader).status().await.unwrap();
    assert!(status.failed);
    assert_eq!(
        cluster
            .node(leader)
            .propose(term(cluster.node(leader)), "a=2".into())
            .await,
        Err(ProposeError::Unhealthy)
    );
    // Whoever owns the member is told, and why.
    let failure = cluster.node(leader).failed().await;
    assert_eq!(failure.part, v8s_consensus::Part::Storage);
    assert!(failure.why.contains("disk on fire"), "{failure}");
    loop {
        let next = cluster.leader().await;
        if next != leader {
            break;
        }
    }
    cluster.put("b", "1").await;
    // The broken server never claims leadership again.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!cluster.node(leader).leadership().borrow().is_leader);
}

#[tokio::test(start_paused = true)]
async fn a_restart_replays_what_the_state_machine_had_not_made_durable() {
    let mut cluster = Cluster::new(3).await;
    let mut last = 0;
    for round in 0..30 {
        last = cluster.put(&format!("k{round}"), "v").await;
    }
    cluster.settled(last).await;
    let victim = cluster.leader().await;
    // Kill without the shutdown sync: the restarted server gets what the
    // disks held at this moment, the state machine usually behind the log.
    cluster.hub.cut.lock().unwrap().insert(victim);
    let server = &cluster.servers[&victim];
    let (log, kv) = (server.log.fork(), server.kv.reopen());
    assert!(kv.applied() <= last);
    cluster.stop(victim).await;
    let last = cluster.put("while", "away").await;
    cluster.hub.cut.lock().unwrap().remove(&victim);
    cluster.start(victim, log, kv).await;
    cluster.settled(last).await;
    assert_eq!(cluster.servers[&victim].kv.get("k29").as_deref(), Some("v"));
    assert_eq!(
        cluster.servers[&victim].kv.get("while").as_deref(),
        Some("away")
    );
    // A clean stop leaves nothing to replay.
    let (_, kv) = cluster.stop(victim).await;
    assert_eq!(kv.reopen().applied(), kv.applied());
}

#[tokio::test(start_paused = true)]
async fn a_snapshot_file_restores_into_a_new_cluster_of_one() {
    let cluster = Cluster::new(3).await;
    cluster.put("a", "1").await;
    let last = cluster.put("b", "2").await;
    cluster.settled(last).await;
    let leader = cluster.leader().await;
    let mut export = cluster.node(leader).export().await.unwrap();
    let mut file = Vec::new();
    v8s_consensus::snapshot::write(&mut file, &export.meta, &mut *export.source).unwrap();

    let identity = Identity {
        cluster: 9,
        node: 50,
    };
    // A damaged file restores nothing and leaves the server uninitialised.
    let mut damaged = file.clone();
    let middle = damaged.len() / 2;
    damaged[middle] ^= 1;
    let (mut log, mut kv) = (Memory::default(), Kv::default());
    let refused = cluster::restore(
        &mut log,
        &mut kv,
        &mut &damaged[..],
        Digest([5; 16]),
        identity,
        "50".into(),
        pin(50),
    )
    .await;
    assert!(refused.is_err());
    assert_eq!(log.identity().unwrap(), None);

    let meta = cluster::restore(
        &mut log,
        &mut kv,
        &mut &file[..],
        Digest([5; 16]),
        identity,
        "50".into(),
        pin(50),
    )
    .await
    .unwrap();
    assert_eq!(meta.membership.members[&50].key, pin(50));
    assert_eq!(meta.index, export.meta.index);
    assert_eq!(log.identity().unwrap(), Some(identity));
    let mut restored = Cluster {
        hub: Arc::default(),
        servers: BTreeMap::new(),
        worker_queue: 64,
    };
    restored.start(50, log, kv).await;
    restored.put("c", "3").await;
    let kv = &restored.servers[&50].kv;
    for (key, value) in [("a", "1"), ("b", "2"), ("c", "3")] {
        assert_eq!(kv.get(key).as_deref(), Some(value));
    }
    let status = restored.node(50).status().await.unwrap();
    assert_eq!(status.membership.members.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn force_new_cluster_makes_the_survivor_a_cluster_of_one() {
    let mut cluster = Cluster::new(3).await;
    let last = cluster.put("a", "1").await;
    cluster.settled(last).await;
    // Two servers are gone for good.
    cluster.stop(1).await;
    cluster.stop(2).await;
    let alone = cluster.node(3).propose(term(cluster.node(3)), "b=2".into());
    let stuck = tokio::time::timeout(Duration::from_secs(20), alone).await;
    assert!(!matches!(stuck, Ok(Ok(_))), "one of three committed alone");
    let (mut log, kv) = cluster.stop(3).await;

    let fresh = cluster::force_new_cluster(&mut Memory::default(), 2, "3".into(), pin(3));
    assert!(matches!(fresh, Err(cluster::ClusterError::Uninitialized)));
    log.set_identity(Identity {
        cluster: 1,
        node: 3,
    })
    .unwrap();
    let identity = cluster::force_new_cluster(&mut log, 2, "3".into(), pin(3)).unwrap();
    assert_eq!(
        identity,
        Identity {
            cluster: 2,
            node: 3
        }
    );
    assert_eq!(log.identity().unwrap(), Some(identity));

    cluster.start(3, log, kv).await;
    cluster.put("c", "3").await;
    assert_eq!(cluster.servers[&3].kv.get("a").as_deref(), Some("1"));
    assert_eq!(cluster.servers[&3].kv.get("c").as_deref(), Some("3"));
    let status = cluster.node(3).status().await.unwrap();
    assert_eq!(status.membership.members.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_server_on_a_disk_from_before_ends_and_says_so() {
    let mut cluster = Cluster::new(3).await;
    let leader = cluster.leader().await;
    let old = *cluster.servers.keys().find(|id| **id != leader).unwrap();
    let last = cluster.put("before", "1").await;
    cluster.settled(last).await;
    let (log, kv) = cluster.stop(old).await;
    let before = (log.fork(), kv.reopen());
    cluster.start(old, log, kv.reopen()).await;
    let last = cluster.put("since", "1").await;
    cluster.settled(last).await;
    cluster.stop(old).await;

    cluster.start(old, before.0, before.1).await;
    let failed = tokio::time::timeout(Duration::from_secs(60), cluster.node(old).failed());
    let failure = failed.await.expect("it goes on");
    assert_eq!(failure.part, v8s_consensus::Part::SetBack, "{failure}");
    assert!(cluster.node(old).status().await.unwrap().failed);
    cluster.put("since", "2").await;
}

/// Whether a removal is refused because `silent` does not answer. One that is
/// taken all the same is never agreed on, and nobody answers.
async fn is_refused(
    removal: impl Future<Output = Result<(), ChangeError>>,
    silent: NodeId,
) -> bool {
    let answer = tokio::time::timeout(Duration::from_secs(120), removal).await;
    matches!(answer, Ok(Err(ChangeError::Rejected(Rejected::NoMajority { silent: named }))) if named == [silent])
}

#[tokio::test(start_paused = true)]
async fn a_removal_that_leaves_no_majority_is_refused() {
    let mut cluster = Cluster::new(3).await;
    let first = cluster.leader().await;
    let mut others = cluster.servers.keys().copied().filter(|id| *id != first);
    let (down, up) = (others.next().unwrap(), others.next().unwrap());
    drop(others);
    cluster.stop(down).await;
    let patience = Duration::from_secs(60);
    tokio::time::sleep(Duration::from_secs(10)).await;
    for id in [up, first] {
        for asked in [up, first] {
            let node = cluster.node(asked);
            let asked = cluster::may_remove(node, id, patience);
            assert!(is_refused(asked, down).await);
            let asked = cluster::remove(node, id, patience);
            assert!(is_refused(asked, down).await);
        }
    }
    // One that has just begun to lead does not take the silent one for alive.
    let node = cluster.node(cluster.leader().await);
    let (old, new) = if node.id() == first {
        (first, up)
    } else {
        (up, first)
    };
    node.transfer_leadership(Some(new)).await.unwrap();
    let asked = cluster::remove(cluster.node(new), old, patience);
    assert!(is_refused(asked, down).await);

    let node = cluster.node(up);
    cluster::may_remove(node, down, patience).await.unwrap();
    let status = node.status().await.unwrap();
    assert!(status.membership.members.contains_key(&down));
    cluster::remove(node, down, patience).await.unwrap();
    cluster::remove(node, first, patience).await.unwrap();
    cluster.stop(first).await;
    cluster.put("alone", "agreed").await;
}

/// Two of five are gone for good: they can be taken out, one after the other.
#[tokio::test(start_paused = true)]
async fn the_dead_are_removed_while_a_majority_lives() {
    let mut cluster = Cluster::new(5).await;
    for down in [4, 5] {
        cluster.stop(down).await;
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    for down in [4, 5] {
        let patience = Duration::from_secs(60);
        cluster::remove(cluster.node(1), down, patience)
            .await
            .unwrap();
        cluster.put("gone", &down.to_string()).await;
    }
    let status = cluster.node(1).status().await.unwrap();
    assert_eq!(status.membership.voters().collect::<Vec<_>>(), [1, 2, 3]);
}
