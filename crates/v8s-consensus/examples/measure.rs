//! Measurements quoted for this crate: commit latency against the sync time
//! of the disk, and memory of an idle member and of a snapshot transfer.
//!
//! `cargo run --release -p v8s-consensus --example measure`

#![allow(clippy::unwrap_used, reason = "a measuring tool fails by panicking")]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use v8s_consensus::core::{Change, Config, Recovered, Save};
use v8s_consensus::{
    Digest, Entry, Identity, Index, InstallError, LogStore, MachineError, Member, Membership,
    Memory, Message, Node, NodeId, Options, Reply, SnapshotMeta, SnapshotSink, SnapshotSource,
    StateMachine, StorageError, Term, Transport, TransportError,
};

#[derive(Default)]
struct Hub(Mutex<BTreeMap<NodeId, Node>>);

struct Link(Arc<Hub>, NodeId);

impl Transport for Link {
    fn send(&self, to: NodeId, message: Message) {
        if let Some(node) = self.0.0.lock().unwrap().get(&to).cloned() {
            let from = self.1;
            tokio::spawn(async move { node.receive(from, message).await });
        }
    }

    fn set_members(&self, _: &Membership) {}

    async fn request(&self, _: &str, _: Change) -> Result<Reply, TransportError> {
        Err(TransportError::Timeout)
    }
}

/// A disk whose every sync takes `sync`.
struct Slow {
    inner: Memory,
    sync: Duration,
    syncs: Arc<AtomicU64>,
}

impl LogStore for Slow {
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
        std::thread::sleep(self.sync);
        self.syncs.fetch_add(1, Ordering::Relaxed);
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

/// State of `size` synthetic bytes: a snapshot streams them without holding
/// them, so what the process uses during a transfer is consensus alone.
#[derive(Clone)]
struct Blob {
    applied: Index,
    size: u64,
    received: Arc<AtomicU64>,
}

struct Stream(u64);

impl SnapshotSource for Stream {
    fn size(&self) -> u64 {
        self.0
    }

    fn read(&mut self, max_bytes: usize) -> Result<Option<Bytes>, MachineError> {
        let take = (max_bytes as u64).min(self.0);
        self.0 -= take;
        Ok((take > 0).then(|| Bytes::from(vec![0x5A; take as usize])))
    }
}

struct Count(Arc<AtomicU64>);

impl SnapshotSink for Count {
    fn write(&mut self, chunk: Bytes) -> Result<(), MachineError> {
        self.0.fetch_add(chunk.len() as u64, Ordering::Relaxed);
        Ok(())
    }
}

impl StateMachine for Blob {
    type Source = Stream;
    type Sink = Count;

    async fn durable(&mut self) -> Result<(Index, Digest), MachineError> {
        Ok((self.applied, Digest::default()))
    }

    async fn apply(
        &mut self,
        index: Index,
        _: Digest,
        _: Option<Bytes>,
    ) -> Result<(), MachineError> {
        self.applied = index;
        Ok(())
    }

    async fn sync(&mut self) -> Result<Index, MachineError> {
        Ok(self.applied)
    }

    async fn snapshot(&mut self) -> Result<(Index, Stream), MachineError> {
        Ok((self.applied, Stream(self.size)))
    }

    fn sink(&mut self) -> Result<Count, MachineError> {
        Ok(Count(self.received.clone()))
    }

    async fn install(&mut self, index: Index, _: Digest, _: Count) -> Result<(), InstallError> {
        self.applied = index;
        Ok(())
    }
}

fn term(node: &Node) -> Term {
    node.leadership().borrow().term
}

fn rss_kib(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

struct Cluster {
    nodes: Vec<Node>,
    syncs: Arc<AtomicU64>,
}

fn members(count: u64) -> Membership {
    Membership {
        members: (1..=count)
            .map(|id| {
                (
                    id,
                    Member {
                        address: id.to_string(),
                        voter: true,
                        key: v8s_consensus::KeyPin([id as u8; 48]),
                    },
                )
            })
            .collect(),
        ..Membership::default()
    }
}

async fn start(hub: &Arc<Hub>, id: NodeId, log: Box<dyn LogStore>, blob: Blob) -> Node {
    let options = Options::new(Config::new(id, id * 7919));
    let node = Node::start(options, log, blob, Arc::new(Link(hub.clone(), id)))
        .await
        .unwrap();
    hub.0.lock().unwrap().insert(id, node.clone());
    node
}

async fn cluster(count: u64, sync: Duration) -> Cluster {
    let hub = Arc::new(Hub::default());
    let syncs = Arc::new(AtomicU64::new(0));
    let mut nodes = Vec::new();
    for id in 1..=count {
        let floor = SnapshotMeta {
            index: 0,
            term: 0,
            state: Digest::default(),
            origin: Digest::default(),
            terms: Vec::new(),
            membership: members(count),
        };
        let log = Slow {
            inner: Memory::new(floor),
            sync,
            syncs: syncs.clone(),
        };
        let blob = Blob {
            applied: 0,
            size: 0,
            received: Arc::default(),
        };
        nodes.push(start(&hub, id, Box::new(log), blob).await);
    }
    Cluster { nodes, syncs }
}

async fn find_leader(nodes: &[Node]) -> Node {
    loop {
        if let Some(node) = nodes
            .iter()
            .find(|node| node.leadership().borrow().is_leader)
        {
            return node.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn latency(count: u64, sync: Duration, rate: u64) {
    let cluster = cluster(count, sync).await;
    let leader = find_leader(&cluster.nodes).await;
    let writes = (rate * 8).max(40);
    let before = cluster.syncs.load(Ordering::Relaxed);
    let started = Instant::now();
    let mut pending = Vec::new();
    for i in 0..writes {
        tokio::time::sleep_until((started + Duration::from_micros(i * 1_000_000 / rate)).into())
            .await;
        let leader = leader.clone();
        pending.push(tokio::spawn(async move {
            let asked = Instant::now();
            leader
                .propose(term(&leader), Bytes::from(vec![0; 1024]))
                .await
                .unwrap();
            asked.elapsed()
        }));
    }
    let mut took = Vec::new();
    for write in pending {
        took.push(write.await.unwrap());
    }
    took.sort();
    let syncs = cluster.syncs.load(Ordering::Relaxed) - before;
    println!(
        "{count} server(s), sync {:>3} ms, {rate:>3} writes/s: p50 {:>4} ms, p99 {:>4} ms, max {:>4} ms; {:.2} syncs per write and server",
        sync.as_millis(),
        took[took.len() / 2].as_millis(),
        took[took.len() * 99 / 100].as_millis(),
        took[took.len() - 1].as_millis(),
        syncs as f64 / writes as f64 / count as f64,
    );
    for node in &cluster.nodes {
        node.shutdown().await;
    }
}

async fn memory() {
    let baseline = rss_kib("VmRSS:");
    let cluster = cluster(3, Duration::from_millis(1)).await;
    let leader = find_leader(&cluster.nodes).await;
    leader
        .propose(term(&leader), Bytes::from_static(b"warm"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    let idle = rss_kib("VmRSS:");
    println!(
        "three idle members in one process: {} KiB over the empty process, {} KiB each",
        idle - baseline,
        (idle - baseline) / 3
    );
    for node in &cluster.nodes {
        node.shutdown().await;
    }

    // One member holding 200 MiB of state and a cut log; a second one joins.
    let size = 200u64 << 20;
    let hub = Arc::new(Hub::default());
    let mut log = Memory::new(SnapshotMeta {
        index: 0,
        term: 0,
        state: Digest::default(),
        origin: Digest::default(),
        terms: Vec::new(),
        membership: members(1),
    });
    let first = Blob {
        applied: 0,
        size,
        received: Arc::default(),
    };
    let mut options = Options::new(Config::new(1, 1));
    options.compact_above_bytes = 1 << 16;
    options.keep_bytes = 0;
    options.sync_interval = Duration::from_millis(500);
    let node = Node::start(
        options,
        Box::new(log.clone()),
        first,
        Arc::new(Link(hub.clone(), 1)),
    )
    .await
    .unwrap();
    hub.0.lock().unwrap().insert(1, node.clone());
    find_leader(std::slice::from_ref(&node)).await;
    for _ in 0..200 {
        node.propose(term(&node), Bytes::from(vec![0; 1024]))
            .await
            .unwrap();
    }
    while log.load().unwrap().floor.index == 0 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let received = Arc::new(AtomicU64::new(0));
    let second = Blob {
        applied: 0,
        size: 0,
        received: received.clone(),
    };
    let joiner = start(&hub, 2, Box::new(Memory::default()), second).await;
    let before = rss_kib("VmRSS:");
    let started = Instant::now();
    node.add_learner(2, "2".into(), v8s_consensus::KeyPin([2; 48]))
        .await
        .unwrap();
    let mut peak = before;
    while received.load(Ordering::Relaxed) < size
        || joiner.status().await.unwrap().applied < node.status().await.unwrap().commit
    {
        peak = peak.max(rss_kib("VmRSS:"));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!(
        "snapshot of {} MiB ({} MiB received), sender and receiver in one process: resident memory rose by at most {} KiB; took {:.1} s",
        size >> 20,
        received.load(Ordering::Relaxed) >> 20,
        peak.saturating_sub(before),
        started.elapsed().as_secs_f64()
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    memory().await;
    for sync in [30, 150] {
        for rate in [5, 300] {
            for count in [1, 3] {
                latency(count, Duration::from_millis(sync), rate).await;
            }
        }
    }
}
