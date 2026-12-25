//! Stores replicated through consensus, wired as the server wires them.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use v8s_consensus::core::{Change, Config as CoreConfig};
use v8s_consensus::{
    Identity, LogStore, Member, Membership, Message, Node, NodeId, Options, Reply, SnapshotMeta,
    Transport, TransportError, cluster,
};
use v8s_store::{Config, Expect, Op, Range, SealError, Sealer, Store, TxnError};
use vibernetes::replica;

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

/// Recognisable, and good enough to tell sealed from plain.
struct Xor;

impl Sealer for Xor {
    fn seal(&self, _: &[u8], plain: &Bytes) -> Result<Bytes, SealError> {
        Ok(plain.iter().map(|b| b ^ 0x5A).collect())
    }

    fn open(&self, _: &[u8], sealed: &Bytes) -> Result<Bytes, SealError> {
        Ok(sealed.iter().map(|b| b ^ 0x5A).collect())
    }

    fn needs_reseal(&self, _: &[u8], _: &[u8]) -> bool {
        false
    }
}

/// Where images from a leader wait until they are whole.
fn staging() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("v8s-replicated-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Clone, Default)]
struct Disks {
    state: v8s_store::Memory,
    log: v8s_consensus::Memory,
}

struct Server {
    store: Store,
    node: Node,
}

async fn start(hub: &Arc<Hub>, id: NodeId, disks: &Disks) -> Server {
    let (sink, proposals) = replica::sink();
    let config = Config {
        log: Some(sink),
        volatile_prefixes: vec![Bytes::from("v/")],
        sealer: Some(Arc::new(Xor)),
        sealed_prefixes: vec![Bytes::from("secret/")],
        ..Config::default()
    };
    let store = Store::open(Box::new(disks.state.clone()), config).unwrap();
    let (machine, driver) = replica::replica(store.clone(), &staging());
    let mut core = CoreConfig::new(id, id * 7919);
    core.heartbeat_ms = 20;
    core.election_min_ms = 200;
    core.election_max_ms = 400;
    let mut options = Options::new(core);
    options.tick = Duration::from_millis(5);
    options.compact_above_bytes = 4096;
    options.keep_bytes = 0;
    options.sync_interval = Duration::from_millis(100);
    let link = Arc::new(Link(hub.clone(), id));
    let node = Node::start(options, Box::new(disks.log.clone()), machine, link)
        .await
        .unwrap();
    hub.0.lock().unwrap().insert(id, node.clone());
    tokio::spawn(replica::drive(driver, node.clone(), proposals));
    Server { store, node }
}

fn disks(members: u64) -> Vec<Disks> {
    let members: BTreeMap<_, _> = (1..=members)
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
        .collect();
    let floor = SnapshotMeta {
        index: 0,
        term: 0,
        membership: Membership {
            members: members.clone(),
        },
    };
    let fresh = |_| Disks {
        log: v8s_consensus::Memory::new(floor.clone()),
        ..Disks::default()
    };
    members.keys().map(fresh).collect()
}

fn put(key: &str, value: &str, ttl: Option<Duration>) -> Vec<Op> {
    vec![Op::Put {
        key: Bytes::copy_from_slice(key.as_bytes()),
        value: Bytes::copy_from_slice(value.as_bytes()),
        revision_at: None,
        expect: Expect::Any,
        ttl,
    }]
}

async fn leader(servers: &[Server]) -> usize {
    loop {
        if let Some(at) = servers
            .iter()
            .position(|s| s.node.leadership().borrow().is_leader)
        {
            return at;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Commits through whichever server leads, as the API server's forwarding would.
async fn commit(servers: &[Server], ops: Vec<Op>) -> u64 {
    loop {
        let at = leader(servers).await;
        match servers[at].store.commit(ops.clone()).await {
            Ok(revision) => return revision,
            Err(TxnError::Following | TxnError::Unknown) => {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(other) => panic!("{other}"),
        }
    }
}

async fn converged(servers: &[Server]) {
    let state = |s: &Server| {
        s.store
            .range(Range::default())
            .map(|page| (page.items, page.revision))
            .unwrap()
    };
    for _ in 0..2000 {
        let first = state(&servers[0]);
        if servers.iter().all(|s| state(s) == first) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("servers did not converge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_is_applied_everywhere_and_only_the_leader_originates() {
    let hub = Arc::new(Hub::default());
    let disks = disks(3);
    let mut servers = Vec::new();
    for (id, disks) in (1..).zip(&disks) {
        servers.push(start(&hub, id, disks).await);
    }
    let first = leader(&servers).await;
    let follower = (first + 1) % 3;
    let mut watch = servers[follower].store.watch(Bytes::new(), 0).unwrap();
    for i in 0..50 {
        let revision = commit(&servers, put(&format!("a/{i}"), "plain", None)).await;
        assert_eq!(revision, i + 1);
    }
    commit(&servers, put("secret/token", "hunter2", None)).await;
    converged(&servers).await;
    assert_eq!(watch.recv().await.unwrap().key, "a/0");
    assert_eq!(
        servers[follower].store.get(b"secret/token").unwrap().bytes,
        "hunter2"
    );
    let refused = servers[follower].store.commit(put("a/x", "no", None)).await;
    assert!(matches!(refused, Err(TxnError::Following)));

    // Leadership moves: the old leader stops originating, the new one starts.
    let target = servers[follower].node.id();
    servers[first]
        .node
        .transfer_leadership(Some(target))
        .await
        .unwrap();
    let mut moved = servers[follower].node.leadership();
    moved.wait_for(|l| l.is_leader).await.unwrap();
    let revision = loop {
        match servers[follower]
            .store
            .commit(put("a/moved", "yes", None))
            .await
        {
            Ok(revision) => break revision,
            Err(TxnError::Following) => tokio::time::sleep(Duration::from_millis(5)).await,
            Err(other) => panic!("{other}"),
        }
    };
    assert_eq!(revision, 52);
    converged(&servers).await;
    let refused = servers[first].store.commit(put("a/x", "no", None)).await;
    assert!(matches!(refused, Err(TxnError::Following)));

    // What the log holds of a sealed key is sealed.
    for disks in &disks {
        let mut log = disks.log.clone();
        let floor = log.load().unwrap().floor.index;
        for entry in log.read(floor + 1, u64::MAX, usize::MAX).unwrap() {
            if let v8s_consensus::Payload::Command(command) = entry.payload {
                assert!(!command.windows(7).any(|w| w == b"hunter2"));
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_server_and_a_restarted_one_hold_the_same_state_and_revision() {
    let hub = Arc::new(Hub::default());
    let mut all = disks(3);
    let mut servers = Vec::new();
    for (id, disks) in (1..).zip(&all) {
        servers.push(start(&hub, id, disks).await);
    }
    for i in 0..200 {
        commit(&servers, put(&format!("a/{i}"), &"x".repeat(100), None)).await;
    }
    commit(&servers, put("secret/token", "hunter2", None)).await;
    commit(&servers, put("v/lease", "held", None)).await;
    commit(
        &servers,
        put("v/event", "expires", Some(Duration::from_millis(1500))),
    )
    .await;
    converged(&servers).await;

    // The log was cut long ago, so the fourth server starts from a dump.
    let at = leader(&servers).await;
    assert!(
        all[at].log.clone().load().unwrap().floor.index > 0,
        "the log was never cut"
    );
    let mut log = v8s_consensus::Memory::default();
    cluster::prepare_join(
        &mut log,
        Identity {
            cluster: 1,
            node: 4,
        },
    )
    .unwrap();
    all.push(Disks {
        log,
        ..Disks::default()
    });
    servers.push(start(&hub, 4, &all[3]).await);
    servers[at]
        .node
        .add_learner(4, "4".into(), v8s_consensus::KeyPin([4; 48]))
        .await
        .unwrap();
    converged(&servers).await;
    assert_eq!(
        servers[3].store.get(b"secret/token").unwrap().bytes,
        "hunter2"
    );
    assert_eq!(servers[3].store.get(b"v/lease").unwrap().bytes, "held");

    // A follower is stopped hard: no shutdown of its store, its unsynced
    // state is whatever the backend got. Restarted, it replays the log from
    // its checkpoint and is where the others are, revision included.
    let victim = (at + 1) % 3;
    servers[victim].node.shutdown().await;
    hub.0.lock().unwrap().remove(&(victim as u64 + 1));
    for i in 0..20 {
        commit(&servers, put(&format!("b/{i}"), "while away", None)).await;
    }
    servers[victim] = start(&hub, victim as u64 + 1, &all[victim]).await;
    converged(&servers).await;

    // The key with a time to live is expired by the leader, for everyone.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    converged(&servers).await;
    for server in &servers {
        assert!(server.store.get(b"v/event").is_none());
        assert_eq!(server.store.revision(), servers[0].store.revision());
    }
}
