//! Commit latency of the store alone on its engine against the store
//! replicated through consensus, on real files.
//!
//! ```text
//! replica_bench <dir> <servers: 0 = store alone> <writes per second> <seconds>
//! ```
//!
//! Run it under `strace -f -e trace=fsync,fdatasync -e inject=fsync,fdatasync:delay_exit=<µs>`
//! to model slow storage. All servers share the process and the disk.

#![allow(clippy::unwrap_used, reason = "a benchmark may panic")]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use v8s_consensus::core::{Change, Config as CoreConfig, Save};
use v8s_consensus::{
    Digest, Identity, LogStore, Member, Membership, Message, Node, NodeId, Options, Reply,
    SnapshotMeta, Transport, TransportError,
};
use v8s_store::{Config, Expect, Op, Redb, Store};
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

fn syncs() -> u64 {
    let text = std::fs::read_to_string("/proc/self/io").unwrap();
    let line = text
        .lines()
        .find(|line| line.starts_with("syscw:"))
        .unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

async fn replicated(dir: &Path, servers: u64) -> Vec<(Store, Node)> {
    let hub = Arc::new(Hub::default());
    let members: BTreeMap<_, _> = (1..=servers)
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
    let mut all = Vec::new();
    for id in 1..=servers {
        let mut log = v8s_consensus::Redb::open(&dir.join(format!("log-{id}.redb"))).unwrap();
        let floor = SnapshotMeta {
            index: 0,
            term: 0,
            state: Digest::default(),
            origin: Digest::default(),
            terms: Vec::new(),
            membership: Membership {
                members: members.clone(),
                ..Membership::default()
            },
        };
        log.save(&Save {
            floor: Some(floor),
            ..Save::default()
        })
        .unwrap();
        log.set_identity(Identity {
            cluster: 1,
            node: id,
        })
        .unwrap();
        let (sink, proposals) = replica::sink();
        let state = Redb::open(&dir.join(format!("state-{id}.redb"))).unwrap();
        let store = Store::open(
            Box::new(state),
            Config {
                log: Some(sink),
                ..Config::default()
            },
        )
        .unwrap();
        let (machine, driver) = replica::replica(store.clone(), dir);
        let mut core = CoreConfig::new(id, id * 7919);
        core.election_min_ms = 1000 * id;
        core.election_max_ms = 1000 * id + 500;
        let options = Options::new(core);
        let link = Arc::new(Link(hub.clone(), id));
        let node = Node::start(options, Box::new(log), machine, link)
            .await
            .unwrap();
        hub.0.lock().unwrap().insert(id, node.clone());
        tokio::spawn(replica::drive(driver, node.clone(), proposals));
        all.push((store, node));
    }
    all
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let [_, dir, servers, rate, seconds] = &args[..] else {
        panic!("usage: replica_bench <dir> <servers> <writes per second> <seconds>");
    };
    let (servers, rate, seconds): (u64, u64, u64) = (
        servers.parse().unwrap(),
        rate.parse().unwrap(),
        seconds.parse().unwrap(),
    );
    let dir = Path::new(dir);
    std::fs::create_dir_all(dir).unwrap();
    let store = if servers == 0 {
        let state = Redb::open(&dir.join("state.redb")).unwrap();
        Store::open(Box::new(state), Config::default()).unwrap()
    } else {
        let all = replicated(dir, servers).await;
        loop {
            if let Some((store, _)) = all
                .iter()
                .find(|(_, node)| node.leadership().borrow().is_leader)
            {
                break store.clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let put = |n: u64| {
        vec![Op::Put {
            key: Bytes::from(format!("/registry/pods/default/pod-{:04}", n % 500)),
            value: Bytes::from(vec![n as u8; 2048]),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        }]
    };
    // The first commits wait for the store to hear that it leads.
    while store.commit(put(0)).await.is_err() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let before = syncs();
    let started = Instant::now();
    let mut commits = Vec::new();
    for n in 0..rate * seconds {
        tokio::time::sleep_until((started + Duration::from_micros(n * 1_000_000 / rate)).into())
            .await;
        let store = store.clone();
        commits.push(tokio::spawn(async move {
            let asked = Instant::now();
            store.commit(put(n)).await.unwrap();
            asked.elapsed()
        }));
    }
    let mut took = Vec::new();
    for commit in commits {
        took.push(commit.await.unwrap());
    }
    took.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    println!(
        "servers {servers}\trate {rate}/s\tp50 {:.1} ms\tp99 {:.1} ms\tmax {:.1} ms\twrite syscalls per commit {:.1}",
        ms(took[took.len() / 2]),
        ms(took[took.len() * 99 / 100]),
        ms(took[took.len() - 1]),
        (syncs() - before) as f64 / took.len() as f64,
    );
    std::process::exit(0);
}
