//! Servers that form a control plane as `vibernetes server` makes them.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use v8s_store::{Config, Expect, Memory, Op, Store, TxnError};
use vibernetes::member::{self, JOIN_TOKEN, Member, Mode, Settings};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("v8s-member-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_address() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn settings(dir: &Path, mode: Mode) -> Settings {
    let address = free_address();
    Settings {
        dir: dir.to_owned(),
        listen: address,
        advertise: address,
        mode,
    }
}

async fn start(settings: &Settings) -> Member {
    let now = SystemTime::now();
    let prepared = member::prepare(settings, now).await.unwrap();
    Member::start(
        prepared,
        settings,
        Box::new(Memory::new()),
        Config::default(),
        now,
    )
    .await
    .unwrap()
}

fn put(key: &'static str, value: &'static str) -> Vec<Op> {
    vec![Op::Put {
        key: Bytes::from_static(key.as_bytes()),
        value: Bytes::from_static(value.as_bytes()),
        revision_at: None,
        expect: Expect::Absent,
        ttl: None,
    }]
}

async fn holds(store: &Store, key: &str, value: &str) {
    for _ in 0..2000 {
        if store.get(key.as_bytes()).is_some_and(|v| v.bytes == value) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("{key} never became {value}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_with_the_token_joins_and_writes_through_the_leader() {
    let (one, two, three) = (Dir::new("one"), Dir::new("two"), Dir::new("three"));
    // What the server keeps next to its store before it becomes a member.
    std::fs::create_dir_all(one.0.join("pki")).unwrap();
    std::fs::write(one.0.join("pki/ca.crt"), b"the cluster's authority").unwrap();
    std::fs::write(one.0.join("sealing.key"), [7; 32]).unwrap();

    let first = settings(&one.0, Mode::Init);
    let leader = start(&first).await;
    leader.settled().await;
    let written = leader.store.commit(put("/a", "1")).await.unwrap();
    let seed = first.advertise.to_string();

    // Without the secret of the token nobody is let in, and nothing is handed out.
    let token = std::fs::read_to_string(one.0.join(JOIN_TOKEN)).unwrap();
    let (prefix, rest) = token.split_at(5);
    let flipped = if rest.starts_with('0') { "1" } else { "0" };
    let forged = three.0.join("forged");
    std::fs::write(&forged, format!("{prefix}{flipped}{}", &rest[1..])).unwrap();
    let stranger = settings(
        &three.0,
        Mode::Join {
            seed: seed.clone(),
            token: forged,
        },
    );
    assert!(member::prepare(&stranger, SystemTime::now()).await.is_err());
    assert!(!three.0.join("sealing.key").exists());

    let second = settings(
        &two.0,
        Mode::Join {
            seed,
            token: one.0.join(JOIN_TOKEN),
        },
    );
    let follower = start(&second).await;
    follower.settled().await;
    assert_eq!(std::fs::read(two.0.join("sealing.key")).unwrap(), [7; 32]);
    assert_eq!(
        std::fs::read(two.0.join("pki/ca.crt")).unwrap(),
        b"the cluster's authority"
    );
    holds(&follower.store, "/a", "1").await;
    // The token is spent: whoever comes with it again is not let in.
    assert!(!one.0.join(JOIN_TOKEN).exists());
    let again = three.0.join("again");
    std::fs::write(&again, &token).unwrap();
    let late = settings(
        &three.0,
        Mode::Join {
            seed: first.advertise.to_string(),
            token: again,
        },
    );
    assert!(member::prepare(&late, SystemTime::now()).await.is_err());
    assert!(!three.0.join("sealing.key").exists());

    // The follower takes a write, the leader commits it, and the follower
    // answers once it holds it itself.
    assert!(!*follower.leading.borrow());
    let revision = follower.store.commit(put("/b", "2")).await.unwrap();
    assert_eq!(revision, written + 1);
    assert_eq!(follower.store.get(b"/b").unwrap().bytes, "2");
    holds(&leader.store, "/b", "2").await;
    // The leader's verdict on a transaction reaches the follower's caller unchanged.
    let conflict = follower.store.commit(put("/b", "3")).await;
    assert!(matches!(conflict, Err(TxnError::Conflict { op: 0, .. })));

    follower.shutdown().await;
    leader.shutdown().await;
}
