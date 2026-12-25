//! A server that ran alone becomes the first of several, on the directory it has.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use v8s_apiserver::pki::write_private;
use v8s_consensus::core::{HardState, Save};
use v8s_consensus::{Entry, KeyPin, LogStore, Membership, Payload, SnapshotMeta};
use v8s_store::{
    Backend, Change, Config, Expect, Limit, LogBatch, Op, Range, Redb, Store, Value, Volatile,
    WatchError,
};
use vibernetes::member::{self, Member, Mode, Settings};
use vibernetes::{backup, replica};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("v8s-from-one-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// With the keys a server has before it is a member of anything.
    fn with_keys(name: &str) -> Self {
        let dir = Self::new(name);
        write_private(&dir.0.join("sealing.key"), &[7; 32]).unwrap();
        std::fs::create_dir_all(dir.0.join("pki")).unwrap();
        std::fs::write(dir.0.join("pki/ca.crt"), b"the cluster's authority").unwrap();
        dir
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn volatile() -> Vec<Volatile> {
    vec![Volatile {
        prefix: Bytes::from_static(b"v/"),
        limit: Limit::None,
    }]
}

fn config() -> Config {
    Config {
        volatile: volatile(),
        ..Config::default()
    }
}

fn file(dir: &Path) -> Box<Redb> {
    Box::new(Redb::open(&dir.join("store.redb")).unwrap())
}

/// The store of a server that runs alone.
fn alone(dir: &Path) -> Store {
    Store::open(file(dir), config()).unwrap()
}

/// Writes until it is taken: after the loss of a leader that takes a moment.
async fn put(store: &Store, key: &str) -> u64 {
    for _ in 0..600 {
        let put = Op::Put {
            key: Bytes::from(key.to_owned()),
            value: Bytes::from(format!("value of {key}")),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        if let Ok(revision) = store.commit(vec![put]).await {
            return revision;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{key} is never taken");
}

/// Returns the revision of the last write.
async fn fill(store: &Store, name: &str) -> u64 {
    put(store, "v/lease").await;
    for i in 0..40 {
        put(store, &format!("things/{name}-{i:02}")).await;
    }
    let delete = Op::Delete {
        key: Bytes::from(format!("things/{name}-07")),
        last: None,
        revision_at: None,
        expect: Expect::Any,
    };
    store.commit(vec![delete]).await.unwrap()
}

/// Every durable object with the revisions it has.
fn kept(store: &Store) -> Vec<(Bytes, Value)> {
    let things = Range {
        prefix: b"things/",
        ..Range::default()
    };
    let items = store.range(things).unwrap().items;
    items
        .into_iter()
        .map(|item| (item.key, item.value))
        .collect()
}

fn settings(dir: &Path, mode: Mode) -> Settings {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    Settings {
        dir: dir.to_owned(),
        listen: address,
        advertise: address,
        mode,
        standing_token: None,
    }
}

async fn started(settings: &Settings) -> Member {
    let now = SystemTime::now();
    let prepared = member::prepare(settings, now).await.unwrap();
    let member = Member::start(prepared, settings, file(&settings.dir), config(), now)
        .await
        .unwrap();
    member.settled().await;
    member
}

/// A server that `first` lets in, once it votes.
async fn joined(first: &Settings, dir: &Dir) -> Member {
    let asked = first.dir.clone();
    let token = tokio::task::spawn_blocking(move || member::ask(&asked, "token"))
        .await
        .unwrap()
        .unwrap();
    let shown = first.dir.join(format!("token-{}", first.advertise.port()));
    write_private(&shown, token.as_bytes()).unwrap();
    let join = Mode::Join {
        seed: first.advertise.to_string(),
        token: shown,
        authority: None,
    };
    let member = started(&settings(&dir.0, join)).await;
    for _ in 0..600 {
        let status = member.node.status().await.unwrap();
        let own = status.membership.members.get(&status.id);
        if own.is_some_and(|own| own.voter) {
            return member;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never became a voting member");
}

/// Starts a control plane on `dir`, whose store holds `held` and handed out
/// revisions up to `newest`, has two servers join and takes the first away.
async fn grows(dir: &Dir, held: &[(Bytes, Value)], newest: u64) {
    let first = settings(&dir.0, Mode::Init);
    let leader = started(&first).await;
    assert_eq!(kept(&leader.store), held);
    assert!(leader.store.get(b"v/lease").is_none());
    assert!(leader.store.revision() > newest);
    let from_before = leader.store.watch(Bytes::new(), newest);
    assert!(matches!(from_before, Err(WatchError::Compacted { .. })));
    assert!(put(&leader.store, "things/several").await > newest);
    let held = kept(&leader.store);

    let name = dir.0.file_name().unwrap().to_string_lossy().into_owned();
    let (two, three) = (
        Dir::new(&format!("{name}-two")),
        Dir::new(&format!("{name}-three")),
    );
    let second = joined(&first, &two).await;
    let third = joined(&first, &three).await;
    assert_eq!(kept(&second.store), held);
    assert_eq!(kept(&third.store), held);

    // The one that had the data is gone: the others lead and have all of it.
    let before = leader.store.revision();
    leader.shutdown().await;
    let after = put(&second.store, "things/without-the-first").await;
    assert!(after > before);
    while third.store.revision() < after {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for server in [&second, &third] {
        let now = kept(&server.store);
        assert_eq!(now.len(), held.len() + 1);
        assert!(held.iter().all(|thing| now.contains(thing)));
    }
    second.shutdown().await;
    third.shutdown().await;
}

/// Saves what `member` holds and restores it as a server that runs alone.
async fn restored(member: &Member, from: &Dir, to: &Dir) {
    let serving = backup::serve(&from.0, member.store.clone(), Some(member.node.clone())).unwrap();
    let snapshot = from.0.join("state.snap");
    let (dir, target) = (from.0.clone(), snapshot.clone());
    tokio::task::spawn_blocking(move || backup::save(&dir, &target).unwrap())
        .await
        .unwrap();
    serving.abort();
    let store = alone(&to.0);
    backup::restore(&to.0, &snapshot, &store).await.unwrap();
    // It stands at a place in a log that it does not have.
    assert!(store.durable_position() > 1);
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_always_ran_alone_becomes_the_first_of_three() {
    let dir = Dir::with_keys("always");
    let store = alone(&dir.0);
    let newest = fill(&store, "alone").await;
    let held = kept(&store);
    store.shutdown().await;
    grows(&dir, &held, newest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn several_servers_become_one_and_that_one_the_first_of_three() {
    let (from, gone) = (Dir::with_keys("several"), Dir::new("several-gone"));
    let first = settings(&from.0, Mode::Init);
    let leader = started(&first).await;
    fill(&leader.store, "several").await;
    let second = joined(&first, &gone).await;
    let id = second.node.status().await.unwrap().id;
    leader.node.remove(id).await.unwrap();
    second.shutdown().await;
    // One member is a control plane that needs nobody else.
    let newest = put(&leader.store, "things/one-member").await;
    let status = leader.node.status().await.unwrap();
    assert_eq!(status.membership.members.len(), 1);
    let held = kept(&leader.store);

    let dir = Dir::with_keys("restored");
    restored(&leader, &from, &dir).await;
    leader.shutdown().await;
    grows(&dir, &held, newest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_server_that_ran_alone_for_a_while_becomes_the_first_of_three() {
    let from = Dir::with_keys("source");
    let source = started(&settings(&from.0, Mode::Init)).await;
    fill(&source.store, "before").await;
    let dir = Dir::with_keys("while");
    restored(&source, &from, &dir).await;
    source.shutdown().await;

    let mut newest = 0;
    for run in ["first-run", "second-run"] {
        let store = alone(&dir.0);
        let last = fill(&store, run).await;
        assert!(last > newest);
        newest = last;
        store.shutdown().await;
    }
    let store = alone(&dir.0);
    let held = kept(&store);
    assert_eq!(held.len(), 3 * 39);
    let newest = newest.max(store.revision());
    store.shutdown().await;
    grows(&dir, &held, newest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_that_ended_half_way_is_done_again() {
    let dir = Dir::with_keys("half-way");
    let store = alone(&dir.0);
    let mut newest = fill(&store, "alone").await;
    let held = kept(&store);
    store.shutdown().await;
    let init = settings(&dir.0, Mode::Init);

    // Twice at each place: what an earlier attempt left is no obstacle either.
    for attempt in 0..6 {
        drop(member::prepare(&init, SystemTime::now()).await.unwrap());
        if attempt >= 2 {
            let (sink, _proposals) = replica::sink();
            let logged = Config {
                log: Some(sink),
                ..config()
            };
            let store = Store::open(file(&dir.0), logged).unwrap();
            let begin = replica::begin(&store, &volatile()).await.unwrap();
            assert!(store.revision() > newest);
            newest = store.revision();
            assert_eq!(kept(&store), held);
            store.shutdown().await;
            if attempt >= 4 {
                let mut log = v8s_consensus::Redb::open(&dir.0.join("consensus.redb")).unwrap();
                let membership = Membership::single(9, "192.0.2.9:6444".into(), KeyPin([9; 48]));
                let save = Save {
                    hard: Some(HardState {
                        term: 1,
                        vote: None,
                    }),
                    floor: Some(SnapshotMeta {
                        index: begin,
                        term: 1,
                        membership,
                    }),
                    ..Save::default()
                };
                log.save(&save).unwrap();
            }
        }
        // Without the flag it says what to do instead of running on half of it.
        let resume = settings(&dir.0, Mode::Resume);
        let refused = member::prepare(&resume, SystemTime::now()).await.err();
        let refused = refused.unwrap().to_string();
        assert!(refused.contains("--cluster-init"), "{refused}");
    }
    grows(&dir, &held, newest).await;
}

/// Gives the server on `dir`, which is one of `both`, a log from entry one
/// over a state from before it that ended at `revision`, as only the first
/// of them, `founder`, holds it.
fn begin_at_zero(dir: &Dir, founder: Option<&Membership>, both: &Membership, revision: u64) {
    let path = dir.0.join("consensus.redb");
    let identity = {
        let mut log = v8s_consensus::Redb::open(&path).unwrap();
        log.identity().unwrap().unwrap()
    };
    std::fs::remove_file(&path).unwrap();
    let mut log = v8s_consensus::Redb::open(&path).unwrap();
    let written = LogBatch {
        changes: vec![Change {
            revision: revision + 1,
            key: Bytes::from_static(b"things/after"),
            value: Some(Bytes::from_static(b"founding")),
            last: None,
            ttl: None,
        }],
    };
    let payloads = [
        Payload::Noop,
        Payload::Command(replica::encode_batch(&written)),
        Payload::Membership(both.clone()),
    ];
    let entries = payloads.into_iter().zip(1..).map(|(payload, index)| Entry {
        index,
        term: 1,
        payload,
    });
    let save = Save {
        hard: Some(HardState {
            term: 1,
            vote: None,
        }),
        entries: entries.collect(),
        floor: founder.map(|membership| SnapshotMeta {
            index: 0,
            term: 0,
            membership: membership.clone(),
        }),
        ..Save::default()
    };
    log.save(&save).unwrap();
    log.set_identity(identity).unwrap();
}

/// A control plane whose second server was sent the log and not the state
/// from before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_without_the_state_does_not_start_and_the_other_goes_on_without_it() {
    let (dir, two) = (Dir::with_keys("holds"), Dir::new("lacks"));
    let store = alone(&dir.0);
    fill(&store, "alone").await;
    let mut held = kept(&store);
    store.shutdown().await;
    let (used, aside) = (dir.0.join("store.redb"), dir.0.join("aside.redb"));
    std::fs::copy(&used, &aside).unwrap();
    let revision = file(&dir.0).load(&mut |_| ()).unwrap();

    let init = settings(&dir.0, Mode::Init);
    let first = started(&init).await;
    let own = first.node.status().await.unwrap().membership;
    let second = joined(&init, &two).await;
    let both = first.node.status().await.unwrap().membership;
    second.shutdown().await;
    first.shutdown().await;
    std::fs::rename(&aside, &used).unwrap();
    std::fs::remove_file(two.0.join("store.redb")).unwrap();
    begin_at_zero(&dir, Some(&own), &both, revision);
    begin_at_zero(&two, None, &both, revision);

    // However often it is started, and it cannot be made to stand for the rest.
    for _ in 0..2 {
        let resume = settings(&two.0, Mode::Resume);
        let now = SystemTime::now();
        let prepared = member::prepare(&resume, now).await.unwrap();
        let start = Member::start(prepared, &resume, file(&two.0), config(), now).await;
        let refused = start.err().unwrap().to_string();
        assert!(refused.contains("member remove"), "{refused}");
        let refused = member::reset(&two.0, true).unwrap_err().to_string();
        assert!(refused.contains("does not hold the state"), "{refused}");
    }

    // The one that has everything becomes a control plane of its own.
    member::reset(&dir.0, true).unwrap();
    let again = Settings {
        mode: Mode::Resume,
        ..init
    };
    let first = started(&again).await;
    let now = kept(&first.store);
    held.extend(now.iter().find(|(key, _)| key == "things/after").cloned());
    held.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(now, held);
    std::fs::remove_dir_all(&two.0).unwrap();
    std::fs::create_dir_all(&two.0).unwrap();
    let second = joined(&again, &two).await;
    assert_eq!(kept(&second.store), held);
    second.shutdown().await;
    first.shutdown().await;
}
