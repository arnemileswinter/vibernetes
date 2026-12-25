#![allow(clippy::unwrap_used, reason = "test helpers")]

//! Random transactions checked against a plain map.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use std::sync::Mutex;
use std::time::Duration;

use v8s_store::{
    Config, Event, Expect, KeyValue, Memory, Op, Range, Revision, Store, TxnError, Value,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Default)]
struct Model {
    keys: BTreeMap<Bytes, Value>,
    revision: Revision,
    events: Vec<Event>,
}

impl Model {
    fn commit(&mut self, ops: &[Op]) -> Result<Revision, (usize, Option<Value>)> {
        let revision = self.revision + 1;
        let mut events = Vec::new();
        for (index, op) in ops.iter().enumerate() {
            let (Op::Put { key, expect, .. } | Op::Delete { key, expect, .. }) = op;
            let previous = self.keys.get(key).cloned();
            let met = match expect {
                Expect::Any => true,
                Expect::Absent => previous.is_none(),
                Expect::ModRevision(n) => previous.as_ref().is_some_and(|v| v.mod_revision == *n),
            };
            if !met {
                return Err((index, previous));
            }
            let splice = |bytes: &Bytes, at: &Option<usize>| match at {
                Some(at) => {
                    let (head, tail) = bytes.split_at(*at);
                    Bytes::from([head, revision.to_string().as_bytes(), tail].concat())
                }
                None => bytes.clone(),
            };
            let (current, last) = match op {
                Op::Put {
                    value, revision_at, ..
                } => (
                    Some(Value {
                        bytes: splice(value, revision_at),
                        create_revision: previous.as_ref().map_or(revision, |v| v.create_revision),
                        mod_revision: revision,
                    }),
                    None,
                ),
                Op::Delete { .. } if previous.is_none() => continue,
                Op::Delete {
                    last, revision_at, ..
                } => (None, last.as_ref().map(|last| splice(last, revision_at))),
            };
            events.push(Event {
                revision,
                key: key.clone(),
                current,
                previous,
                last,
            });
        }
        if events.is_empty() {
            return Ok(self.revision);
        }
        for event in &events {
            match &event.current {
                Some(value) => self.keys.insert(event.key.clone(), value.clone()),
                None => self.keys.remove(&event.key),
            };
        }
        self.events.append(&mut events);
        self.revision = revision;
        Ok(revision)
    }

    fn under(&self, prefix: &[u8]) -> Vec<KeyValue> {
        self.keys
            .iter()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| KeyValue {
                key: key.clone(),
                value: value.clone(),
            })
            .collect()
    }
}

/// Half of the values get the revision spliced in somewhere in their eight bytes.
fn offset(rng: &mut Rng) -> Option<usize> {
    (rng.below(2) == 0).then(|| rng.below(9) as usize)
}

fn random_txn(rng: &mut Rng, model: &Model) -> Vec<Op> {
    let mut ops: Vec<Op> = Vec::new();
    for _ in 0..=rng.below(3) {
        let prefix = ["a/", "b/", "v/"][rng.below(3) as usize];
        let key = Bytes::from(format!("{prefix}{}", rng.below(8)));
        if ops
            .iter()
            .any(|op| matches!(op, Op::Put { key: k, .. } | Op::Delete { key: k, .. } if *k == key))
        {
            continue;
        }
        let known = model.keys.get(&key).map(|v| v.mod_revision);
        let expect = match rng.below(4) {
            0 => Expect::Any,
            1 => Expect::Absent,
            // Mostly the right revision, sometimes a stale one.
            2 => Expect::ModRevision(known.unwrap_or(1).saturating_sub(rng.below(2))),
            _ => known.map_or(Expect::Absent, Expect::ModRevision),
        };
        if rng.below(4) == 0 {
            let last = (rng.below(2) == 0).then(|| Bytes::from(rng.next().to_le_bytes().to_vec()));
            let revision_at = last.as_ref().and(offset(rng));
            ops.push(Op::Delete {
                revision_at,
                last,
                key,
                expect,
            });
        } else {
            let value = Bytes::from(rng.next().to_le_bytes().to_vec());
            ops.push(Op::Put {
                revision_at: offset(rng),
                key,
                value,
                expect,
                ttl: None,
            });
        }
    }
    ops
}

#[tokio::test]
async fn random_transactions_match_the_model() {
    for seed in 1..=20u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let config = Config {
            volatile_prefixes: vec![Bytes::from("v/")],
            ..Config::default()
        };
        let store = Store::open(Box::new(Memory::new()), config).unwrap();
        let start = store.revision();
        let mut model = Model {
            revision: start,
            ..Model::default()
        };
        let mut live = store.watch(Bytes::new(), start).unwrap();
        let mut late = None;

        for step in 0..300 {
            let ops = random_txn(&mut rng, &model);
            let before = store.revision();
            match (store.commit(ops.clone()).await, model.commit(&ops)) {
                (Ok(got), Ok(want)) => {
                    assert_eq!(got, want, "seed {seed} step {step}");
                    assert!(got >= before);
                }
                (
                    Err(TxnError::Conflict {
                        op,
                        current,
                        revision,
                        ..
                    }),
                    Err(want),
                ) => {
                    assert_eq!((op, current), want, "seed {seed} step {step}");
                    assert_eq!(revision, model.revision);
                }
                (got, want) => panic!("seed {seed} step {step}: {got:?} vs {want:?}"),
            }
            assert_eq!(store.revision(), model.revision);
            if step == 150 {
                late = Some((
                    store.watch(Bytes::from("a/"), start).unwrap(),
                    model.events.len(),
                ));
            }
        }

        for prefix in ["", "a/", "b/", "v/", "a/3", "z"] {
            let page = store
                .range(Range {
                    prefix: prefix.as_bytes(),
                    ..Range::default()
                })
                .unwrap();
            assert_eq!(
                page.items,
                model.under(prefix.as_bytes()),
                "seed {seed} prefix {prefix}"
            );
            assert_eq!(page.revision, model.revision);
            assert_eq!(page.remaining, 0);
            assert_eq!(
                store.count(prefix.as_bytes()),
                (page.items.len() as u64, model.revision)
            );
        }
        for (key, value) in &model.keys {
            assert_eq!(store.get(key).as_ref(), Some(value));
        }

        // The live watch saw every event exactly once, in commit order.
        let mut seen: Vec<Arc<Event>> = Vec::new();
        for want in &model.events {
            let got = live.recv().await.unwrap();
            assert_eq!(*got, *want, "seed {seed}");
            seen.push(got);
        }
        assert_eq!(live.progress(), Some(model.revision));

        // A watch started later replays the same events and continues with the live ones.
        let (mut late, replayed) = late.unwrap();
        let under_a: Vec<_> = seen.iter().filter(|e| e.key.starts_with(b"a/")).collect();
        assert!(replayed > 0);
        for want in under_a {
            let got = late.recv().await.unwrap();
            assert!(
                Arc::ptr_eq(&got, want),
                "seed {seed}: events are shared, not copied"
            );
        }
        assert_eq!(late.progress(), Some(model.revision));
        store.shutdown().await;
    }
}

#[tokio::test]
async fn concurrent_commits_get_distinct_increasing_revisions() {
    let store = Store::open(Box::new(Memory::new()), Config::default()).unwrap();
    let mut watch = store.watch(Bytes::new(), store.revision()).unwrap();
    let commits = (0..200).map(|i| {
        let store = store.clone();
        tokio::spawn(async move {
            let key = Bytes::from(format!("k/{i}"));
            let op = Op::Put {
                revision_at: None,
                key,
                value: Bytes::from("x"),
                expect: Expect::Absent,
                ttl: None,
            };
            store.commit(vec![op]).await.unwrap()
        })
    });
    let mut revisions = Vec::new();
    for commit in commits.collect::<Vec<_>>() {
        revisions.push(commit.await.unwrap());
    }
    revisions.sort_unstable();
    let first = revisions[0];
    assert!(revisions.iter().copied().eq(first..first + 200));
    for want in &revisions {
        let event = watch.recv().await.unwrap();
        assert_eq!(event.revision, *want);
        assert_eq!(store.get(&event.key).unwrap().mod_revision, *want);
    }
}

/// Seals by XOR, differently on every call, like a nonce would.
struct Xor(std::sync::atomic::AtomicU8);

impl v8s_store::Sealer for Xor {
    fn seal(&self, _: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, v8s_store::SealError> {
        let mask = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed) | 1;
        Ok(std::iter::once(mask)
            .chain(plaintext.iter().map(|b| b ^ mask))
            .collect())
    }

    fn open(&self, _: &[u8], envelope: &[u8]) -> Result<Vec<u8>, v8s_store::SealError> {
        let (mask, body) = envelope
            .split_first()
            .ok_or_else(|| v8s_store::SealError::new("empty"))?;
        Ok(body.iter().map(|b| b ^ mask).collect())
    }

    fn needs_reseal(&self, _: &[u8]) -> bool {
        false
    }
}

/// Takes long enough to commit for transactions to queue up behind it.
struct Slow(Memory);

impl v8s_store::Backend for Slow {
    fn load(
        &mut self,
        sink: &mut dyn FnMut(v8s_store::Record),
    ) -> Result<Revision, v8s_store::BackendError> {
        self.0.load(sink)
    }

    fn apply(&mut self, batch: &v8s_store::Batch) -> Result<(), v8s_store::BackendError> {
        std::thread::sleep(Duration::from_micros(300));
        self.0.apply(batch)
    }
}

type Log = Arc<Mutex<Vec<v8s_store::LogBatch>>>;

fn replicated(log: Option<&Log>) -> Config {
    let sink = log.map(|log| {
        let log = Arc::clone(log);
        let sink: v8s_store::LogSink =
            Arc::new(move |batch| log.lock().unwrap().push(batch.clone()));
        sink
    });
    Config {
        volatile_prefixes: vec![Bytes::from("v/")],
        sealer: Some(Arc::new(Xor(std::sync::atomic::AtomicU8::new(1)))),
        sealed_prefixes: vec![Bytes::from("b/")],
        log: sink,
        ..Config::default()
    }
}

async fn drain(watch: &mut v8s_store::Watch) -> Vec<Arc<Event>> {
    let mut events = Vec::new();
    while watch.progress().is_none() {
        events.push(watch.recv().await.unwrap());
    }
    events
}

#[tokio::test]
async fn replaying_the_log_reproduces_state_revisions_and_events() {
    for seed in 1..=5u64 {
        let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
        let log = Log::default();
        let leader_disk = Memory::new();
        let slow = Slow(leader_disk.clone());
        let leader = Store::open(Box::new(slow), replicated(Some(&log))).unwrap();
        let mut leader_watch = leader.watch(Bytes::new(), leader.revision()).unwrap();
        let mut model = Model {
            revision: leader.revision(),
            ..Model::default()
        };

        for step in 0..200 {
            if step % 10 == 0 {
                // Keys that expire while the workload runs.
                let op = Op::Put {
                    key: Bytes::from(format!("v/ttl{}", step % 30)),
                    value: Bytes::from("short-lived"),
                    revision_at: Some(0),
                    expect: Expect::Any,
                    ttl: Some(Duration::from_millis(5 + rng.below(20))),
                };
                leader.commit(vec![op]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            } else {
                // Several transactions at once, so batches hold more than one.
                let txns: Vec<_> = (0..=rng.below(3))
                    .map(|_| random_txn(&mut rng, &model))
                    .collect();
                let commits: Vec<_> = txns
                    .iter()
                    .map(|ops| {
                        let (leader, ops) = (leader.clone(), ops.clone());
                        tokio::spawn(async move { leader.commit(ops).await })
                    })
                    .collect();
                for (ops, commit) in txns.iter().zip(commits) {
                    if commit.await.unwrap().is_ok() {
                        model.commit(ops).ok();
                    }
                }
                model.revision = leader.revision();
            }
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        let want_state = leader.range(Range::default()).unwrap();
        let want_events = drain(&mut leader_watch).await;
        leader.shutdown().await;
        let log = std::mem::take(&mut *log.lock().unwrap());
        let spans_revisions = |batch: &v8s_store::LogBatch| {
            batch.changes.first().map(|c| c.revision) != batch.changes.last().map(|c| c.revision)
        };
        assert!(log.iter().any(spans_revisions));
        assert!(
            want_events
                .iter()
                .any(|e| e.key.starts_with(b"v/ttl") && e.current.is_none())
        );
        assert!(
            want_state
                .items
                .iter()
                .all(|kv| !kv.key.starts_with(b"v/ttl"))
        );

        let follower_disk = Memory::new();
        let follower = Store::open(Box::new(follower_disk.clone()), replicated(None)).unwrap();
        let mut follower_watch = follower.watch(Bytes::new(), follower.revision()).unwrap();
        for batch in &log {
            follower.replay(batch.clone()).await.unwrap();
        }
        let got_state = follower.range(Range::default()).unwrap();
        assert_eq!(got_state.items, want_state.items, "seed {seed}");
        assert_eq!(got_state.revision, want_state.revision);
        let got_events = drain(&mut follower_watch).await;
        assert_eq!(got_events, want_events, "seed {seed}");

        // A follower does not originate changes, and the log has no gaps.
        let own = Op::Delete {
            key: Bytes::from("a/0"),
            last: None,
            revision_at: None,
            expect: Expect::Any,
        };
        assert!(matches!(
            follower.commit(vec![own]).await,
            Err(TxnError::Following)
        ));
        let again = follower.replay(log[0].clone()).await;
        assert!(
            matches!(again, Err(TxnError::OutOfOrder { current }) if current == got_state.revision)
        );
        follower.shutdown().await;

        // Both persisted the same durable state.
        let reopen = |disk: Memory| Store::open(Box::new(disk), replicated(None)).unwrap();
        let (a, b) = (reopen(leader_disk), reopen(follower_disk));
        let durable = a.range(Range::default()).unwrap().items;
        assert!(!durable.is_empty() && durable.iter().all(|kv| !kv.key.starts_with(b"v/")));
        assert_eq!(
            b.range(Range::default()).unwrap().items,
            durable,
            "seed {seed}"
        );
    }
}

#[tokio::test]
async fn a_dump_installs_the_state_a_log_continues_from() {
    let log = Log::default();
    let leader = Store::open(Box::new(Memory::new()), replicated(Some(&log))).unwrap();
    let put = |key: &str, value: &str, ttl| Op::Put {
        key: Bytes::copy_from_slice(key.as_bytes()),
        value: Bytes::copy_from_slice(value.as_bytes()),
        revision_at: None,
        expect: Expect::Any,
        ttl,
    };
    for i in 0..20 {
        leader
            .commit(vec![put(&format!("a/{i}"), "plain", None)])
            .await
            .unwrap();
        leader
            .commit(vec![put(&format!("b/{i}"), "sealed", None)])
            .await
            .unwrap();
    }
    leader
        .commit(vec![put("v/lease", "held", None)])
        .await
        .unwrap();
    let ttl = Some(Duration::from_millis(80));
    leader
        .commit(vec![put("v/event", "soon gone", ttl)])
        .await
        .unwrap();
    let dump = leader.dump().await.unwrap();
    assert_eq!(dump.revision, leader.revision());
    assert_eq!(dump.entries.len(), 42);
    log.lock().unwrap().clear();

    // The joining store has unrelated state of its own, which must go.
    let disk = Memory::new();
    let joiner = Store::open(Box::new(disk.clone()), replicated(None)).unwrap();
    let leftover = vec![put("a/leftover", "x", None), put("v/leftover", "x", None)];
    joiner.commit(leftover).await.unwrap();
    let mut watch = joiner.watch(Bytes::new(), joiner.revision()).unwrap();
    let first_page = joiner
        .range(Range {
            limit: 1,
            ..Range::default()
        })
        .unwrap();
    joiner.install(dump.clone()).await.unwrap();

    assert_eq!(
        watch.recv().await.unwrap_err(),
        v8s_store::WatchClosed::Lagged
    );
    let state = joiner.range(Range::default()).unwrap();
    assert_eq!(state.items, leader.range(Range::default()).unwrap().items);
    assert_eq!(state.revision, dump.revision);
    let pinned = Range {
        revision: Some(first_page.revision),
        ..Range::default()
    };
    assert!(joiner.range(pinned).is_err());
    let stale = joiner.watch(Bytes::new(), dump.revision - 1).err().unwrap();
    assert!(matches!(stale, v8s_store::WatchError::Compacted { .. }));
    let older = v8s_store::Dump {
        revision: dump.revision - 1,
        entries: Vec::new(),
    };
    assert!(matches!(
        joiner.install(older).await,
        Err(TxnError::OutOfOrder { .. })
    ));

    // The log continues on top of the dump, including the expiry the leader decides.
    let mut watch = joiner.watch(Bytes::new(), dump.revision).unwrap();
    leader
        .commit(vec![put("a/new", "after", None)])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(joiner.get(b"v/event").unwrap().bytes, "soon gone");
    let batches = std::mem::take(&mut *log.lock().unwrap());
    for batch in batches {
        joiner.replay(batch).await.unwrap();
    }
    assert_eq!(watch.recv().await.unwrap().key, "a/new");
    assert_eq!(watch.recv().await.unwrap().key, "v/event");
    let state = joiner.range(Range::default()).unwrap();
    assert_eq!(state.items, leader.range(Range::default()).unwrap().items);
    assert_eq!(state.revision, leader.revision());
    joiner.shutdown().await;

    // The backend holds the durable part of the dump plus the replayed change, sealed again.
    let reopened = Store::open(Box::new(disk.clone()), replicated(None)).unwrap();
    assert_eq!(reopened.count(b""), (41, reopened.revision()));
    assert_eq!(reopened.get(b"b/7").unwrap().bytes, "sealed");
    assert_eq!(reopened.get(b"a/leftover"), None);
    assert!(reopened.revision() > leader.revision());
    let mut sealed = Vec::new();
    v8s_store::Backend::load(&mut disk.clone(), &mut |r| sealed.push(r)).unwrap();
    assert!(
        sealed
            .iter()
            .all(|r| !r.value.windows(6).any(|w| w == b"sealed"))
    );
}
