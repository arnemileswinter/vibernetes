//! Random transactions checked against a plain map.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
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
