#![allow(
    clippy::unwrap_used,
    clippy::await_holding_lock,
    reason = "test helpers"
)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use v8s_store::{
    Backend, BackendError, Batch, Change, Config, Expect, Limit, LogBatch, LogSink, Memory, Op,
    OpenError, Range, RangeError, Record, Revision, SealError, Sealer, Store, TxnError, Volatile,
    WatchClosed, WatchError,
};

fn b(s: &str) -> Bytes {
    Bytes::copy_from_slice(s.as_bytes())
}

fn put(key: &str, value: &str) -> Op {
    Op::Put {
        revision_at: None,
        key: b(key),
        value: b(value),
        expect: Expect::Any,
        ttl: None,
    }
}

fn put_ttl(key: &str, value: &str, ttl: Duration) -> Op {
    Op::Put {
        revision_at: None,
        key: b(key),
        value: b(value),
        expect: Expect::Any,
        ttl: Some(ttl),
    }
}

fn delete(key: &str) -> Op {
    Op::Delete {
        revision_at: None,
        last: None,
        key: b(key),
        expect: Expect::Any,
    }
}

fn open(config: Config) -> Store {
    Store::open(Box::new(Memory::new()), config).unwrap()
}

fn limited(limit: Limit) -> Config {
    Config {
        volatile: vec![Volatile {
            prefix: b("v/"),
            limit,
            on_disk: false,
        }],
        ..Config::default()
    }
}

fn volatile() -> Config {
    limited(Limit::None)
}

fn keys(page: &v8s_store::Page) -> Vec<&[u8]> {
    page.items.iter().map(|kv| &kv.key[..]).collect()
}

fn at(index: u64) -> v8s_store::Position {
    v8s_store::Position {
        index,
        ..Default::default()
    }
}

/// Wraps [`Memory`] to fail, stall and count commits on demand.
#[derive(Clone, Default)]
struct Faulty {
    inner: Memory,
    fail: Arc<AtomicBool>,
    applies: Arc<AtomicUsize>,
    gate: Arc<Mutex<()>>,
}

impl Backend for Faulty {
    fn load(&mut self, sink: &mut dyn FnMut(Record)) -> Result<Revision, BackendError> {
        self.inner.load(sink)
    }

    fn apply(&mut self, batch: &Batch) -> Result<(), BackendError> {
        drop(self.gate.lock().unwrap());
        self.applies.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(BackendError::new("disk on fire"));
        }
        self.inner.apply(batch)
    }

    fn replace(
        &mut self,
        ceiling: Revision,
        position: v8s_store::Position,
        next: &mut dyn FnMut() -> Result<Option<Record>, BackendError>,
    ) -> Result<(), BackendError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(BackendError::new("disk on fire"));
        }
        self.inner.replace(ceiling, position, next)
    }

    fn position(&mut self) -> Result<v8s_store::Position, BackendError> {
        self.inner.position()
    }

    fn sync(&mut self) -> Result<(), BackendError> {
        self.inner.sync()
    }
}

#[tokio::test]
async fn transaction_is_all_or_nothing() {
    let store = open(Config::default());
    let first = store.commit(vec![put("a", "1")]).await.unwrap();

    let ops = vec![
        put("b", "2"),
        Op::Put {
            revision_at: None,
            key: b("a"),
            value: b("3"),
            expect: Expect::ModRevision(first + 7),
            ttl: None,
        },
    ];
    let Err(TxnError::Conflict {
        op,
        key,
        current,
        revision,
    }) = store.commit(ops).await
    else {
        panic!("expected a conflict");
    };
    assert_eq!((op, key, revision), (1, b("a"), first));
    assert_eq!(current.unwrap().bytes, b("1"));
    assert_eq!(store.get(b"b"), None);
    assert_eq!(store.revision(), first);

    let second = store
        .commit(vec![put("b", "2"), delete("a")])
        .await
        .unwrap();
    assert_eq!(second, first + 1);
    assert_eq!(store.get(b"b").unwrap().mod_revision, second);
    assert_eq!(store.get(b"a"), None);
}

#[tokio::test]
async fn update_keeps_create_revision_and_noop_keeps_revision() {
    let store = open(Config::default());
    let created = store.commit(vec![put("a", "1")]).await.unwrap();
    let updated = store.commit(vec![put("a", "2")]).await.unwrap();
    let value = store.get(b"a").unwrap();
    assert_eq!(
        (value.create_revision, value.mod_revision),
        (created, updated)
    );

    assert_eq!(
        store.commit(vec![delete("missing")]).await.unwrap(),
        updated
    );
    assert_eq!(store.commit(Vec::new()).await.unwrap(), updated);
    assert_eq!(store.revision(), updated);
}

#[tokio::test]
async fn revision_is_spliced_into_values_and_final_states() {
    let disk = Memory::new();
    let store = Store::open(Box::new(disk.clone()), sealed(1)).unwrap();
    let mut watch = store.watch(Bytes::new(), store.revision()).unwrap();
    let object = |key: &str| Op::Put {
        key: b(key),
        value: b(r#"{"resourceVersion":"","spec":1}"#),
        revision_at: Some(20),
        expect: Expect::Any,
        ttl: None,
    };
    let revision = store
        .commit(vec![object("plain/a"), object("secrets/a")])
        .await
        .unwrap();
    let want = b(&format!(r#"{{"resourceVersion":"{revision}","spec":1}}"#));
    assert_eq!(store.get(b"plain/a").unwrap().bytes, want);
    assert_eq!(
        watch.recv().await.unwrap().current.as_ref().unwrap().bytes,
        want
    );
    watch.recv().await.unwrap();

    let gone = Op::Delete {
        key: b("plain/a"),
        last: Some(b(r#"{"rv":""}"#)),
        revision_at: Some(7),
        expect: Expect::ModRevision(revision),
    };
    let deleted = store.commit(vec![gone]).await.unwrap();
    let event = watch.recv().await.unwrap();
    assert_eq!(event.current, None);
    assert_eq!(event.previous.as_ref().unwrap().bytes, want);
    assert_eq!(event.last, Some(b(&format!(r#"{{"rv":"{deleted}"}}"#))));

    let at = |value: &str, revision_at| Op::Put {
        key: b("end"),
        value: b(value),
        revision_at: Some(revision_at),
        expect: Expect::Any,
        ttl: None,
    };
    assert!(matches!(
        store.commit(vec![at("x", 2)]).await,
        Err(TxnError::RevisionOffset)
    ));
    let nothing = Op::Delete {
        key: b("end"),
        last: None,
        revision_at: Some(0),
        expect: Expect::Any,
    };
    assert!(matches!(
        store.commit(vec![nothing]).await,
        Err(TxnError::RevisionOffset)
    ));
    store.commit(vec![at("x", 1)]).await.unwrap();
    assert_eq!(
        store.get(b"end").unwrap().bytes,
        b(&format!("x{}", deleted + 1))
    );

    // The value is sealed and stored with its revision in place.
    store.shutdown().await;
    let store = Store::open(Box::new(disk), sealed(1)).unwrap();
    assert_eq!(store.get(b"secrets/a").unwrap().bytes, want);
    assert_eq!(store.get(b"plain/a"), None);
}

#[tokio::test]
async fn invalid_transactions_are_rejected() {
    let store = open(volatile());
    assert!(matches!(
        store.commit(vec![put("", "x")]).await,
        Err(TxnError::EmptyKey)
    ));
    let twice = vec![put("a", "1"), delete("a")];
    assert!(matches!(
        store.commit(twice).await,
        Err(TxnError::DuplicateKey)
    ));
    let ttl = vec![put_ttl("durable", "1", Duration::from_secs(1))];
    assert!(matches!(
        store.commit(ttl).await,
        Err(TxnError::TtlOnDurable)
    ));
    assert_eq!(store.count(b""), (0, store.revision()));
}

#[tokio::test]
async fn pages_read_the_pinned_revision_while_writes_continue() {
    let store = open(Config::default());
    for i in 0..30 {
        store
            .commit(vec![put(&format!("p/{i:02}"), "old")])
            .await
            .unwrap();
    }
    store.commit(vec![put("q/other", "x")]).await.unwrap();
    let full = store
        .range(Range {
            prefix: b"p/",
            ..Range::default()
        })
        .unwrap();

    let first = store
        .range(Range {
            prefix: b"p/",
            limit: 7,
            count: true,
            ..Range::default()
        })
        .unwrap();
    assert_eq!((first.more, first.remaining), (true, Some(23)));
    let mut items = first.items.clone();

    let mut remaining = 23;
    let mut round = 0;
    while remaining > 0 {
        // Change keys on both sides of the cursor between pages.
        store
            .commit(vec![put(&format!("p/{:02}", round * 5), "new")])
            .await
            .unwrap();
        store
            .commit(vec![delete(&format!("p/{:02}", 29 - round))])
            .await
            .unwrap();
        store
            .commit(vec![put(&format!("p/{:02}x", 10 + round), "created")])
            .await
            .unwrap();
        round += 1;

        let after = items.last().unwrap().key.clone();
        let range = Range {
            prefix: b"p/",
            after: Some(&after),
            revision: Some(first.revision),
            limit: 7,
            count: true,
        };
        let page = store.range(range).unwrap();
        assert_eq!(page.revision, first.revision);
        remaining -= page.items.len() as u64;
        assert_eq!(
            (page.more, page.remaining),
            (remaining > 0, Some(remaining))
        );
        items.extend(page.items);
    }
    assert_eq!(items, full.items);

    let latest = store
        .range(Range {
            prefix: b"p/",
            ..Range::default()
        })
        .unwrap();
    assert_ne!(latest.items, full.items);
    assert!(latest.revision > first.revision);
}

#[tokio::test]
async fn unpinned_and_expired_revisions_are_compacted() {
    // Without a ring to read the past from, a pin is all that keeps it.
    let config = Config {
        ring_max_events: 0,
        max_snapshots: 2,
        snapshot_ttl: Duration::from_millis(60),
        ..Config::default()
    };
    let store = open(config);
    for i in 0..4 {
        store
            .commit(vec![put(&format!("p/{i}"), "x")])
            .await
            .unwrap();
    }
    let at = |revision| Range {
        prefix: b"p/",
        after: Some(b"p/0"),
        revision: Some(revision),
        limit: 1,
        count: false,
    };

    // A complete read pins nothing.
    let whole = store
        .range(Range {
            prefix: b"p/",
            ..Range::default()
        })
        .unwrap();
    store.commit(vec![put("p/9", "x")]).await.unwrap();
    let current = store.revision();
    assert_eq!(
        store.range(at(whole.revision)).unwrap_err(),
        RangeError::Compacted { current }
    );

    // The third pin drops the oldest.
    let mut pinned = Vec::new();
    for i in 0..3 {
        pinned.push(
            store
                .range(Range {
                    prefix: b"p/",
                    limit: 1,
                    ..Range::default()
                })
                .unwrap(),
        );
        store
            .commit(vec![put("p/9", &i.to_string())])
            .await
            .unwrap();
    }
    assert!(matches!(
        store.range(at(pinned[0].revision)),
        Err(RangeError::Compacted { .. })
    ));
    assert_eq!(
        keys(&store.range(at(pinned[1].revision)).unwrap()),
        [b"p/1"]
    );
    assert_eq!(
        keys(&store.range(at(pinned[2].revision)).unwrap()),
        [b"p/1"]
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    let current = store.revision();
    let expired = store.range(at(pinned[2].revision)).unwrap_err();
    assert_eq!(expired, RangeError::Compacted { current });
    // Reading on from the same key at the current revision is what a fresh token does.
    assert_eq!(keys(&store.range(at(current)).unwrap()), [b"p/1"]);

    let future = store.range(at(current + 1)).unwrap_err();
    assert_eq!(future, RangeError::FutureRevision { current });
}

#[tokio::test]
async fn the_recent_past_is_read_without_a_pin() {
    let store = open(Config {
        max_snapshots: 1,
        ..Config::default()
    });
    for i in 0..3 {
        store
            .commit(vec![put(&format!("p/{i}"), "old")])
            .await
            .unwrap();
    }
    let under = |revision| Range {
        prefix: b"p/",
        revision,
        ..Range::default()
    };
    let whole = store.range(under(None)).unwrap();
    store.commit(vec![put("p/1", "new")]).await.unwrap();
    store.commit(vec![put("p/7", "new")]).await.unwrap();
    // Other readers take the one pin there is; that takes nothing from this one.
    for i in 0..2 {
        let page = Range {
            limit: 1,
            ..under(None)
        };
        store.range(page).unwrap();
        store
            .commit(vec![put("p/8", &i.to_string())])
            .await
            .unwrap();
    }
    let past = store.range(under(Some(whole.revision))).unwrap();
    assert_eq!(past.items, whole.items);
    assert_eq!(past.revision, whole.revision);
    assert_ne!(store.range(under(None)).unwrap().items, whole.items);

    // A page of the past takes a pin, which holds what the ring gave.
    let first = Range {
        limit: 1,
        ..under(Some(whole.revision))
    };
    assert_eq!(store.range(first).unwrap().items, whole.items[..1]);
    store.commit(vec![put("p/0", "new")]).await.unwrap();
    assert_eq!(
        store.range(under(Some(whole.revision))).unwrap().items,
        whole.items
    );
}

#[tokio::test]
async fn range_bounds() {
    let store = open(Config::default());
    for key in ["a", "a/1", "a/2", "a\u{ff}", "b/1"] {
        store.commit(vec![put(key, "x")]).await.unwrap();
    }
    let range = |prefix: &'static str, after: Option<&'static str>| {
        let after = after.map(str::as_bytes);
        let page = store.range(Range {
            prefix: prefix.as_bytes(),
            after,
            ..Range::default()
        });
        page.unwrap()
            .items
            .into_iter()
            .map(|kv| String::from_utf8_lossy(&kv.key).into_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(range("a/", None), ["a/1", "a/2"]);
    assert_eq!(range("a/", Some("a/1")), ["a/2"]);
    assert_eq!(range("a/", Some("a/2")), Vec::<String>::new());
    assert_eq!(range("a/", Some("a")), ["a/1", "a/2"]);
    assert_eq!(range("a/", Some("b/0")), Vec::<String>::new());
    assert_eq!(range("", Some("a/2")), ["a\u{ff}", "b/1"]);
    assert_eq!(range("c", None), Vec::<String>::new());
}

#[tokio::test]
async fn watch_filters_by_prefix_and_carries_previous_values() {
    let store = open(Config::default());
    let start = store.revision();
    let mut watch = store.watch(b("a/"), start).unwrap();
    assert_eq!(watch.progress(), Some(start));

    store
        .commit(vec![put("a/1", "one"), put("b/1", "other")])
        .await
        .unwrap();
    let updated = store.commit(vec![put("a/1", "two")]).await.unwrap();
    store.commit(vec![put("b/2", "other")]).await.unwrap();
    let deleted = store.commit(vec![delete("a/1")]).await.unwrap();
    assert_eq!(watch.progress(), None);

    let create = watch.recv().await.unwrap();
    assert_eq!(create.previous, None);
    assert_eq!(create.current.as_ref().unwrap().bytes, b("one"));
    let update = watch.recv().await.unwrap();
    assert_eq!(update.revision, updated);
    assert_eq!(update.previous, create.current);
    let delete = watch.recv().await.unwrap();
    assert_eq!((delete.revision, &delete.current), (deleted, &None));
    assert_eq!(delete.previous, update.current);
    assert_eq!(watch.progress(), Some(deleted));

    // Progress moves with writes that do not match the prefix.
    let other = store.commit(vec![put("b/3", "x")]).await.unwrap();
    assert_eq!(watch.progress(), Some(other));

    let future = store.watch(b("a/"), other + 1).err().unwrap();
    assert_eq!(future, WatchError::FutureRevision { current: other });
}

#[tokio::test]
async fn watch_older_than_the_ring_is_compacted() {
    let store = open(Config {
        ring_max_events: 4,
        ..Config::default()
    });
    let start = store.revision();
    let mut last = start;
    for i in 0..3 {
        // Two events per revision: a revision leaves the ring as a whole.
        let ops = vec![put(&format!("a/{i}"), "x"), put(&format!("b/{i}"), "x")];
        last = store.commit(ops).await.unwrap();
    }
    let error = store.watch(Bytes::new(), start).err().unwrap();
    assert_eq!(
        error,
        WatchError::Compacted {
            compacted: start + 1,
            current: last
        }
    );

    let mut watch = store.watch(Bytes::new(), start + 1).unwrap();
    for want in [start + 2, start + 2, start + 3, start + 3] {
        assert_eq!(watch.recv().await.unwrap().revision, want);
    }
    assert_eq!(watch.progress(), Some(last));
}

#[tokio::test]
async fn ring_is_bounded_by_bytes() {
    let store = open(Config {
        ring_max_bytes: 10_000,
        ..Config::default()
    });
    let start = store.revision();
    let big = "x".repeat(4000);
    for i in 0..4 {
        store
            .commit(vec![put(&format!("k/{i}"), &big)])
            .await
            .unwrap();
    }
    let Err(WatchError::Compacted { compacted, .. }) = store.watch(Bytes::new(), start) else {
        panic!("expected compaction");
    };
    assert_eq!(compacted, start + 2);
}

#[tokio::test]
async fn a_watcher_behind_by_too_many_bytes_is_closed() {
    let store = open(Config {
        watch_queue_bytes: 64 * 1024,
        ..Config::default()
    });
    let start = store.revision();
    let mut slow = store.watch(Bytes::new(), start).unwrap();
    let mut reading = store.watch(Bytes::new(), start).unwrap();
    let large = "x".repeat(40 * 1024);
    // One event beyond the bound is delivered to a watcher with nothing pending.
    let huge = "y".repeat(100 * 1024);
    store.commit(vec![put("k/huge", &huge)]).await.unwrap();
    assert_eq!(reading.recv().await.unwrap().key, b("k/huge"));
    assert_eq!(slow.recv().await.unwrap().key, b("k/huge"));
    for i in 0..4 {
        store
            .commit(vec![put(&format!("k/{i}"), &large)])
            .await
            .unwrap();
        // A watcher that keeps up is never behind by more than one event.
        assert_eq!(reading.recv().await.unwrap().key, b(&format!("k/{i}")));
    }
    assert_eq!(reading.progress(), Some(store.revision()));
    // The slow one held one event of 40 KiB when the second would have made 80.
    assert_eq!(slow.recv().await.unwrap().key, b("k/0"));
    assert_eq!(slow.recv().await.unwrap_err(), WatchClosed::Lagged);
}

#[tokio::test]
async fn a_watch_can_be_emptied_without_waiting() {
    let store = open(Config {
        watch_queue: 2,
        ..Config::default()
    });
    let start = store.revision();
    store.commit(vec![put("k/0", "x")]).await.unwrap();
    let mut watch = store.watch(b("k/"), start).unwrap();
    store.commit(vec![put("k/1", "x")]).await.unwrap();
    store.commit(vec![put("other", "x")]).await.unwrap();
    for key in ["k/0", "k/1"] {
        assert_eq!(watch.try_recv().unwrap().unwrap().key, b(key));
    }
    assert_eq!(watch.try_recv(), Ok(None));

    for i in 2..5 {
        store
            .commit(vec![put(&format!("k/{i}"), "x")])
            .await
            .unwrap();
    }
    for key in ["k/2", "k/3"] {
        assert_eq!(watch.try_recv().unwrap().unwrap().key, b(key));
    }
    assert_eq!(watch.try_recv(), Err(WatchClosed::Lagged));

    let mut watch = store.watch(b("k/"), store.revision()).unwrap();
    store.shutdown().await;
    assert_eq!(watch.try_recv(), Err(WatchClosed::StoreClosed));
}

/// What a client does on an event may ask another watch whether it knows of it.
#[tokio::test]
async fn an_event_that_one_watch_delivered_waits_in_every_other() {
    let store = open(Config::default());
    let mut first = store.watch(Bytes::new(), store.revision()).unwrap();
    let mut second = store.watch(Bytes::new(), store.revision()).unwrap();
    let writer = store.clone();
    let writing = tokio::spawn(async move {
        for _ in 0..5000 {
            writer.commit(vec![put("k", "x")]).await.unwrap();
        }
    });
    for _ in 0..5000 {
        let seen = first.recv().await.unwrap();
        assert_eq!(second.try_recv(), Ok(Some(seen)));
    }
    writing.await.unwrap();
}

#[tokio::test]
async fn slow_watcher_is_closed_without_blocking_writes() {
    let store = open(Config {
        watch_queue: 3,
        ..Config::default()
    });
    let start = store.revision();
    let mut slow = store.watch(Bytes::new(), start).unwrap();
    let other = store.watch(b("other/"), start).unwrap();
    for i in 0..10 {
        store
            .commit(vec![put(&format!("k/{i}"), "x")])
            .await
            .unwrap();
    }
    for i in 0..3 {
        assert_eq!(slow.recv().await.unwrap().key, b(&format!("k/{i}")));
    }
    assert_eq!(slow.progress(), None);
    assert_eq!(slow.recv().await.unwrap_err(), WatchClosed::Lagged);
    assert_eq!(slow.progress(), None);

    // A watcher with nothing to receive is unaffected, and replay is not limited by the queue.
    assert_eq!(other.progress(), Some(store.revision()));
    let mut replayed = store.watch(Bytes::new(), start).unwrap();
    for _ in 0..10 {
        replayed.recv().await.unwrap();
    }
    assert_eq!(replayed.progress(), Some(store.revision()));
    drop(other);
}

#[tokio::test]
async fn watcher_count_is_bounded_and_dropped_watchers_free_their_slot() {
    let store = open(Config {
        max_watchers: 2,
        ..Config::default()
    });
    let first = store.watch(Bytes::new(), store.revision()).unwrap();
    let _second = store.watch(Bytes::new(), store.revision()).unwrap();
    let third = store.watch(Bytes::new(), store.revision()).err().unwrap();
    assert_eq!(third, WatchError::TooManyWatchers);
    drop(first);
    store.watch(Bytes::new(), store.revision()).unwrap();
}

#[tokio::test]
async fn ttl_expires_volatile_keys_with_a_delete_event() {
    let store = open(volatile());
    let mut watch = store.watch(b("v/"), store.revision()).unwrap();
    let ttl = Duration::from_millis(60);
    let written = store
        .commit(vec![put_ttl("v/short", "x", ttl), put("v/forever", "x")])
        .await
        .unwrap();
    store
        .commit(vec![put_ttl("v/renewed", "x", ttl)])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    store
        .commit(vec![put_ttl("v/renewed", "y", Duration::from_millis(500))])
        .await
        .unwrap();
    store
        .commit(vec![put_ttl("v/cleared", "x", ttl)])
        .await
        .unwrap();
    store.commit(vec![put("v/cleared", "y")]).await.unwrap();

    let mut expired = None;
    while expired.is_none() {
        let event = watch.recv().await.unwrap();
        if event.current.is_none() {
            expired = Some(event);
        }
    }
    let expired = expired.unwrap();
    assert_eq!(expired.key, b("v/short"));
    assert_eq!(expired.previous.as_ref().unwrap().mod_revision, written);
    assert_eq!(expired.revision, store.revision());

    tokio::time::sleep(Duration::from_millis(100)).await;
    let page = store
        .range(Range {
            prefix: b"v/",
            ..Range::default()
        })
        .unwrap();
    assert_eq!(keys(&page), [&b"v/cleared"[..], b"v/forever", b"v/renewed"]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(store.get(b"v/renewed"), None);
}

#[tokio::test]
async fn volatile_keys_are_bounded_by_group() {
    let store = open(limited(Limit::Group(100)));
    store
        .commit(vec![put("v/a", &"x".repeat(60))])
        .await
        .unwrap();
    let full = store.commit(vec![put("v/b", &"x".repeat(60))]).await;
    assert!(matches!(full, Err(TxnError::GroupFull)));
    assert_eq!(store.get(b"v/b"), None);
    // Another group is not touched by that.
    store
        .commit(vec![put("v/other/b", &"x".repeat(60))])
        .await
        .unwrap();
    // Durable keys do not count, and shrinking or replacing is always possible.
    store
        .commit(vec![put("d/a", &"x".repeat(500))])
        .await
        .unwrap();
    store
        .commit(vec![delete("v/a"), put("v/b", &"x".repeat(60))])
        .await
        .unwrap();
}

#[tokio::test]
async fn the_oldest_keys_of_the_largest_group_give_way() {
    let disk = Memory::new();
    let store = Store::open(Box::new(disk.clone()), limited(Limit::Shared(100))).unwrap();
    // Each takes 25 bytes.
    let value = "x".repeat(20);
    for key in ["v/b/0", "v/a/1", "v/a/2", "v/a/3"] {
        store.commit(vec![put(key, &value)]).await.unwrap();
    }
    // Written again, the first is not the oldest any more.
    store.commit(vec![put("v/a/1", &value)]).await.unwrap();
    let mut watch = store.watch(b("v/"), store.revision()).unwrap();
    let written = store.commit(vec![put("v/b/4", &value)]).await.unwrap();
    let all = || {
        let range = Range {
            prefix: b"v/",
            ..Range::default()
        };
        store.range(range).unwrap()
    };
    assert_eq!(keys(&all()), [&b"v/a/1"[..], b"v/a/3", b"v/b/0", b"v/b/4"]);
    assert_eq!(watch.recv().await.unwrap().key, b("v/b/4"));
    let gone = watch.recv().await.unwrap();
    assert_eq!((&gone.key, &gone.current), (&b("v/a/2"), &None));
    assert_eq!(gone.revision, written + 1);

    // No write is refused, not even one that takes more than all may.
    let large = "x".repeat(200);
    store.commit(vec![put("v/c/5", &large)]).await.unwrap();
    assert_eq!(store.count(b"v/c/").0, 0);
    assert_eq!(store.count(b"v/").0, 4);
    store.commit(vec![put("v/c/6", &value)]).await.unwrap();
    assert_eq!(store.count(b"v/").0, 4);
    assert!(store.get(b"v/c/6").is_some());
}

#[tokio::test]
async fn what_gives_way_is_in_the_log() {
    let batches = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&batches);
    let sink: LogSink = Arc::new(move |_, batch: &LogBatch| {
        recorded.lock().unwrap().push(batch.clone());
    });
    let config = |log| Config {
        log: Some(log),
        ..limited(Limit::Shared(100))
    };
    let leader = Store::open(Box::new(Memory::new()), config(sink)).unwrap();
    leader.lead(Some(1)).unwrap();
    let ignored: LogSink = Arc::new(|_, _| {});
    let follower = Store::open(Box::new(Memory::new()), config(ignored)).unwrap();
    // Each takes 25 bytes.
    let value = "x".repeat(19);
    for index in 0..12u64 {
        let key = format!("v/{}/{index:02}", if index % 3 == 0 { "a" } else { "b" });
        let commit = tokio::spawn({
            let (leader, op) = (leader.clone(), put(&key, &value));
            async move { leader.commit(vec![op]).await }
        });
        let batch = loop {
            if let Some(batch) = batches.lock().unwrap().pop() {
                break batch;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        for store in [&leader, &follower] {
            store.replay(batch.clone(), at(index + 1)).await.unwrap();
        }
        leader.settle(Ok(())).unwrap();
        commit.await.unwrap().unwrap();
    }
    assert_eq!(leader.count(b"v/").0, 4);
    assert_eq!(leader.dump().await.unwrap(), follower.dump().await.unwrap());
}

#[tokio::test]
async fn restart_keeps_durable_keys_and_moves_past_every_old_revision() {
    let disk = Memory::new();
    let store = Store::open(Box::new(disk.clone()), volatile()).unwrap();
    let created = store.commit(vec![put("d/a", "1")]).await.unwrap();
    store.commit(vec![put("d/gone", "1")]).await.unwrap();
    let updated = store
        .commit(vec![put("d/a", "2"), delete("d/gone")])
        .await
        .unwrap();
    let mut last = updated;
    for i in 0..50 {
        last = store
            .commit(vec![put(&format!("v/{i}"), "lease")])
            .await
            .unwrap();
    }
    store.shutdown().await;
    assert!(matches!(
        store.commit(vec![put("d/a", "3")]).await,
        Err(TxnError::Closed)
    ));

    let store = Store::open(Box::new(disk.clone()), volatile()).unwrap();
    let value = store.get(b"d/a").unwrap();
    assert_eq!(
        (value.bytes, value.create_revision, value.mod_revision),
        (b("2"), created, updated)
    );
    assert_eq!(store.count(b""), (1, store.revision()));
    assert!(store.revision() > last);

    // Nothing from before the restart can be watched from; a fresh list can.
    let stale = store.watch(Bytes::new(), last).err().unwrap();
    assert_eq!(
        stale,
        WatchError::Compacted {
            compacted: store.revision(),
            current: store.revision()
        }
    );
    let mut watch = store.watch(Bytes::new(), store.revision()).unwrap();
    let next = store.commit(vec![put("v/0", "lease")]).await.unwrap();
    assert!(next > last);
    assert_eq!(watch.recv().await.unwrap().previous, None);

    // A restart without writes in between does not move the revision.
    store.shutdown().await;
    let store = Store::open(Box::new(disk.clone()), volatile()).unwrap();
    let idle = store.revision();
    assert!(idle > next);
    store.shutdown().await;
    let store = Store::open(Box::new(disk), volatile()).unwrap();
    assert_eq!(store.revision(), idle);
}

/// Keys under `v/node/` in memory only, all others under `v/` on disk and within `limit`.
fn partly_on_disk(limit: Limit) -> Config {
    let class = |prefix, limit, on_disk| Volatile {
        prefix: b(prefix),
        limit,
        on_disk,
    };
    Config {
        volatile: vec![
            class("v/node/", Limit::None, false),
            class("v/", limit, true),
        ],
        ..Config::default()
    }
}

#[tokio::test]
async fn a_crash_between_renewals_loses_none_of_a_class_on_disk() {
    let disk = Faulty::default();
    let config = || partly_on_disk(Limit::Group(100));
    let store = Store::open(Box::new(disk.clone()), config()).unwrap();
    let created = store
        .commit(vec![put("v/app/l", "held by a, 0")])
        .await
        .unwrap();
    store.commit(vec![put("v/app/gone", "x")]).await.unwrap();
    store.commit(vec![delete("v/app/gone")]).await.unwrap();
    store.commit(vec![put("v/node/n", "0")]).await.unwrap();
    let mut renewed = created;
    for i in 1..=5 {
        let before = disk.applies.load(Ordering::SeqCst);
        let renewal = Op::Put {
            revision_at: None,
            key: b("v/app/l"),
            value: b(&format!("held by a, {i}")),
            expect: Expect::ModRevision(renewed),
            ttl: None,
        };
        renewed = store.commit(vec![renewal]).await.unwrap();
        assert_eq!(disk.applies.load(Ordering::SeqCst), before + 1);
        store
            .commit(vec![put("v/node/n", &i.to_string())])
            .await
            .unwrap();
        assert_eq!(disk.applies.load(Ordering::SeqCst), before + 1);
    }
    let last = store.revision();

    // What the disk does not take is not acknowledged, and nobody sees it.
    disk.fail.store(true, Ordering::SeqCst);
    let refused = store.commit(vec![put("v/app/l", "held by b")]).await;
    assert!(matches!(refused, Err(TxnError::Backend(_))));
    assert_eq!(store.get(b"v/app/l").unwrap().bytes, b("held by a, 5"));
    disk.fail.store(false, Ordering::SeqCst);

    // The next store reads the disk as it is while the first was never shut down.
    let after = Store::open(Box::new(disk.clone()), config()).unwrap();
    assert!(after.revision() > last);
    let lease = after.get(b"v/app/l").unwrap();
    assert_eq!(
        (lease.bytes, lease.create_revision, lease.mod_revision),
        (b("held by a, 5"), created, renewed)
    );
    assert_eq!(after.get(b"v/node/n"), None);
    assert_eq!(after.get(b"v/app/gone"), None);

    // What was read counts towards the limit, and the holder goes on where it was.
    let full = after
        .commit(vec![put("v/app/m", &"x".repeat(90))])
        .await
        .unwrap_err();
    assert!(matches!(full, TxnError::GroupFull));
    let renewal = Op::Put {
        revision_at: None,
        key: b("v/app/l"),
        value: b("held by a, 6"),
        expect: Expect::ModRevision(renewed),
        ttl: None,
    };
    assert!(after.commit(vec![renewal]).await.unwrap() > last);
}

#[tokio::test]
async fn a_class_on_disk_gives_way_and_expires_after_a_restart_too() {
    let disk = Memory::new();
    let config = || partly_on_disk(Limit::Shared(60));
    let store = Store::open(Box::new(disk.clone()), config()).unwrap();
    // Each takes 25 bytes.
    let value = "x".repeat(20);
    for key in ["v/a/1", "v/a/2", "v/a/3"] {
        store.commit(vec![put(key, &value)]).await.unwrap();
    }
    store.shutdown().await;

    let store = Store::open(Box::new(disk.clone()), config()).unwrap();
    assert_eq!(store.get(b"v/a/1"), None);
    assert_eq!(store.count(b"v/a/").0, 2);
    let ttl = Duration::from_millis(50);
    store
        .commit(vec![put_ttl("v/a/3", "short", ttl)])
        .await
        .unwrap();
    store.shutdown().await;

    let store = Store::open(Box::new(disk), config()).unwrap();
    for _ in 0..200 {
        if store.get(b"v/a/3").is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(store.get(b"v/a/3"), None);
    assert!(store.get(b"v/a/2").is_some());
}

#[tokio::test]
async fn watch_ends_when_the_store_shuts_down() {
    let store = open(Config::default());
    let mut watch = store.watch(Bytes::new(), store.revision()).unwrap();
    store.commit(vec![put("a", "1")]).await.unwrap();
    store.shutdown().await;
    assert_eq!(watch.recv().await.unwrap().key, b("a"));
    assert_eq!(watch.recv().await.unwrap_err(), WatchClosed::StoreClosed);
    let mut late = store.watch(Bytes::new(), store.revision()).unwrap();
    assert_eq!(late.recv().await.unwrap_err(), WatchClosed::StoreClosed);
    assert_eq!(store.get(b"a").unwrap().bytes, b("1"));
}

#[tokio::test]
async fn backend_failure_is_an_error_and_leaves_no_trace() {
    let backend = Faulty::default();
    let store = Store::open(Box::new(backend.clone()), Config::default()).unwrap();
    let first = store.commit(vec![put("a", "1")]).await.unwrap();
    let mut watch = store.watch(Bytes::new(), first).unwrap();

    backend.fail.store(true, Ordering::SeqCst);
    let failed = store.commit(vec![put("a", "2"), put("b", "2")]).await;
    assert!(matches!(failed, Err(TxnError::Backend(_))));
    assert!(store.backend_failing());
    assert_eq!(store.revision(), first);
    assert_eq!(store.get(b"a").unwrap().bytes, b("1"));
    assert_eq!(store.get(b"b"), None);
    assert_eq!(watch.progress(), Some(first));

    backend.fail.store(false, Ordering::SeqCst);
    let second = store.commit(vec![put("a", "3")]).await.unwrap();
    assert_eq!(second, first + 1);
    assert!(!store.backend_failing());
    assert_eq!(watch.recv().await.unwrap().revision, second);
}

#[tokio::test]
async fn commits_queued_during_a_slow_commit_share_the_next_one() {
    let backend = Faulty::default();
    let config = Config {
        commit_queue: 64,
        ..Config::default()
    };
    let store = Store::open(Box::new(backend.clone()), config).unwrap();
    store.commit(vec![put("warm", "x")]).await.unwrap();
    let before = backend.applies.load(Ordering::SeqCst);

    let gate = backend.gate.lock().unwrap();
    let commits: Vec<_> = (0..40)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move { store.commit(vec![put(&format!("k/{i}"), "x")]).await })
        })
        .collect();
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    // The writer is stuck in the first commit; fill the queue until it overflows.
    let mut overloaded = false;
    for i in 0..200 {
        match store
            .clone()
            .commit(vec![put(&format!("o/{i}"), "x")])
            .now_or_pending()
            .await
        {
            Some(Err(TxnError::Overloaded)) => {
                overloaded = true;
                break;
            }
            Some(other) => panic!("unexpected {other:?}"),
            None => {}
        }
    }
    assert!(overloaded);
    drop(gate);

    for commit in commits {
        commit.await.unwrap().unwrap();
    }
    store.commit(vec![put("last", "x")]).await.unwrap();
    let applies = backend.applies.load(Ordering::SeqCst) - before;
    assert!(
        applies <= 5,
        "{applies} backend commits for over 100 transactions"
    );
}

/// Polls a future once.
trait NowOrPending: Future + Sized {
    async fn now_or_pending(self) -> Option<Self::Output> {
        let mut this = std::pin::pin!(self);
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(match this.as_mut().poll(cx) {
                std::task::Poll::Ready(output) => Some(output),
                std::task::Poll::Pending => None,
            })
        })
        .await
    }
}

impl<F: Future> NowOrPending for F {}

/// Envelope: one key-id byte, then the plaintext with every byte XORed with the key id
/// and the path length. Enough to tell sealed from plain and one key from another.
struct ToySealer {
    active: u8,
}

/// Opens nothing while the one that holds the key is away.
struct Remote(Arc<AtomicBool>);

impl Sealer for Remote {
    fn seal(&self, path: &[u8], plaintext: &Bytes) -> Result<Bytes, SealError> {
        ToySealer { active: 1 }.seal(path, plaintext)
    }

    fn open(&self, path: &[u8], envelope: &Bytes) -> Result<Bytes, SealError> {
        if self.0.load(Ordering::SeqCst) {
            return Err(SealError::away("no answer"));
        }
        ToySealer { active: 1 }.open(path, envelope)
    }

    fn needs_reseal(&self, _: &[u8], _: &[u8]) -> bool {
        false
    }
}

impl ToySealer {
    fn mask(id: u8, path: &[u8]) -> u8 {
        id ^ path.len() as u8
    }
}

impl Sealer for ToySealer {
    fn seal(&self, path: &[u8], plaintext: &Bytes) -> Result<Bytes, SealError> {
        let mask = Self::mask(self.active, path);
        Ok(std::iter::once(self.active)
            .chain(plaintext.iter().map(|b| b ^ mask))
            .collect())
    }

    fn open(&self, path: &[u8], envelope: &Bytes) -> Result<Bytes, SealError> {
        match envelope.split_first() {
            Some((id, body)) if *id <= self.active => {
                Ok(body.iter().map(|b| b ^ Self::mask(*id, path)).collect())
            }
            _ => Err(SealError::new("unknown key")),
        }
    }

    fn needs_reseal(&self, _: &[u8], envelope: &[u8]) -> bool {
        envelope.first() != Some(&self.active)
    }
}

fn sealed(active: u8) -> Config {
    Config {
        sealer: Some(Arc::new(ToySealer { active })),
        sealed_prefixes: vec![b("secrets/")],
        ..Config::default()
    }
}

fn stored(disk: &Memory, key: &str) -> Bytes {
    let mut found = None;
    disk.clone()
        .load(&mut |record| {
            if record.key == key.as_bytes() {
                found = Some(record.value);
            }
        })
        .unwrap();
    found.unwrap()
}

#[tokio::test]
async fn values_under_sealed_prefixes_reach_the_backend_sealed() {
    let disk = Memory::new();
    let store = Store::open(Box::new(disk.clone()), sealed(1)).unwrap();
    let revision = store
        .commit(vec![put("secrets/a", "hunter2"), put("plain/a", "hello")])
        .await
        .unwrap();
    assert_eq!(store.get(b"secrets/a").unwrap().bytes, b("hunter2"));
    let mut watch = store.watch(b("secrets/"), revision - 1).unwrap();
    assert_eq!(
        watch.recv().await.unwrap().current.as_ref().unwrap().bytes,
        b("hunter2")
    );
    store.shutdown().await;

    assert_eq!(stored(&disk, "plain/a"), b("hello"));
    let envelope = stored(&disk, "secrets/a");
    assert_eq!(envelope[0], 1);
    assert!(!envelope.windows(7).any(|w| w == b"hunter2"));

    let store = Store::open(Box::new(disk.clone()), sealed(1)).unwrap();
    let value = store.get(b"secrets/a").unwrap();
    assert_eq!((value.bytes, value.mod_revision), (b("hunter2"), revision));
    store.shutdown().await;

    // An envelope that cannot be opened fails the open and names the key.
    let Err(OpenError::Unseal { key, .. }) = Store::open(Box::new(disk), sealed(0)) else {
        panic!("expected an unseal error");
    };
    assert_eq!(key, b("secrets/a"));
}

#[tokio::test]
async fn stale_envelopes_are_resealed_on_write_and_on_request() {
    let disk = Memory::new();
    let store = Store::open(Box::new(disk.clone()), sealed(1)).unwrap();
    for key in ["secrets/a", "secrets/b", "secrets/c", "secrets/sub/d"] {
        store.commit(vec![put(key, "old")]).await.unwrap();
    }
    store.shutdown().await;

    let store = Store::open(Box::new(disk.clone()), sealed(2)).unwrap();
    let before = store.revision();
    let untouched = store.get(b"secrets/b").unwrap();
    let mut watch = store.watch(Bytes::new(), before).unwrap();

    // Any write seals with the active key.
    store.commit(vec![put("secrets/a", "new")]).await.unwrap();
    assert_eq!(stored(&disk, "secrets/a")[0], 2);
    assert_eq!(stored(&disk, "secrets/b")[0], 1);

    assert_eq!(store.reseal(b("secrets/sub/")).await.unwrap(), 1);
    assert_eq!(stored(&disk, "secrets/sub/d")[0], 2);
    assert_eq!(stored(&disk, "secrets/c")[0], 1);
    assert_eq!(store.reseal(Bytes::new()).await.unwrap(), 2);
    assert_eq!(stored(&disk, "secrets/b")[0], 2);
    assert_eq!(stored(&disk, "secrets/c")[0], 2);
    assert_eq!(store.reseal(Bytes::new()).await.unwrap(), 0);

    // Resealing is invisible: same value, same revisions, no events.
    assert_eq!(store.get(b"secrets/b").unwrap(), untouched);
    assert_eq!(store.revision(), before + 1);
    watch.recv().await.unwrap();
    assert_eq!(watch.progress(), Some(before + 1));
    store.shutdown().await;

    let store = Store::open(Box::new(disk), sealed(2)).unwrap();
    assert_eq!(store.get(b"secrets/b").unwrap(), untouched);
    assert_eq!(store.reseal(Bytes::new()).await.unwrap(), 0);
}

#[tokio::test]
async fn another_sealer_is_taken_only_if_it_opens_everything() {
    let disk = Memory::new();
    let store = Store::open(Box::new(disk.clone()), sealed(2)).unwrap();
    store
        .commit(vec![put("secrets/a", "one"), put("plain/a", "x")])
        .await
        .unwrap();
    let revision = store.revision();
    assert!(!store.is_stale(b"secrets/a"));

    let refused = store.use_sealer(Arc::new(ToySealer { active: 1 })).await;
    let message = refused.unwrap_err().to_string();
    assert!(message.contains("secrets/a"), "{message}");
    store.commit(vec![put("secrets/b", "two")]).await.unwrap();
    assert_eq!(stored(&disk, "secrets/b")[0], 2);

    let sealer = Arc::new(ToySealer { active: 3 });
    assert_eq!(store.use_sealer(sealer.clone()).await.unwrap(), 2);
    assert!(store.is_stale(b"secrets/a") && !store.is_stale(b"plain/a"));
    assert_eq!(store.revision(), revision + 1);
    store.commit(vec![put("secrets/a", "one")]).await.unwrap();
    assert_eq!(stored(&disk, "secrets/a")[0], 3);
    assert!(!store.is_stale(b"secrets/a"));
    assert_eq!(store.use_sealer(sealer).await.unwrap(), 1);
}

#[tokio::test]
async fn a_dump_keeps_what_is_stale_recognisable() {
    let disk = Memory::new();
    let store = Store::open(Box::new(disk.clone()), sealed(1)).unwrap();
    store.commit(vec![put("secrets/a", "old")]).await.unwrap();
    store
        .use_sealer(Arc::new(ToySealer { active: 2 }))
        .await
        .unwrap();
    store.commit(vec![put("secrets/b", "new")]).await.unwrap();
    let dump = store.dump().await.unwrap();

    let other = Store::open(Box::new(Memory::new()), sealed(2)).unwrap();
    other.install(dump, at(1)).await.unwrap();
    assert!(other.is_stale(b"secrets/a") && !other.is_stale(b"secrets/b"));
    assert_eq!(other.get(b"secrets/a").unwrap().bytes, b("old"));
}

#[tokio::test]
async fn what_needs_a_key_out_of_reach_changes_nothing_and_works_later() {
    let away = Arc::new(AtomicBool::new(true));
    let open = || {
        let config = Config {
            sealer: Some(Arc::new(Remote(away.clone()))),
            log: Some(Arc::new(|_, _: &LogBatch| {})),
            ..sealed(1)
        };
        Store::open(Box::new(Memory::new()), config).unwrap()
    };
    let batch = |revision, key: &str, value| LogBatch {
        changes: vec![Change {
            revision,
            key: b(key),
            value: Some(value),
            last: None,
            ttl: None,
        }],
    };
    let store = open();
    store
        .replay(batch(1, "plain/a", b("x")), at(1))
        .await
        .unwrap();
    let envelope = ToySealer { active: 1 }.seal(b"secrets/a", &b("x")).unwrap();
    let secret = batch(2, "secrets/a", envelope);
    for _ in 0..2 {
        let refused = store.replay(secret.clone(), at(2)).await.unwrap_err();
        assert!(matches!(refused, TxnError::KeyAway(_)), "{refused:?}");
        assert!(refused.to_string().contains("secrets/a"), "{refused}");
        assert_eq!(store.revision(), 1);
        assert!(store.get(b"secrets/a").is_none());
        assert!(!store.backend_failing());
    }
    away.store(false, Ordering::SeqCst);
    store.replay(secret, at(2)).await.unwrap();
    assert_eq!(store.get(b"secrets/a").unwrap().bytes, b("x"));

    let dump = store.dump().await.unwrap();
    away.store(true, Ordering::SeqCst);
    let late = open();
    let refused = late.install(dump.clone(), at(2)).await.unwrap_err();
    assert!(matches!(refused, TxnError::KeyAway(_)), "{refused:?}");
    assert!(late.get(b"plain/a").is_none());
    away.store(false, Ordering::SeqCst);
    late.install(dump, at(2)).await.unwrap();
    assert_eq!(late.get(b"secrets/a").unwrap().bytes, b("x"));
}

#[tokio::test]
async fn a_dump_the_sealer_opens_in_part_changes_nothing() {
    let source = Store::open(Box::new(Memory::new()), sealed(1)).unwrap();
    source.commit(vec![put("secrets/a", "one")]).await.unwrap();
    source
        .use_sealer(Arc::new(ToySealer { active: 2 }))
        .await
        .unwrap();
    source.commit(vec![put("secrets/b", "two")]).await.unwrap();
    let dump = source.dump().await.unwrap();

    let disk = Memory::new();
    let store = Store::open(Box::new(disk.clone()), sealed(1)).unwrap();
    store.commit(vec![put("secrets/own", "x")]).await.unwrap();
    let (revision, position) = (store.revision(), store.durable_position());
    let refused = store.install(dump, at(7)).await.unwrap_err();
    let TxnError::Image(reason) = refused else {
        panic!("{refused:?}");
    };
    assert!(reason.to_string().contains("secrets/b"), "{reason}");
    assert!(!store.backend_failing());
    assert_eq!(store.durable_position(), position);
    let holds_its_own = |store: &Store| {
        assert_eq!(store.get(b"secrets/own").unwrap().bytes, b("x"));
        assert!(store.get(b"secrets/a").is_none());
    };
    holds_its_own(&store);
    assert_eq!(store.revision(), revision);
    store.shutdown().await;
    holds_its_own(&Store::open(Box::new(disk), sealed(1)).unwrap());
}
