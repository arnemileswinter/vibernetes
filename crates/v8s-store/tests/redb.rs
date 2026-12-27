#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::path::{Path, PathBuf};

use bytes::Bytes;
use v8s_store::{Backend, Batch, Config, Expect, Limit, Op, Range, Record, Redb, Store, Volatile};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("v8s-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path) -> Box<dyn Backend> {
    Box::new(Redb::open(&dir.join("state.redb")).unwrap())
}

fn record(key: &str, value: &[u8], create: u64, modified: u64) -> Record {
    Record {
        key: Bytes::copy_from_slice(key.as_bytes()),
        value: Bytes::copy_from_slice(value),
        create_revision: create,
        mod_revision: modified,
        ttl: None,
    }
}

fn load(backend: &mut dyn Backend) -> (Vec<Record>, u64) {
    let mut records = Vec::new();
    let ceiling = backend.load(&mut |record| records.push(record)).unwrap();
    records.sort_by(|a, b| a.key.cmp(&b.key));
    (records, ceiling)
}

#[test]
fn batches_persist_across_reopen() {
    let dir = TempDir::new("persist");
    let mut backend = open(&dir.0);
    assert_eq!(load(&mut *backend), (Vec::new(), 0));

    let big = vec![0xA5; 20_000];
    let first = Batch {
        puts: vec![
            record("a", b"1", 2, 2),
            record("b", &big, 3, 3),
            record("c", b"", 4, 4),
        ],
        deletes: vec![Bytes::from("missing")],
        ceiling: Some(5000),
        ..Batch::default()
    };
    backend.apply(&first).unwrap();
    let second = Batch {
        puts: vec![record("a", b"2", 2, u64::MAX - 1)],
        deletes: vec![Bytes::from("c")],
        ..Batch::default()
    };
    backend.apply(&second).unwrap();
    drop(backend);

    let mut backend = open(&dir.0);
    let want = vec![record("a", b"2", 2, u64::MAX - 1), record("b", &big, 3, 3)];
    assert_eq!(load(&mut *backend), (want, 5000));
    backend
        .apply(&Batch {
            ceiling: Some(9000),
            ..Batch::default()
        })
        .unwrap();
    assert_eq!(load(&mut *backend).1, 9000);
}

#[tokio::test]
async fn store_recovers_durable_state_from_disk() {
    let dir = TempDir::new("store");
    let config = || Config {
        volatile: vec![Volatile {
            prefix: Bytes::from("leases/"),
            limit: Limit::None,
            on_disk: false,
        }],
        ..Config::default()
    };
    let put = |key: String, value: &str| Op::Put {
        revision_at: None,
        key: Bytes::from(key),
        value: Bytes::copy_from_slice(value.as_bytes()),
        expect: Expect::Any,
        ttl: None,
    };

    let store = Store::open(open(&dir.0), config()).unwrap();
    let mut last = 0;
    for i in 0..200 {
        let value = "v".repeat(i * 50);
        last = store
            .commit(vec![put(format!("pods/{i:03}"), &value)])
            .await
            .unwrap();
        store
            .commit(vec![put(format!("leases/{}", i % 5), "renew")])
            .await
            .unwrap();
    }
    for i in (0..200).step_by(2) {
        let key = Bytes::from(format!("pods/{i:03}"));
        store
            .commit(vec![Op::Delete {
                revision_at: None,
                last: None,
                key,
                expect: Expect::Any,
            }])
            .await
            .unwrap();
    }
    let before = store
        .range(Range {
            prefix: b"pods/",
            ..Range::default()
        })
        .unwrap();
    store.shutdown().await;

    let store = Store::open(open(&dir.0), config()).unwrap();
    let after = store
        .range(Range {
            prefix: b"",
            ..Range::default()
        })
        .unwrap();
    assert_eq!(after.items, before.items);
    assert_eq!(after.items.len(), 100);
    assert!(after.revision > before.revision);
    assert!(store.get(b"pods/199").unwrap().mod_revision <= last);
    store.shutdown().await;
}
