#![allow(clippy::unwrap_used, reason = "test helpers")]

//! The keyring as the store's sealer.

use std::sync::Arc;

use bytes::Bytes;
use krusty_crypto::alg::Aead;
use krusty_crypto::seal::{Keyring, SealingKey};
use krusty_store::{Backend, Batch, Config, Expect, Memory, Op, OpenError, Store};

fn config(ring: Keyring) -> Config {
    Config {
        sealer: Some(Arc::new(ring)),
        sealed_prefixes: vec![Bytes::from("secrets/")],
        ..Config::default()
    }
}

fn key(id: &str, fill: u8) -> SealingKey {
    SealingKey::new(id, Aead::XChaCha20Poly1305, &[fill; 32]).unwrap()
}

fn records(disk: &Memory) -> Vec<krusty_store::Record> {
    let mut records = Vec::new();
    disk.clone()
        .load(&mut |record| records.push(record))
        .unwrap();
    records
}

#[tokio::test]
async fn secrets_are_sealed_at_rest_rotated_lazily_and_tampering_fails_the_open() {
    let disk = Memory::new();
    let store = Store::open(Box::new(disk.clone()), config(Keyring::new(key("k1", 1)))).unwrap();
    for name in ["a", "b"] {
        let op = Op::Put {
            key: Bytes::from(format!("secrets/{name}")),
            value: Bytes::from("hunter2"),
            expect: Expect::Absent,
            ttl: None,
        };
        store.commit(vec![op]).await.unwrap();
    }
    store.shutdown().await;
    let sealed = records(&disk);
    assert!(
        sealed
            .iter()
            .all(|r| !r.value.windows(7).any(|w| w == b"hunter2"))
    );

    let rotated = || {
        Keyring::new(key("k2", 2))
            .with_retired(key("k1", 1))
            .unwrap()
    };
    let store = Store::open(Box::new(disk.clone()), config(rotated())).unwrap();
    assert_eq!(store.get(b"secrets/a").unwrap().bytes, "hunter2");
    assert_eq!(store.reseal(Bytes::from("secrets/")).await.unwrap(), 2);
    store.shutdown().await;

    // After resealing the old key is no longer needed.
    let store = Store::open(Box::new(disk.clone()), config(Keyring::new(key("k2", 2)))).unwrap();
    assert_eq!(store.get(b"secrets/b").unwrap().bytes, "hunter2");
    store.shutdown().await;

    // An envelope moved to another key path does not open.
    let mut moved = records(&disk).remove(0);
    moved.key = Bytes::from("secrets/b");
    disk.clone()
        .apply(&Batch {
            puts: vec![moved],
            ..Batch::default()
        })
        .unwrap();
    let Err(OpenError::Unseal { key, .. }) =
        Store::open(Box::new(disk), config(Keyring::new(key("k2", 2))))
    else {
        panic!("expected the open to fail");
    };
    assert_eq!(key, "secrets/b");
}
