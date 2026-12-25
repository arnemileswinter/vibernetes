//! Lets the store seal values with the crypto keyring.

use bytes::Bytes;
use v8s_crypto::seal::Keyring;
use v8s_store::{SealError, Sealer};

pub struct KeyringSealer(pub Keyring);

impl Sealer for KeyringSealer {
    fn seal(&self, path: &[u8], plaintext: &Bytes) -> Result<Bytes, SealError> {
        let sealed = self.0.seal(path, plaintext).map_err(SealError::new)?;
        Ok(sealed.into())
    }

    fn open(&self, path: &[u8], envelope: &Bytes) -> Result<Bytes, SealError> {
        let opened = self.0.open(path, envelope).map_err(SealError::new)?;
        Ok(opened.into())
    }

    fn needs_reseal(&self, _: &[u8], envelope: &[u8]) -> bool {
        self.0.needs_reseal(envelope)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use v8s_crypto::alg::Aead;
    use v8s_crypto::seal::SealingKey;
    use v8s_store::{Backend, Batch, Config, Expect, Memory, Op, OpenError, Record, Store};

    use super::*;

    fn config(active: (&str, u8), retired: Option<(&str, u8)>) -> Config {
        let key = |(id, fill): (&str, u8)| {
            SealingKey::new(id, Aead::XChaCha20Poly1305, &[fill; 32]).unwrap()
        };
        let mut ring = Keyring::new(key(active));
        if let Some(retired) = retired {
            ring = ring.with_retired(key(retired)).unwrap();
        }
        Config {
            sealer: Some(Arc::new(KeyringSealer(ring))),
            sealed_prefixes: vec![Bytes::from("secrets/")],
            ..Config::default()
        }
    }

    fn records(disk: &Memory) -> Vec<Record> {
        let mut records = Vec::new();
        disk.clone()
            .load(&mut |record| records.push(record))
            .unwrap();
        records
    }

    #[tokio::test]
    async fn secrets_are_sealed_at_rest_rotated_lazily_and_tampering_fails_the_open() {
        let disk = Memory::new();
        let store = Store::open(Box::new(disk.clone()), config(("k1", 1), None)).unwrap();
        for name in ["a", "b"] {
            let op = Op::Put {
                revision_at: None,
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

        let rotated = config(("k2", 2), Some(("k1", 1)));
        let store = Store::open(Box::new(disk.clone()), rotated).unwrap();
        assert_eq!(store.get(b"secrets/a").unwrap().bytes, "hunter2");
        assert_eq!(store.reseal(Bytes::from("secrets/")).await.unwrap(), 2);
        store.shutdown().await;

        // After resealing the old key is no longer needed.
        let store = Store::open(Box::new(disk.clone()), config(("k2", 2), None)).unwrap();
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
            Store::open(Box::new(disk), config(("k2", 2), None))
        else {
            panic!("expected the open to fail");
        };
        assert_eq!(key, "secrets/b");
    }
}
