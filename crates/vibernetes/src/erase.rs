//! Takes everything under a prefix out of the store, however much somebody put there.

use v8s_store::{Expect, Op, Range, Store};

type Error = Box<dyn std::error::Error + Send + Sync>;

/// The keys of one transaction, in bytes: well below what the store and its log take.
const BATCH: usize = 1 << 20;

/// Deletes the keys under `prefix`: those that are there now, and none that is added while
/// this runs.
pub(crate) async fn erase(store: &Store, prefix: &[u8]) -> Result<(), Error> {
    let kept = store
        .range(Range {
            prefix,
            ..Range::default()
        })
        .map_err(|error| error.to_string())?;
    let (mut ops, mut size) = (Vec::new(), 0);
    for item in kept.items {
        if !ops.is_empty() && size + item.key.len() > BATCH {
            store.commit(std::mem::take(&mut ops)).await?;
            size = 0;
        }
        size += item.key.len();
        ops.push(Op::Delete {
            key: item.key,
            last: None,
            revision_at: None,
            expect: Expect::Any,
        });
    }
    if !ops.is_empty() {
        store.commit(ops).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use v8s_store::{Config, Memory};

    use super::*;

    #[tokio::test]
    async fn more_than_one_transaction_holds_is_erased_and_nothing_else() {
        let store = Store::open(Box::new(Memory::new()), Config::default()).unwrap();
        let put = |key: String| Op::Put {
            key: key.into(),
            value: Bytes::from_static(b"1"),
            revision_at: None,
            expect: Expect::Absent,
            ttl: None,
        };
        let long = "x".repeat(700 << 10);
        for i in 0..8 {
            store
                .commit(vec![put(format!("a/{i}{long}"))])
                .await
                .unwrap();
        }
        store.commit(vec![put("b/1".to_owned())]).await.unwrap();
        erase(&store, b"a/").await.unwrap();
        let left = store.range(Range::default()).unwrap().items;
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].key, "b/1");
        store.shutdown().await;
    }
}
