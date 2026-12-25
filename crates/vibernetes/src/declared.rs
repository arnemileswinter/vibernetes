//! The credentials operators hand to servers in files: standing join tokens and the
//! server authority. The state keeps a digest of each that was ever used, and nothing
//! else of it, so that a control plane that is set up anew from a snapshot, after one of
//! its servers was stolen, knows which ones never to take again.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use tracing::warn;
use v8s_store::{Expect, Op, Range, Store};

type Error = Box<dyn std::error::Error + Send + Sync>;

const SEEN: &str = "vibernetes/declared/";
/// How soon a file that was exchanged is noticed.
const CHECK: Duration = Duration::from_secs(10);

/// Keeps in `store` what `in_use` returns, each as [`v8s_apiserver::pki::retired`] writes
/// it, for good.
pub async fn remember(store: &Store, in_use: impl Fn() -> Vec<String>) -> Infallible {
    let mut kept = BTreeSet::new();
    loop {
        let new: Vec<String> = in_use()
            .into_iter()
            .filter(|entry| !kept.contains(entry))
            .collect();
        let ops: Vec<Op> = new
            .iter()
            .map(|entry| Bytes::from(format!("{SEEN}{entry}")))
            .filter(|key| store.get(key).is_none())
            .map(|key| Op::Put {
                key,
                value: Bytes::from_static(b"seen"),
                revision_at: None,
                expect: Expect::Any,
                ttl: None,
            })
            .collect();
        let written = if ops.is_empty() {
            Ok(())
        } else {
            store.commit(ops).await.map(|_| ())
        };
        match written {
            Ok(()) => kept.extend(new),
            Err(error) => {
                warn!(%error, "the credentials in use are not recorded yet; trying again");
            }
        }
        tokio::time::sleep(CHECK).await;
    }
}

/// Everything [`remember`] ever kept in `store`.
///
/// # Errors
/// When the store cannot be read.
pub fn remembered(store: &Store) -> Result<Vec<String>, Error> {
    let kept = store
        .range(Range {
            prefix: SEEN.as_bytes(),
            after: None,
            revision: None,
            limit: 0,
        })
        .map_err(|error| error.to_string())?;
    let entries = kept.items.iter().filter_map(|item| {
        let entry = item.key.strip_prefix(SEEN.as_bytes())?;
        String::from_utf8(entry.to_vec()).ok()
    });
    Ok(entries.collect())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use v8s_store::{Config, Memory};

    use super::*;

    #[tokio::test]
    async fn every_credential_that_was_ever_in_use_is_remembered_once() {
        let store = Store::open(Box::new(Memory::new()), Config::default()).unwrap();
        for in_use in [vec!["a"], vec!["b", "a"], vec![]] {
            let asked = Mutex::new(0);
            let remembering = remember(&store, || {
                *asked.lock().unwrap() += 1;
                in_use.iter().map(|&entry| entry.to_owned()).collect()
            });
            let _ = tokio::time::timeout(Duration::from_millis(500), remembering).await;
            assert_eq!(*asked.lock().unwrap(), 1);
        }
        assert_eq!(remembered(&store).unwrap(), ["a", "b"]);
        let revision = store.revision();
        let again = remember(&store, || vec!["b".to_owned()]);
        let _ = tokio::time::timeout(Duration::from_millis(100), again).await;
        assert_eq!(store.revision(), revision);
        store.shutdown().await;
    }
}
