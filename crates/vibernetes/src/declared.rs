//! The credentials operators hand to servers in files: standing join tokens and the
//! server authority. The state keeps a digest of each that was ever used, and nothing
//! else of it, so that a control plane that is set up anew from a snapshot, after one of
//! its servers was stolen, knows which ones never to take again.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use tracing::warn;
use v8s_crypto::cert::CaPin;
use v8s_store::{Expect, Op, Range, Store};

type Error = Box<dyn std::error::Error + Send + Sync>;

const SEEN: &str = "vibernetes/declared/";
/// How many of them a new control plane is told of: more than any that is not under attack
/// ever has, and few enough for the answer a server that joins gets with them.
const MAX_REMEMBERED: usize = 4096;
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

/// What [`remember`] ever kept in `store`. Whoever had one of the servers may have added
/// to it: anything that is no digest is left out, and so is what is more than
/// [`MAX_REMEMBERED`], the newest first.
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
    let mut entries: Vec<_> = kept
        .items
        .iter()
        .filter_map(|item| {
            let entry = item.key.strip_prefix(SEEN.as_bytes())?;
            let entry = std::str::from_utf8(entry).ok()?;
            entry.parse::<CaPin>().ok()?;
            Some((item.value.create_revision, entry.to_owned()))
        })
        .collect();
    if entries.len() > MAX_REMEMBERED {
        warn!(
            recorded = entries.len(),
            kept = MAX_REMEMBERED,
            "the state names more credentials than a cluster has: those recorded last are left \
             out, so do not hand any token or authority to the new servers that was in use before"
        );
        entries.sort_unstable();
        entries.truncate(MAX_REMEMBERED);
    }
    Ok(entries.into_iter().map(|(_, entry)| entry).collect())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use v8s_apiserver::pki::retired::of_secret;
    use v8s_store::{Config, Memory};

    use super::*;

    #[tokio::test]
    async fn every_credential_that_was_ever_in_use_is_remembered_once() {
        let store = Store::open(Box::new(Memory::new()), Config::default()).unwrap();
        let mut known = [of_secret(b"a"), of_secret(b"b")];
        known.sort();
        let [a, b] = &known;
        for in_use in [vec![a], vec![b, a], vec![]] {
            let asked = Mutex::new(0);
            let remembering = remember(&store, || {
                *asked.lock().unwrap() += 1;
                in_use.iter().map(|&entry| entry.clone()).collect()
            });
            let _ = tokio::time::timeout(Duration::from_millis(500), remembering).await;
            assert_eq!(*asked.lock().unwrap(), 1);
        }
        assert_eq!(remembered(&store).unwrap(), known);
        let revision = store.revision();
        let again = remember(&store, || vec![b.clone()]);
        let _ = tokio::time::timeout(Duration::from_millis(100), again).await;
        assert_eq!(store.revision(), revision);
        store.shutdown().await;
    }

    #[tokio::test]
    async fn what_was_added_to_flood_the_list_is_left_out() {
        let store = Store::open(Box::new(Memory::new()), Config::default()).unwrap();
        let put = |entry: String| Op::Put {
            key: format!("{SEEN}{entry}").into(),
            value: Bytes::from_static(b"seen"),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        let real = of_secret(b"real");
        store.commit(vec![put(real.clone())]).await.unwrap();
        for junk in ["", "sha384:00", "no digest\n", &"x".repeat(1 << 20)] {
            store.commit(vec![put(junk.to_owned())]).await.unwrap();
        }
        assert_eq!(remembered(&store).unwrap(), std::slice::from_ref(&real));

        let flood = (0..=MAX_REMEMBERED).map(|n| put(of_secret(&n.to_le_bytes())));
        store.commit(flood.collect()).await.unwrap();
        let kept = remembered(&store).unwrap();
        assert_eq!(kept.len(), MAX_REMEMBERED);
        assert!(kept.contains(&real));
        store.shutdown().await;
    }
}
