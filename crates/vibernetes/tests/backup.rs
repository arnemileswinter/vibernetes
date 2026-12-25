//! A backup taken from a running store, restored into an empty directory.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use v8s_apiserver::pki::retired::{self, Retired};
use v8s_apiserver::pki::write_private;
use v8s_store::{Config, Dump, Expect, Op, Range, Redb, Store};
use vibernetes::backup;
use vibernetes::declared;
use vibernetes::member::{self, Member, Mode, Settings};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("v8s-backup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        write_private(&dir.join("sealing.key"), &[7; 32]).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(dir: &Path) -> Store {
    let backend = Box::new(Redb::open(&dir.join("store.redb")).unwrap());
    Store::open(backend, Config::default()).unwrap()
}

/// Creates, rewrites and deletes, so that revisions differ from key to key.
async fn fill(store: &Store, objects: usize) {
    let key = |i: usize| Bytes::from(format!("/registry/things/{i:04}"));
    for i in 0..objects {
        let put = Op::Put {
            key: key(i),
            value: Bytes::from(format!("first {i}")),
            revision_at: None,
            expect: Expect::Absent,
            ttl: None,
        };
        store.commit(vec![put]).await.unwrap();
    }
    for i in (0..objects).step_by(3) {
        let put = Op::Put {
            key: key(i),
            value: Bytes::from(format!("second {i}")),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        store.commit(vec![put]).await.unwrap();
    }
    for i in (0..objects).step_by(7) {
        let delete = Op::Delete {
            key: key(i),
            last: None,
            revision_at: None,
            expect: Expect::Any,
        };
        store.commit(vec![delete]).await.unwrap();
    }
}

async fn save(dir: &Path, file: &Path) -> u64 {
    let (dir, file) = (dir.to_owned(), file.to_owned());
    tokio::task::spawn_blocking(move || backup::save(&dir, &file).unwrap())
        .await
        .unwrap()
}

fn same(restored: &Dump, original: &Dump) {
    assert_eq!(restored.entries.len(), original.entries.len());
    for (restored, original) in restored.entries.iter().zip(&original.entries) {
        assert_eq!(restored, original);
    }
    assert!(restored.revision >= original.revision);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_store_holds_every_key_at_its_revisions() {
    let (from, to, files) = (Dir::new("from"), Dir::new("to"), Dir::new("files"));
    let store = open(&from.0);
    fill(&store, 300).await;
    let serving = backup::serve(&from.0, store.clone(), None).unwrap();
    let file = files.0.join("state.snap");
    // A link someone left where a temporary file might be expected leads nowhere.
    let bait = files.0.join("bait");
    std::os::unix::fs::symlink(&bait, files.0.join("state.partial")).unwrap();
    let length = save(&from.0, &file).await;
    assert_eq!(length, std::fs::metadata(&file).unwrap().len());
    assert!(!bait.exists());
    let left: Vec<_> = std::fs::read_dir(&files.0).unwrap().flatten().collect();
    assert_eq!(
        left.len(),
        3,
        "only the key, the snapshot and the link remain"
    );
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&file).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    let original = store.dump().await.unwrap();
    assert_eq!(original.entries.len(), 300 - 300usize.div_ceil(7));
    let key = Bytes::from_static(b"/registry/things/0001");
    let before = store.get(&key).unwrap();
    // The server runs and writes on; the file holds the moment it was taken.
    fill_more(&store).await;
    serving.abort();
    store.shutdown().await;

    // The original is gone; the file is all there is.
    drop(from);
    let restored = open(&to.0);
    backup::restore(&to.0, &file, &restored).await.unwrap();
    restored.shutdown().await;
    let reopened = open(&to.0);
    same(&reopened.dump().await.unwrap(), &original);
    assert_eq!(reopened.get(&key).unwrap(), before);
    // It takes writes again, at revisions after the ones it was restored with.
    let put = Op::Put {
        key,
        value: Bytes::from_static(b"third"),
        revision_at: None,
        expect: Expect::ModRevision(before.mod_revision),
        ttl: None,
    };
    assert!(reopened.commit(vec![put]).await.unwrap() > original.revision);
    reopened.shutdown().await;

    // A file that is not what was written is refused before anything is installed.
    let bytes = std::fs::read(&file).unwrap();
    for damage in [bytes.len() / 2, bytes.len() - 1, 3] {
        let mut damaged = bytes.clone();
        damaged[damage] ^= 1;
        let bad = files.0.join("damaged.snap");
        std::fs::write(&bad, &damaged).unwrap();
        let empty = Dir::new("empty");
        let target = open(&empty.0);
        assert!(
            backup::restore(&empty.0, &bad, &target).await.is_err(),
            "{damage}"
        );
        assert!(target.dump().await.unwrap().entries.is_empty());
        target.shutdown().await;
    }
    let cut = files.0.join("cut.snap");
    std::fs::write(&cut, &bytes[..bytes.len() - 100]).unwrap();
    let empty = Dir::new("empty");
    let target = open(&empty.0);
    assert!(backup::restore(&empty.0, &cut, &target).await.is_err());
    // Whoever does not hold the cluster's sealing key cannot make a file that
    // is taken, and a file of another cluster is not taken either.
    write_private(&empty.0.join("sealing.key"), &[8; 32]).unwrap();
    assert!(backup::restore(&empty.0, &file, &target).await.is_err());
    assert!(target.dump().await.unwrap().entries.is_empty());
    target.shutdown().await;
}

async fn fill_more(store: &Store) {
    let put = Op::Put {
        key: Bytes::from_static(b"/registry/things/later"),
        value: Bytes::from_static(b"after the snapshot"),
        revision_at: None,
        expect: Expect::Absent,
        ttl: None,
    };
    store.commit(vec![put]).await.unwrap();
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

async fn start(settings: &Settings) -> Member {
    let now = SystemTime::now();
    let prepared = member::prepare(settings, now).await.unwrap();
    let backend = Box::new(Redb::open(&settings.dir.join("store.redb")).unwrap());
    let member = Member::start(prepared, settings, backend, Config::default(), now)
        .await
        .unwrap();
    member.settled().await;
    member
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_restored_from_a_backup_leads_a_new_cluster_with_the_old_state() {
    let (from, to, files) = (
        Dir::new("member-from"),
        Dir::new("member-to"),
        Dir::new("member-files"),
    );
    let first = settings(&from.0, Mode::Init);
    let member = start(&first).await;
    fill(&member.store, 100).await;
    let serving = backup::serve(&from.0, member.store.clone(), Some(member.node.clone())).unwrap();
    let file = files.0.join("state.snap");
    save(&from.0, &file).await;
    let original = member.store.dump().await.unwrap();
    serving.abort();
    member.shutdown().await;
    drop(from);

    let again = settings(&to.0, Mode::Init);
    let backend = Box::new(Redb::open(&to.0.join("store.redb")).unwrap());
    let mut input = backup::open(&to.0, &file).unwrap();
    member::restore(
        &again,
        &mut input,
        backend,
        Config::default(),
        SystemTime::now(),
    )
    .await
    .unwrap();
    // The new cluster's first server has a key of its own for the servers that join it.
    assert!(to.0.join("peer/server.key").exists());
    // A directory that is a member already is not overwritten.
    let backend = Box::new(v8s_store::Memory::new());
    let mut input = backup::open(&to.0, &file).unwrap();
    let twice = member::restore(
        &again,
        &mut input,
        backend,
        Config::default(),
        SystemTime::now(),
    );
    assert!(twice.await.is_err());

    let resumed = start(&settings(&to.0, Mode::Resume)).await;
    same(&resumed.store.dump().await.unwrap(), &original);
    for _ in 0..500 {
        if *resumed.leading.borrow() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    fill_more(&resumed.store).await;
    resumed.shutdown().await;
}

/// The names of what is stored that lets servers in.
fn admissions(store: &Store) -> Vec<Bytes> {
    let joins = Range {
        prefix: b"vibernetes/join/",
        ..Range::default()
    };
    let kept = store.range(joins).unwrap().items;
    kept.into_iter().map(|item| item.key).collect()
}

async fn new_token(dir: &Path) -> Result<String, String> {
    let dir = dir.to_owned();
    tokio::task::spawn_blocking(move || member::ask(&dir, "token"))
        .await
        .unwrap()
        .map_err(|error| error.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_join_token_of_a_snapshot_is_good_after_its_restore() {
    let (from, files) = (Dir::new("tokens-from"), Dir::new("tokens-files"));
    let member = start(&settings(&from.0, Mode::Init)).await;
    new_token(&from.0).await.unwrap();
    // One that was let in, and what an agent joins with.
    let admitted = Bytes::from_static(b"vibernetes/join/admitted/0000000000000001");
    let agents = Bytes::from_static(b"/core/secrets/kube-system/bootstrap-token-abcdef");
    for key in [&admitted, &agents] {
        let put = Op::Put {
            key: key.clone(),
            value: Bytes::from_static(b"99999999999 00"),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        member.store.commit(vec![put]).await.unwrap();
    }
    assert_eq!(admissions(&member.store).len(), 2);
    let serving = backup::serve(&from.0, member.store.clone(), Some(member.node.clone())).unwrap();
    let file = files.0.join("state.snap");
    save(&from.0, &file).await;
    serving.abort();
    member.shutdown().await;

    let replicated = Dir::new("tokens-replicated");
    let backend = Box::new(Redb::open(&replicated.0.join("store.redb")).unwrap());
    let mut input = backup::open(&replicated.0, &file).unwrap();
    member::restore(
        &settings(&replicated.0, Mode::Init),
        &mut input,
        backend,
        Config::default(),
        SystemTime::now(),
    )
    .await
    .unwrap();

    let restored = start(&settings(&replicated.0, Mode::Resume)).await;
    // It makes a token once those of the snapshot have ended.
    let mut made = new_token(&replicated.0).await;
    for _ in 0..500 {
        if made.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        made = new_token(&replicated.0).await;
    }
    made.unwrap();
    let kept = admissions(&restored.store);
    assert_eq!(kept.len(), 1, "besides the new one: {kept:?}");
    assert!(!kept.contains(&admitted));
    assert!(restored.store.get(&agents).is_some());
    restored.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_with_new_keys_leaves_nothing_for_the_old_key_to_open() {
    use v8s_apiserver::encryption::Rules;
    use v8s_apiserver::registry::Registry;
    use v8s_crypto::alg::Aead;
    use v8s_crypto::seal::{Keyring, SealingKey};

    fn sealing(keys: Keyring) -> Config {
        Registry::store_config(Config {
            sealer: Some(std::sync::Arc::new(Rules::builtin(keys.into()))),
            ..Config::default()
        })
    }
    fn key(file: &Path) -> Keyring {
        let secret = std::fs::read(file).unwrap();
        Keyring::new(SealingKey::new("1", Aead::XChaCha20Poly1305, &secret).unwrap())
    }
    fn at(file: &Path, keys: Keyring) -> Result<Store, v8s_store::OpenError> {
        Store::open(Box::new(Redb::open(file).unwrap()), sealing(keys))
    }

    let (from, to, files) = (
        Dir::new("rekey-from"),
        Dir::new("rekey-to"),
        Dir::new("rekey-files"),
    );
    let old_key = from.0.join("sealing.key");
    let store = at(&from.0.join("store.redb"), key(&old_key)).unwrap();
    for (name, value) in [("/core/secrets/a", "secret"), ("/plain/b", "open")] {
        let put = Op::Put {
            key: Bytes::from_static(name.as_bytes()),
            value: Bytes::from_static(value.as_bytes()),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        store.commit(vec![put]).await.unwrap();
    }
    // A token operators handed to the servers in a file, as they remember it.
    let handed_out = retired::of_secret(b"a token");
    let remembering = declared::remember(&store, || vec![handed_out.clone()]);
    let _ = tokio::time::timeout(Duration::from_secs(1), remembering).await;
    let original = store.dump().await.unwrap();
    let token = Bytes::from_static(b"/core/secrets/kube-system/bootstrap-token-abcdef");
    let put = Op::Put {
        key: token.clone(),
        value: Bytes::from_static(b"{}"),
        revision_at: None,
        expect: Expect::Any,
        ttl: None,
    };
    store.commit(vec![put]).await.unwrap();
    // What lets servers in: a token, and one that was let in.
    let admissions = ["token/00", "admitted/0000000000000001"]
        .map(|name| Bytes::from(format!("vibernetes/join/{name}")));
    for key in &admissions {
        let put = Op::Put {
            key: key.clone(),
            value: Bytes::from_static(b"99999999999 00"),
            revision_at: None,
            expect: Expect::Any,
            ttl: None,
        };
        store.commit(vec![put]).await.unwrap();
    }
    let serving = backup::serve(&from.0, store.clone(), None).unwrap();
    let file = files.0.join("state.snap");
    save(&from.0, &file).await;
    serving.abort();
    store.shutdown().await;

    // The new directory holds no key; a key the file was not written with opens nothing.
    std::fs::remove_file(to.0.join("sealing.key")).unwrap();
    let wrong = files.0.join("wrong.key");
    std::fs::write(&wrong, [9; 32]).unwrap();
    let config = |keys| Ok::<_, Box<dyn std::error::Error + Send + Sync>>(sealing(keys));
    let refused = backup::restore_with_new_keys(&file, &wrong, &to.0, &config, false).await;
    assert!(refused.is_err());
    assert!(!to.0.join("sealing.key").exists());

    let count = backup::restore_with_new_keys(&file, &old_key, &to.0, &config, false)
        .await
        .unwrap();
    assert_eq!(count, 1);
    let refused = Retired::read(&to.0.join("pki")).unwrap();
    assert!(refused.check(&handed_out, Path::new("token")).is_err());
    let new_key = to.0.join("sealing.key");
    assert_ne!(std::fs::read(&new_key).unwrap(), [7; 32]);
    let rekeyed = to.0.join(backup::REKEYING).join(backup::REKEYED_STORE);
    let restored = at(&rekeyed, key(&new_key)).unwrap();
    // A token a node or a server could join with does not come along.
    for key in [&token, &admissions[0], &admissions[1]] {
        assert!(restored.get(key).is_none(), "{key:?}");
    }
    // What is sealed reads differently under the new key; the keys and revisions stay.
    let dump = restored.dump().await.unwrap();
    assert_eq!(dump.entries.len(), original.entries.len());
    for (restored, original) in dump.entries.iter().zip(&original.entries) {
        assert_eq!(
            (
                &restored.key,
                restored.create_revision,
                restored.mod_revision
            ),
            (
                &original.key,
                original.create_revision,
                original.mod_revision
            )
        );
    }
    assert_eq!(restored.get(b"/core/secrets/a").unwrap().bytes, "secret");
    assert_eq!(restored.get(b"/plain/b").unwrap().bytes, "open");
    restored.shutdown().await;
    assert!(at(&rekeyed, key(&old_key)).is_err(), "the old key opens it");
}
