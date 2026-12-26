//! Servers that form a control plane as `vibernetes server` makes them.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use v8s_apiserver::pki::write_private;
use v8s_consensus::LogStore;
use v8s_consensus::core::RecoverError;
use v8s_store::{Config, Expect, Op, Redb, Store, TxnError};
use vibernetes::member::{self, Member, Mode, Settings};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("v8s-member-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_address() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn settings(dir: &Path, mode: Mode) -> Settings {
    let address = free_address();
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
    Member::start(
        prepared,
        settings,
        Box::new(Redb::open(&settings.dir.join("store.redb")).unwrap()),
        Config::default(),
        now,
    )
    .await
    .unwrap()
}

/// Starts a member where one of this process just shut down, whose port
/// is free a moment later.
async fn start_again(settings: &Settings) -> Member {
    let mut last = String::new();
    for _ in 0..100 {
        let now = SystemTime::now();
        let backend = match Redb::open(&settings.dir.join("store.redb")) {
            Ok(backend) => Box::new(backend),
            Err(error) => {
                last = error.to_string();
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let prepared = member::prepare(settings, now).await.unwrap();
        match Member::start(prepared, settings, backend, Config::default(), now).await {
            Ok(member) => return member,
            Err(error) => {
                last = error.to_string();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    panic!("a member that shut down cannot start again: {last}");
}

/// What the servers keep of join tokens.
fn tokens() -> v8s_store::Range<'static> {
    v8s_store::Range {
        prefix: b"vibernetes/join/token/",
        after: None,
        revision: None,
        limit: 0,
    }
}

fn put(key: &'static str, value: &'static str) -> Vec<Op> {
    vec![Op::Put {
        key: Bytes::from_static(key.as_bytes()),
        value: Bytes::from_static(value.as_bytes()),
        revision_at: None,
        expect: Expect::Absent,
        ttl: None,
    }]
}

async fn holds(store: &Store, key: &str, value: &str) {
    for _ in 0..2000 {
        if store.get(key.as_bytes()).is_some_and(|v| v.bytes == value) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("{key} never became {value}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_with_the_token_joins_and_writes_through_the_leader() {
    let (one, two, three) = (Dir::new("one"), Dir::new("two"), Dir::new("three"));
    // What the server keeps next to its store before it becomes a member.
    std::fs::create_dir_all(one.0.join("pki")).unwrap();
    std::fs::write(one.0.join("pki/ca.crt"), b"the cluster's authority").unwrap();
    write_private(&one.0.join("sealing.key"), &[7; 32]).unwrap();

    let first = settings(&one.0, Mode::Init);
    let leader = start(&first).await;
    leader.settled().await;
    let written = leader.store.commit(put("/a", "1")).await.unwrap();
    let seed = first.advertise.to_string();

    // The server makes a token when asked, and keeps none of it but a digest.
    let asked = one.0.clone();
    let token = tokio::task::spawn_blocking(move || member::ask(&asked, "token"))
        .await
        .unwrap()
        .unwrap();
    let secret = token.split('.').nth(1).unwrap();
    assert_eq!(secret.len(), 64);
    assert!(!one.0.join("join-token").exists());
    let kept = leader.store.range(tokens()).unwrap().items;
    assert_eq!(kept.len(), 1);
    for part in [&kept[0].key, &kept[0].value.bytes] {
        assert!(!String::from_utf8_lossy(part).contains(secret));
    }
    let genuine = one.0.join("handed-over");
    write_private(&genuine, token.as_bytes()).unwrap();

    // Without the secret of the token nobody is let in, and nothing is handed out.
    let (prefix, rest) = token.split_at(5);
    let flipped = if rest.starts_with('0') { "1" } else { "0" };
    let forged = three.0.join("forged");
    let guess = format!("{prefix}{flipped}{}", &rest[1..]);
    write_private(&forged, guess.as_bytes()).unwrap();
    let stranger = settings(
        &three.0,
        Mode::Join {
            seed: seed.clone(),
            token: forged,
            authority: None,
        },
    );
    assert!(member::prepare(&stranger, SystemTime::now()).await.is_err());
    assert!(!three.0.join("sealing.key").exists());

    let second = settings(
        &two.0,
        Mode::Join {
            seed,
            token: genuine,
            authority: None,
        },
    );
    let follower = start(&second).await;
    follower.settled().await;
    assert_eq!(std::fs::read(two.0.join("sealing.key")).unwrap(), [7; 32]);
    assert_eq!(
        std::fs::read(two.0.join("pki/ca.crt")).unwrap(),
        b"the cluster's authority"
    );
    holds(&follower.store, "/a", "1").await;
    // Each server has a key of its own that no other was sent, and the
    // configuration pins it.
    let keys = [&one, &two].map(|dir| std::fs::read(dir.0.join("peer/server.key")).unwrap());
    assert_ne!(keys[0], keys[1]);
    let members = leader.node.status().await.unwrap().membership.members;
    let pins: Vec<_> = members.values().map(|member| member.key).collect();
    assert_eq!(pins.len(), 2);
    assert_ne!(pins[0], pins[1]);
    // The token is spent: whoever comes with it again is not let in.
    assert!(leader.store.range(tokens()).unwrap().items.is_empty());
    let again = three.0.join("again");
    write_private(&again, token.as_bytes()).unwrap();
    let late = settings(
        &three.0,
        Mode::Join {
            seed: first.advertise.to_string(),
            token: again,
            authority: None,
        },
    );
    assert!(member::prepare(&late, SystemTime::now()).await.is_err());
    assert!(!three.0.join("sealing.key").exists());

    // The follower takes a write, the leader commits it, and the follower
    // answers once it holds it itself.
    assert!(!*follower.leading.borrow());
    let latest = leader.store.revision();
    assert!(latest > written);
    let revision = follower.store.commit(put("/b", "2")).await.unwrap();
    assert_eq!(revision, latest + 1);
    assert_eq!(follower.store.get(b"/b").unwrap().bytes, "2");
    holds(&leader.store, "/b", "2").await;
    // The leader's verdict on a transaction reaches the follower's caller unchanged.
    let conflict = follower.store.commit(put("/b", "3")).await;
    assert!(matches!(conflict, Err(TxnError::Conflict { op: 0, .. })));

    // A server that was let in votes once it has caught up.
    loop {
        let status = follower.node.status().await.unwrap();
        if status.membership.members[&status.id].voter {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // While it runs, no server is made the only one of a control plane of its own.
    let refused = member::reset(&two.0, true).unwrap_err().to_string();
    assert!(refused.contains("stop it first"), "{refused}");
    let asked = two.0.clone();
    let made = tokio::task::spawn_blocking(move || member::ask(&asked, "token"));
    made.await.unwrap().unwrap();
    assert_eq!(follower.store.range(tokens()).unwrap().items.len(), 1);
    follower.shutdown().await;
    leader.shutdown().await;

    // The leader is gone for good. Unconfirmed, the reset says what it would do.
    // The log is let go of a moment after the member has shut down.
    let mut said = member::reset(&two.0, false);
    for _ in 0..100 {
        if said.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        said = member::reset(&two.0, false);
    }
    let said = said.unwrap();
    assert!(said.contains(&first.advertise.to_string()), "{said}");
    assert!(said.contains("Nothing was changed"), "{said}");
    let resumed = Settings {
        dir: two.0.clone(),
        listen: second.listen,
        advertise: second.advertise,
        mode: Mode::Resume,
        standing_token: None,
    };
    let cluster = |text: &str, before: &str| {
        let at = text.find(before).unwrap() + before.len();
        text[at..at + 16].to_owned()
    };
    let done = member::reset(&two.0, true).unwrap();
    assert_ne!(cluster(&done, "new cluster "), cluster(&said, "\ncluster "));
    let alone = start_again(&resumed).await;
    alone.settled().await;
    let status = alone.node.status().await.unwrap();
    assert_eq!(status.membership.members.len(), 1);
    holds(&alone.store, "/b", "2").await;
    alone.store.commit(put("/c", "3")).await.unwrap();
    // Whoever has a server that is gone may have made tokens on it: none is good any more.
    for _ in 0..200 {
        if !two.0.join("peer/reset").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!two.0.join("peer/reset").exists());
    assert!(alone.store.range(tokens()).unwrap().items.is_empty());
    // The server that was the leader comes back with all it holds, and is nobody.
    let back = Settings {
        dir: one.0.clone(),
        listen: first.listen,
        advertise: first.advertise,
        mode: Mode::Resume,
        standing_token: None,
    };
    let old = start_again(&back).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(*alone.leading.borrow());
    assert_eq!(
        alone.node.status().await.unwrap().membership.members.len(),
        1
    );
    assert!(old.store.get(b"/c").is_none());
    old.shutdown().await;
    alone.shutdown().await;
}

async fn votes(member: &Member) {
    for _ in 0..600 {
        let status = member.node.status().await.unwrap();
        let own = status.membership.members.get(&status.id);
        if own.is_some_and(|own| own.voter) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never became a voting member");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn servers_declared_with_one_standing_token_let_each_other_in() {
    let (one, two, three) = (
        Dir::new("standing-one"),
        Dir::new("standing-two"),
        Dir::new("standing-three"),
    );
    std::fs::create_dir_all(one.0.join("pki")).unwrap();
    std::fs::write(one.0.join("pki/ca.crt"), b"the cluster's authority").unwrap();
    write_private(&one.0.join("sealing.key"), &[7; 32]).unwrap();
    let held = Dir::new("standing-token");
    let token = held.0.join("token");
    let put_token = |text: &str| {
        write_private(&token, text.as_bytes()).unwrap();
    };

    // Without the token it is told to have, a server founds nothing.
    let mut first = settings(&one.0, Mode::Init);
    first.standing_token = Some(token.clone());
    for text in [None, Some(""), Some("v8s-standing.00")] {
        if let Some(text) = text {
            put_token(text);
        }
        let refused = member::prepare(&first, SystemTime::now()).await;
        let refused = refused.err().unwrap().to_string();
        assert!(refused.starts_with("--join-token-file: "), "{refused}");
        assert!(!one.0.join("peer").exists());
    }

    put_token(&member::standing::generate().unwrap());
    let founder = start(&first).await;
    founder.settled().await;
    let join = |dir: &Dir, seed: &Settings, token: &Path| {
        let mode = Mode::Join {
            seed: seed.advertise.to_string(),
            token: token.to_owned(),
            authority: None,
        };
        Settings {
            standing_token: Some(token.to_owned()),
            ..settings(&dir.0, mode)
        }
    };

    let other = held.0.join("other");
    let foreign = member::standing::generate().unwrap();
    write_private(&other, foreign.as_bytes()).unwrap();
    let stranger = join(&three, &first, &other);
    assert!(member::prepare(&stranger, SystemTime::now()).await.is_err());
    assert!(!three.0.join("sealing.key").exists());

    // The token lets in more than one server, and through any that has it.
    let second = join(&two, &first, &token);
    let joined = start(&second).await;
    votes(&joined).await;
    assert_eq!(std::fs::read(two.0.join("sealing.key")).unwrap(), [7; 32]);
    let third = join(&three, &second, &token);
    let last = start(&third).await;
    votes(&last).await;
    let members = founder.node.status().await.unwrap().membership.members;
    assert_eq!(members.len(), 3);

    // Taken out of the servers' file, it lets nobody in.
    let four = Dir::new("standing-four");
    std::fs::copy(&token, &other).unwrap();
    put_token(&member::standing::generate().unwrap());
    let late = join(&four, &first, &other);
    assert!(member::prepare(&late, SystemTime::now()).await.is_err());
    assert!(!four.0.join("sealing.key").exists());

    for member in [last, joined, founder] {
        member.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_was_given_the_authority_joins_no_other_cluster() {
    use v8s_apiserver::pki::supplied;
    use v8s_crypto::alg::KeyType;

    let (one, two) = (Dir::new("given-one"), Dir::new("given-two"));
    let now = SystemTime::now();
    let [own, other] = ["own", "other"].map(|name| {
        let file = one.0.join(name);
        let (pem, _) = supplied::create(KeyType::DEFAULT, now).unwrap();
        write_private(&file, pem.as_bytes()).unwrap();
        file
    });
    assert!(supplied::install(&one.0.join("pki"), &own, now).unwrap());
    write_private(&one.0.join("sealing.key"), &[7; 32]).unwrap();
    let token = one.0.join("token");
    let standing = member::standing::generate().unwrap();
    write_private(&token, standing.as_bytes()).unwrap();
    let mut first = settings(&one.0, Mode::Init);
    first.standing_token = Some(token.clone());
    let founder = start(&first).await;
    founder.settled().await;

    let join = |authority: &Path| {
        let mode = Mode::Join {
            seed: first.advertise.to_string(),
            token: token.clone(),
            authority: Some(authority.to_owned()),
        };
        settings(&two.0, mode)
    };
    let refused = member::prepare(&join(&other), now).await.err().unwrap();
    assert!(
        refused.to_string().contains("--server-ca-file"),
        "{refused}"
    );
    for received in ["sealing.key", "pki", "peer/ca.key", "peer/members"] {
        assert!(!two.0.join(received).exists(), "{received}");
    }
    drop(member::prepare(&join(&own), now).await.unwrap());
    assert!(two.0.join("pki/server-ca.key").exists());

    // A join that ended before the server knew who it is is done again, but not over the
    // keys or the state of a control plane.
    let log = two.0.join("consensus.redb");
    let sealing = two.0.join("sealing.key");
    std::fs::remove_file(&log).unwrap();
    drop(member::prepare(&join(&own), now).await.unwrap());
    std::fs::remove_file(&log).unwrap();
    let ran_alone = |mark: &str| {
        std::fs::remove_file(two.0.join("joining")).ok();
        std::fs::remove_file(&sealing).ok();
        std::fs::write(two.0.join(mark), [9; 32]).unwrap();
    };
    for mark in ["sealing.key", "store.redb"] {
        ran_alone(mark);
        for _ in 0..2 {
            let refused = member::prepare(&join(&own), now).await.err().unwrap();
            assert!(refused.to_string().contains("--data-dir"), "{refused}");
            assert_eq!(std::fs::read(two.0.join(mark)).unwrap(), [9; 32]);
            assert!(!member::is_member(&two.0));
        }
    }
    founder.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tokens_a_removed_server_made_let_nobody_in() {
    let (one, two, three) = (
        Dir::new("minted-one"),
        Dir::new("minted-two"),
        Dir::new("minted-three"),
    );
    std::fs::create_dir_all(one.0.join("pki")).unwrap();
    write_private(&one.0.join("sealing.key"), &[7; 32]).unwrap();
    let first = settings(&one.0, Mode::Init);
    let founder = start(&first).await;
    founder.settled().await;
    let ask = async |dir: &Dir, request: &str| {
        let (dir, request) = (dir.0.clone(), request.to_owned());
        tokio::task::spawn_blocking(move || member::ask(&dir, &request))
            .await
            .unwrap()
            .map_err(|error| error.to_string())
    };
    let token = one.0.join("handed-over");
    let made = ask(&one, "token").await.unwrap();
    write_private(&token, made.as_bytes()).unwrap();
    let join = |dir: &Dir, token: &Path| {
        let mode = Mode::Join {
            seed: first.advertise.to_string(),
            token: token.to_owned(),
            authority: None,
        };
        settings(&dir.0, mode)
    };
    let stolen = start(&join(&two, &token)).await;
    votes(&stolen).await;

    // On the server that will be removed: a token, and one that says it is good for ever.
    let kept = one.0.join("kept");
    let made = ask(&two, "token").await.unwrap();
    write_private(&kept, made.as_bytes()).unwrap();
    let record = stolen.store.range(tokens()).unwrap().items.remove(0);
    let lasting = |ends: String| Op::Put {
        key: record.key.clone(),
        value: ends.into(),
        revision_at: None,
        expect: Expect::Any,
        ttl: None,
    };
    let for_ever = lasting(i64::MAX.to_string());
    stolen.store.commit(vec![for_ever]).await.unwrap();
    holds(
        &founder.store,
        std::str::from_utf8(&record.key).unwrap(),
        &i64::MAX.to_string(),
    )
    .await;
    let thief = join(&three, &kept);
    let refused = member::prepare(&thief, SystemTime::now()).await;
    assert!(refused.is_err(), "a token without an end let a server in");

    // As it was made it is good, until the server is removed.
    let as_made = String::from_utf8(record.value.bytes.to_vec()).unwrap();
    stolen.store.commit(vec![lasting(as_made)]).await.unwrap();
    let id = stolen.node.status().await.unwrap().id;
    while !*founder.leading.borrow() {
        let _ = stolen.node.transfer_leadership(None).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let removed = ask(&one, &format!("remove {id:016x}")).await;
    assert_eq!(removed.unwrap(), format!("removed {id:016x}\n"));
    // Said again, as after an error: what waits then ends, and that is no failure.
    ask(&one, "token").await.unwrap();
    let again = ask(&one, &format!("remove {id:016x}")).await.unwrap();
    let first_line = again.lines().next().unwrap();
    assert!(
        first_line.starts_with(&format!("nothing removed: {id:016x} was no member")),
        "{again}"
    );
    let members = ask(&one, "list").await.unwrap();
    assert!(!members.contains(&format!("{id:016x}")), "{members}");
    assert!(again.ends_with(&format!("\n{members}")), "{again}");
    let joins = v8s_store::Range {
        prefix: b"vibernetes/join/",
        ..tokens()
    };
    assert!(founder.store.range(joins).unwrap().items.is_empty());
    let refused = member::prepare(&thief, SystemTime::now()).await;
    assert!(refused.is_err(), "a token of the removed server let one in");
    assert!(!three.0.join("sealing.key").exists());
    stolen.shutdown().await;
    founder.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_was_let_in_joins_only_while_the_record_of_it_stands() {
    let (one, two) = (Dir::new("record-one"), Dir::new("record-two"));
    std::fs::create_dir_all(one.0.join("pki")).unwrap();
    write_private(&one.0.join("sealing.key"), &[7; 32]).unwrap();
    let first = settings(&one.0, Mode::Init);
    let founder = start(&first).await;
    founder.settled().await;
    let token = one.0.join("handed-over");
    let asked = one.0.clone();
    let made = tokio::task::spawn_blocking(move || member::ask(&asked, "token"));
    write_private(&token, made.await.unwrap().unwrap().as_bytes()).unwrap();
    let second = settings(
        &two.0,
        Mode::Join {
            seed: first.advertise.to_string(),
            token,
            authority: None,
        },
    );
    drop(member::prepare(&second, SystemTime::now()).await.unwrap());

    // The founder remembers whom it let in; the record goes as a removal takes it.
    let admitted = v8s_store::Range {
        prefix: b"vibernetes/join/admitted/",
        ..tokens()
    };
    let record = founder.store.range(admitted).unwrap().items.remove(0);
    let forget = Op::Delete {
        key: record.key.clone(),
        last: None,
        revision_at: None,
        expect: Expect::Any,
    };
    founder.store.commit(vec![forget]).await.unwrap();
    let joining = start(&second).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let members = founder.node.status().await.unwrap().membership.members;
    assert_eq!(members.len(), 1, "{members:?}");

    let again = Op::Put {
        key: record.key,
        value: record.value.bytes,
        revision_at: None,
        expect: Expect::Any,
        ttl: None,
    };
    founder.store.commit(vec![again]).await.unwrap();
    votes(&joining).await;
    joining.shutdown().await;
    founder.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_whose_hour_is_over_is_let_in_again_with_a_new_token() {
    let (one, two) = (Dir::new("hour-one"), Dir::new("hour-two"));
    std::fs::create_dir_all(one.0.join("pki")).unwrap();
    write_private(&one.0.join("sealing.key"), &[7; 32]).unwrap();
    let first = settings(&one.0, Mode::Init);
    let founder = start(&first).await;
    founder.settled().await;
    let token = two.0.join("token");
    let new_token = async || {
        let asked = one.0.clone();
        let made = tokio::task::spawn_blocking(move || member::ask(&asked, "token"));
        write_private(&token, made.await.unwrap().unwrap().as_bytes()).unwrap();
    };
    new_token().await;
    let second = settings(
        &two.0,
        Mode::Join {
            seed: first.advertise.to_string(),
            token: token.clone(),
            authority: None,
        },
    );
    drop(member::prepare(&second, SystemTime::now()).await.unwrap());

    // It stops there, and comes back when what let it in has ended.
    let admitted = v8s_store::Range {
        prefix: b"vibernetes/join/admitted/",
        ..tokens()
    };
    let let_in = founder.store.range(admitted).unwrap().items;
    assert_eq!(let_in.len(), 1);
    let record = let_in[0].key.clone();
    let ended = Op::Put {
        key: record.clone(),
        value: Bytes::from_static(b"1 00"),
        revision_at: None,
        expect: Expect::Any,
        ttl: None,
    };
    founder.store.commit(vec![ended]).await.unwrap();
    let joining = std::fs::File::options()
        .write(true)
        .open(two.0.join("joining"))
        .unwrap();
    let long_ago = SystemTime::now() - Duration::from_secs(2 * 3600);
    joining.set_modified(long_ago).unwrap();
    new_token().await;
    assert_eq!(founder.store.range(tokens()).unwrap().items.len(), 1);

    // As the server it was, with the new token.
    let joined = start(&second).await;
    votes(&joined).await;
    let id = format!("{:016x}", joined.node.status().await.unwrap().id);
    assert!(record.ends_with(id.as_bytes()));
    assert!(founder.store.range(tokens()).unwrap().items.is_empty());
    joined.shutdown().await;
    founder.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_that_was_set_back_does_not_start_again() {
    let dir = Dir::new("set-back");
    std::fs::create_dir_all(dir.0.join("pki")).unwrap();
    write_private(&dir.0.join("sealing.key"), &[7; 32]).unwrap();
    let founder = start(&settings(&dir.0, Mode::Init)).await;
    founder.settled().await;
    founder.shutdown().await;
    // Its thread lets go of the file a moment after the server ended.
    let released = async {
        loop {
            if let Ok(log) = v8s_consensus::Redb::open(&dir.0.join("consensus.redb")) {
                return log;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let released = tokio::time::timeout(Duration::from_secs(60), released).await;
    let mut log = released.unwrap();
    let node = log.identity().unwrap().unwrap().node;
    drop(log);
    let again = settings(&dir.0, Mode::Resume);
    // Another server had the directory before.
    std::fs::write(dir.0.join("set-back"), format!("{:016x}", !node)).unwrap();
    drop(member::prepare(&again, SystemTime::now()).await.unwrap());
    std::fs::write(dir.0.join("set-back"), format!("{node:016x}")).unwrap();
    let refused = member::prepare(&again, SystemTime::now()).await;
    let refused = refused.err().unwrap().downcast::<RecoverError>().unwrap();
    assert_eq!(*refused, RecoverError::SetBack);
}
