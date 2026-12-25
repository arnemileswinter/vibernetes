//! Whose a node name is, across what a control plane goes through: a restart, a restored
//! backup and a change of leader.

#![allow(clippy::unwrap_used, reason = "test helpers")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use tokio::time::timeout;
use v8s_apiserver::pki::write_private;
use v8s_apiserver::registry::Registry;
use v8s_apiserver::registry::node_identity::{
    Claim, KeyRequest, KeyRole, ServerNode, State, Verdict,
};
use v8s_store::{Config, Memory, Redb, Store};
use vibernetes::member::{self, Member, Mode, Settings};
use vibernetes::{backup, identity};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("v8s-names-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// A data directory with the key a server has before its store.
    fn with_key(name: &str) -> Self {
        let dir = Self::new(name);
        write_private(&dir.0.join("sealing.key"), &[7; 32]).unwrap();
        dir
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config() -> Config {
    Registry::store_config(Config::default())
}

fn open(dir: &Path) -> Store {
    let backend = Box::new(Redb::open(&dir.join("store.redb")).unwrap());
    Store::open(backend, config()).unwrap()
}

/// A machine asks with a join token for a certificate over `key`: why it gets none.
async fn refused(registry: &Registry, node: &str, key: u8) -> Option<&'static str> {
    let request = KeyRequest {
        node,
        role: KeyRole::Client,
        pin: &[key; 48],
        by_node: false,
        asked: i64::MAX,
        named: false,
        dns_names: &[],
        ip_addresses: &[],
    };
    let nodes = registry.node_identities();
    match nodes.bind(&request, i64::MAX).await.unwrap() {
        Verdict::Refused(refusal) => Some(refusal.reason),
        Verdict::Fits | Verdict::Unknown => None,
    }
}

fn holds(registry: &Registry, node: &str, key: u8) -> bool {
    let nodes = registry.node_identities();
    nodes.holds(node, KeyRole::Client, &[key; 48]).unwrap()
}

/// A server that is reached under `address`.
fn server(address: &str) -> ServerNode {
    ServerNode {
        names: vec![address.to_owned()],
        serving: [7; 48],
        member: 0,
    }
}

/// One name in each state: `n1` bound to the key 1, `n2` revoked, `n3` open again, `s1`
/// the server's, and `s2` bound to the key 4 while a server waits for it.
async fn fill(registry: &Registry) {
    let nodes = registry.node_identities();
    for (node, key) in [("n1", 1), ("n2", 2), ("n3", 3), ("s2", 4)] {
        assert_eq!(refused(registry, node, key).await, None, "{node}");
    }
    nodes.revoke("n2").await.unwrap();
    nodes.revoke("n3").await.unwrap();
    assert_eq!(
        nodes.allow("n3", &BTreeSet::new()).await.unwrap(),
        State::Open
    );
    let one = server("10.0.0.1");
    assert_eq!(
        nodes.claim("s1", &one, &BTreeSet::new()).await.unwrap(),
        Claim::Held
    );
    let two = server("10.0.0.2");
    assert_eq!(
        nodes.claim("s2", &two, &BTreeSet::new()).await.unwrap(),
        Claim::Taken
    );
}

/// Every name is whose [`fill`] made it.
async fn stands(registry: &Registry) {
    let nodes = registry.node_identities();
    let states: Vec<_> = nodes
        .list()
        .unwrap()
        .into_iter()
        .map(|node| (node.name, node.state, node.claimed))
        .collect();
    let expected = [
        ("n1", State::Bound, false),
        ("n2", State::Revoked, false),
        ("n3", State::Open, false),
        ("s1", State::Server, false),
        ("s2", State::Bound, true),
    ];
    assert_eq!(
        states,
        expected.map(|(name, state, claimed)| (name.to_owned(), Some(state), claimed))
    );
    assert!(holds(registry, "n1", 1) && holds(registry, "s2", 4));
    assert!(!holds(registry, "n2", 2) && !holds(registry, "n3", 3));
    assert!(nodes.is_withdrawn("n2", i64::MAX).unwrap());
    assert!(nodes.is_withdrawn("n3", 0).unwrap());
    assert!(!nodes.is_withdrawn("n3", i64::MAX).unwrap());
    for (node, reason) in [
        ("n1", "NodeKeyMismatch"),
        ("n2", "NodeRevoked"),
        ("s1", "NodeIsServer"),
        ("s2", "NodeKeyMismatch"),
    ] {
        assert_eq!(refused(registry, node, 9).await, Some(reason), "{node}");
    }
}

#[tokio::test]
async fn a_restart_changes_nobodys_name() {
    let dir = Dir::with_key("restart");
    let store = open(&dir.0);
    let registry = Registry::new(store.clone());
    fill(&registry).await;
    let before = registry.node_identities().list().unwrap();
    store.shutdown().await;

    let store = open(&dir.0);
    let registry = Registry::new(store.clone());
    assert_eq!(registry.node_identities().list().unwrap(), before);
    stands(&registry).await;
    assert_eq!(refused(&registry, "n1", 1).await, None);
    assert_eq!(refused(&registry, "n3", 5).await, None);
    store.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_backup_has_the_names_of_the_day_it_was_taken() {
    let (from, to) = (Dir::with_key("from"), Dir::with_key("to"));
    let files = Dir::new("files");
    let store = open(&from.0);
    let registry = Registry::new(store.clone());
    fill(&registry).await;
    let before = registry.node_identities().list().unwrap();
    let serving = backup::serve(&from.0, store.clone(), None).unwrap();
    let file = files.0.join("state.snap");
    let (dir, target) = (from.0.clone(), file.clone());
    tokio::task::spawn_blocking(move || backup::save(&dir, &target).unwrap())
        .await
        .unwrap();
    registry.node_identities().revoke("n1").await.unwrap();
    assert_eq!(refused(&registry, "n4", 6).await, None);
    serving.abort();
    store.shutdown().await;

    let store = open(&to.0);
    backup::restore(&to.0, &file, &store).await.unwrap();
    store.shutdown().await;
    let store = open(&to.0);
    let registry = Registry::new(store.clone());
    assert_eq!(registry.node_identities().list().unwrap(), before);
    stands(&registry).await;
    // A node that joined after the backup is nobody until it asks again, and gets its name.
    assert!(!holds(&registry, "n4", 6));
    assert_eq!(refused(&registry, "n4", 6).await, None);
    assert!(holds(&registry, "n4", 6));
    store.shutdown().await;
}

fn settings(dir: &Dir, mode: Mode) -> Settings {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    Settings {
        dir: dir.0.clone(),
        listen: address,
        advertise: address,
        mode,
        standing_token: None,
    }
}

async fn start(settings: &Settings) -> Member {
    let now = SystemTime::now();
    let prepared = member::prepare(settings, now).await.unwrap();
    let backend = Box::new(Memory::new());
    let member = Member::start(prepared, settings, backend, config(), now)
        .await
        .unwrap();
    member.settled().await;
    member
}

/// Two servers of one control plane, the leader first.
async fn servers(one: &Dir, two: &Dir) -> (Member, Member) {
    // What the second server is sent.
    std::fs::create_dir_all(one.0.join("pki")).unwrap();
    std::fs::write(one.0.join("pki/ca.crt"), b"the cluster's authority").unwrap();
    let first = settings(one, Mode::Init);
    let leader = start(&first).await;
    let asked = one.0.clone();
    let token = tokio::task::spawn_blocking(move || member::ask(&asked, "token").unwrap())
        .await
        .unwrap();
    let file = one.0.join("handed-over");
    write_private(&file, token.as_bytes()).unwrap();
    let join = Mode::Join {
        seed: first.advertise.to_string(),
        token: file,
        authority: None,
    };
    let follower = start(&settings(two, join)).await;
    for _ in 0..600 {
        let status = follower.node.status().await.unwrap();
        let own = status.membership.members.get(&status.id);
        if own.is_some_and(|own| own.voter) {
            return (leader, follower);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the second server never became a voting member");
}

/// Makes `to` the leader in place of `from`, and waits until both know.
async fn hand_over(from: &Member, to: &Member) {
    let next = to.node.id();
    from.node.transfer_leadership(Some(next)).await.unwrap();
    let (mut leads, mut follows) = (to.leading.clone(), from.node.leadership());
    timeout(Duration::from_secs(20), async {
        leads.wait_for(|leads| *leads).await.unwrap();
        follows
            .wait_for(|now| now.leader == Some(next))
            .await
            .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn names_are_the_same_on_every_server_whoever_leads() {
    let (one, two) = (Dir::with_key("leader"), Dir::new("follower"));
    let (first, second) = servers(&one, &two).await;
    let on_first = Registry::new(first.store.clone());
    let on_second = Registry::new(second.store.clone());
    // Written through the server that follows.
    fill(&on_second).await;
    on_first.linearize().await.unwrap();
    stands(&on_first).await;

    hand_over(&first, &second).await;
    stands(&on_second).await;
    // The server that led answers by what it is told now, and what an operator changes on
    // it holds on the other.
    on_first.node_identities().revoke("n1").await.unwrap();
    assert!(!holds(&on_first, "n1", 1));
    on_second.linearize().await.unwrap();
    assert!(!holds(&on_second, "n1", 1));
    assert_eq!(refused(&on_second, "n1", 1).await, Some("NodeRevoked"));

    second.shutdown().await;
    first.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_gets_its_taken_name_when_it_is_allowed_on_another() {
    let (one, two) = (Dir::with_key("allowing"), Dir::new("waiting"));
    let (first, second) = servers(&one, &two).await;
    let on_first = Registry::new(first.store.clone());
    let on_second = Registry::new(second.store.clone());
    assert_eq!(refused(&on_first, "s2", 4).await, None);

    let own = ServerNode {
        member: second.node.status().await.unwrap().id,
        ..server("10.0.0.2")
    };
    let consensus = Some(second.node.clone());
    let (mut ours, claiming) =
        identity::claim(on_second.clone(), "s2".to_owned(), own, consensus).await;
    assert!(!*ours.borrow(), "the server took a name that is another's");
    assert!(holds(&on_second, "s2", 4));

    let socket = identity::serve(&one.0, on_first.clone(), Some(first.node.clone())).unwrap();
    let ask = async |request: &'static str| {
        let asked = one.0.clone();
        let answer = tokio::task::spawn_blocking(move || {
            identity::ask(&asked, request).map_err(|error| error.to_string())
        });
        answer.await.unwrap()
    };
    assert_eq!(
        ask("allow s2").await.unwrap(),
        "s2 belongs to the server that waited for it.\n"
    );
    timeout(Duration::from_secs(30), ours.wait_for(|ours| *ours))
        .await
        .unwrap()
        .unwrap();
    assert!(!holds(&on_second, "s2", 4));
    // A member's name is given to nobody, on whichever server that is asked for.
    let kept = ask("allow s2").await.unwrap_err();
    assert!(kept.contains("vibernetes member remove"), "{kept}");
    assert_eq!(refused(&on_first, "s2", 4).await, Some("NodeIsServer"));

    claiming.abort();
    socket.abort();
    second.shutdown().await;
    first.shutdown().await;
}
