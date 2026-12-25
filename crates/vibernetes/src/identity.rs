//! Whose a node name is, as an operator changes it and as a server claims its own.
//!
//! The record itself is the registry's ([`v8s_apiserver::registry::node_identity`]).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use v8s_api::client::{Client, ListOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::time::Time;
use v8s_apiserver::inprocess::InProcess;
use v8s_apiserver::registry::Registry;
use v8s_apiserver::registry::node_identity::{Claim, ServerNode, State};
use v8s_consensus::Node;

use crate::member::ControlSocket;
use crate::supervise;

type Error = Box<dyn std::error::Error + Send + Sync>;

const SOCKET: &str = "control/nodes.sock";
/// A verb and a node name.
const REQUEST: u64 = 512;
/// Between two attempts of a server at its node name.
const RETRY: Duration = Duration::from_secs(5);
/// Between two looks of a server that has its name at whether that is so.
const CONFIRM: Duration = Duration::from_secs(60);
/// Attempts between two warnings that the name is taken.
const WARN_EVERY: u32 = 60;

/// Answers [`ask`] on a socket under the data directory `dir` that only its owner
/// reaches. `node` is what the server is in a replicated control plane.
pub fn serve(dir: &Path, registry: Registry, node: Option<Node>) -> Result<JoinHandle<()>, Error> {
    let socket = Arc::new(ControlSocket::bind(&dir.join(SOCKET))?);
    Ok(supervise::restartable("node-socket", move || {
        let (socket, registry, node) = (socket.clone(), registry.clone(), node.clone());
        async move {
            loop {
                let (registry, node) = (&registry, node.as_ref());
                let answered = |request: String| async move {
                    let servers = members(node).await?;
                    answer(registry, &servers, request.trim()).await
                };
                socket.answer(REQUEST, answered).await;
            }
        }
    }))
}

/// Every [`ServerNode::member`] of the control plane now.
async fn members(node: Option<&Node>) -> Result<BTreeSet<u64>, String> {
    let Some(node) = node else {
        return Ok(BTreeSet::from([0]));
    };
    let status = node.status().await.ok_or("consensus is shut down")?;
    Ok(status.membership.members.keys().copied().collect())
}

/// Asks the server that runs on the data directory `dir` to `list` the node names, or to
/// `revoke <name>`, `allow <name>` or `forget <name>` one, and returns its answer for the operator to read.
pub fn ask(dir: &Path, request: &str) -> Result<String, Error> {
    ControlSocket::ask(&dir.join(SOCKET), request)
}

async fn answer(
    registry: &Registry,
    servers: &BTreeSet<u64>,
    request: &str,
) -> Result<String, String> {
    let nodes = registry.node_identities();
    if request == "list" {
        let current = registry.linearize().await;
        current.map_err(|status| status.message.to_string())?;
        let mut out = String::new();
        for node in nodes.list().map_err(|error| error.to_string())? {
            let mut notes: Vec<String> = Vec::new();
            notes.extend(node.keys.iter().map(|key| format!("key sha384:{key}…")));
            if let Some(since) = node.since {
                let since = Time::from_unix(since);
                notes.push(format!("changed hands {since}"));
            }
            if !node.registered && node.state == Some(State::Bound) {
                notes.push("no Node object".to_owned());
            }
            if node.claimed {
                notes.push("a server waits for the name".to_owned());
            }
            let line = format!(
                "{}  {:10}  {}",
                node.name,
                node.state.map_or("unreadable", State::as_str),
                notes.join(", ")
            );
            out.push_str(line.trim_end());
            out.push('\n');
        }
        return Ok(out);
    }
    match request.split_once(' ') {
        Some(("revoke", name)) => {
            nodes.revoke(name).await.map_err(|e| e.to_string())?;
            warn!(node = name, "node revoked by the operator");
            Ok(format!(
                "{name} is revoked: no server takes its certificates or the tokens of its pods \
                 any more. `kubectl delete node {name}` moves its pods elsewhere; \
                 replace the Secrets they used.\n"
            ))
        }
        Some(("allow", name)) => {
            let state = nodes.allow(name, servers).await;
            let state = state.map_err(|e| e.to_string())?;
            warn!(
                node = name,
                state = state.as_str(),
                "node name given free by the operator"
            );
            Ok(match state {
                State::Server => format!("{name} belongs to the server that waited for it.\n"),
                _ => format!("{name} is free: the next machine that joins under it gets it.\n"),
            })
        }
        Some(("forget", name)) => {
            if has_pods(registry, name).await? {
                return Err(format!(
                    "there are still pods of node {name}: `kubectl delete node {name}` has the \
                     cluster delete them within minutes"
                ));
            }
            let forgotten = nodes.forget(name, servers).await;
            forgotten.map_err(|e| e.to_string())?;
            warn!(node = name, "node name forgotten by the operator");
            Ok(format!(
                "{name} is forgotten: the machine that had the name is not that node any more, \
                 and the next that joins under it gets it.\n"
            ))
        }
        _ => Err("unknown request".to_owned()),
    }
}

async fn has_pods(registry: &Registry, node: &str) -> Result<bool, String> {
    let pods = ResourceScope::all(GroupVersionResource::new("", "v1", "pods"));
    let options = ListOptions {
        field_selector: Some(format!("spec.nodeName={node}")),
        ..ListOptions::default()
    };
    let client = InProcess::new(registry.clone(), "system:node-names");
    let found = client.list(&pods, &options).await;
    Ok(!found
        .map_err(|status| status.message.to_string())?
        .items
        .is_empty())
}

/// What the records said last of the node name of this server.
struct Standing {
    ours: watch::Sender<bool>,
    /// Whether another machine had the name when it was last asked for: no error after
    /// that makes this server the node beside it.
    is_taken: AtomicBool,
}

/// Makes `name` the node name of this `server`: no other machine joins under it, and no
/// node serves under any name the server is reached under. Returns after the first
/// attempt; what it returns turns true once the server may be the node, and the task
/// looks every minute whether the record still says so.
///
/// `node` as for [`serve`]. A name another machine holds stays with that machine until an
/// operator allows it, and the server asks again until then. When the records cannot be
/// read or written, the server is the node all the same, since it needs no certificate to
/// be one, and asks again; but not once it was told that the name is another's.
pub async fn claim(
    registry: Registry,
    name: String,
    server: ServerNode,
    node: Option<Node>,
) -> (watch::Receiver<bool>, JoinHandle<()>) {
    let (ours, told) = watch::channel(false);
    let standing = Arc::new(Standing {
        ours,
        is_taken: AtomicBool::new(false),
    });
    let mut failures = 0;
    if !attempt(
        &registry,
        &name,
        &server,
        node.as_ref(),
        &standing,
        failures,
    )
    .await
    {
        failures = 1;
    }
    let claiming = supervise::restartable("node-name", move || {
        let (registry, name, server) = (registry.clone(), name.clone(), server.clone());
        let (node, standing) = (node.clone(), standing.clone());
        async move {
            let mut failures = failures;
            loop {
                let pause = if failures == 0 { CONFIRM } else { RETRY };
                tokio::time::sleep(pause).await;
                if attempt(
                    &registry,
                    &name,
                    &server,
                    node.as_ref(),
                    &standing,
                    failures,
                )
                .await
                {
                    if failures > 0 {
                        info!(node = name, "the node name of this server is its own now");
                    }
                    failures = 0;
                } else {
                    failures += 1;
                }
            }
        }
    });
    (told, claiming)
}

/// Whether the claim is settled.
async fn attempt(
    registry: &Registry,
    name: &str,
    server: &ServerNode,
    node: Option<&Node>,
    standing: &Standing,
    failures: u32,
) -> bool {
    let claim = match members(node).await {
        Ok(servers) => {
            let nodes = registry.node_identities();
            let claim = nodes.claim(name, server, &servers).await;
            claim.map_err(|status| status.to_string())
        }
        Err(error) => Err(error),
    };
    let warns = failures.is_multiple_of(WARN_EVERY);
    match claim {
        Ok(Claim::Held) => {
            standing.is_taken.store(false, Ordering::Relaxed);
            standing.ours.send_replace(true);
            true
        }
        Ok(Claim::Taken) => {
            standing.is_taken.store(true, Ordering::Relaxed);
            if warns {
                warn!(
                    node = name,
                    "another machine has joined under the node name of this server, the name is \
                     revoked, or it is that of another server of the control plane: this server \
                     is no node until `vibernetes node allow {name}` gives it the name, or it is \
                     started with a --node-name of its own. If you know of no such machine, a \
                     join token was misused: replace the tokens (docs/security.md)"
                );
            }
            false
        }
        Err(error) => {
            if warns {
                warn!(
                    node = name,
                    error, "cannot record the node name of this server"
                );
            }
            if !standing.is_taken.load(Ordering::Relaxed) {
                standing.ours.send_replace(true);
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::client::{DeleteOptions, WriteOptions};
    use v8s_apiserver::registry::node_identity::{KeyRequest, KeyRole, Verdict};
    use v8s_store::{Config, Memory, Store, TxnError};

    use super::*;

    fn registry() -> Registry {
        let config = Registry::store_config(Config::default());
        Registry::new(Store::open(Box::new(Memory::new()), config).unwrap())
    }

    fn server(names: &[&str]) -> ServerNode {
        ServerNode {
            names: names.iter().map(|&name| name.to_owned()).collect(),
            serving: [7; 48],
            member: 0,
        }
    }

    /// What the server that runs alone answers.
    async fn answer(registry: &Registry, request: &str) -> Result<String, String> {
        super::answer(registry, &BTreeSet::from([0]), request).await
    }

    async fn joins(registry: &Registry, node: &str, key: u8) -> bool {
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
        nodes.bind(&request, i64::MAX).await.unwrap() == Verdict::Fits
    }

    #[tokio::test]
    async fn an_operator_revokes_and_allows_by_name() {
        let registry = registry();
        assert!(joins(&registry, "n1", 1).await);
        assert!(!joins(&registry, "n1", 2).await);
        let listed = answer(&registry, "list").await.unwrap();
        assert_eq!(
            listed,
            "n1  bound       key sha384:0101010101010101…, no Node object\n"
        );

        assert!(answer(&registry, "revoke n1").await.is_ok());
        assert!(!joins(&registry, "n1", 1).await);
        let listed = answer(&registry, "list").await.unwrap();
        assert!(listed.starts_with("n1  revoked"), "{listed}");

        assert!(answer(&registry, "allow n1").await.is_ok());
        assert!(joins(&registry, "n1", 2).await);
        // Not while pods of it are left, whose tokens the record may have ended.
        let pod = serde_json::json!({
            "metadata": {"name": "p", "namespace": "default"},
            "spec": {"nodeName": "n1", "containers": [{"name": "c", "image": "i"}]},
        });
        let pods = GroupVersionResource::new("", "v1", "pods");
        let admin = InProcess::new(registry.clone(), "system:test");
        let (scope, options) = (
            ResourceScope::namespaced(pods, "default"),
            WriteOptions::default(),
        );
        let created = admin.create(&scope, pod.to_string().into(), &options);
        created.await.unwrap();
        let kept = answer(&registry, "forget n1").await.unwrap_err();
        assert!(kept.contains("still pods of node n1"), "{kept}");
        let now = DeleteOptions {
            grace_period_seconds: Some(0),
            ..DeleteOptions::default()
        };
        admin.delete(&scope.object("p"), &now).await.unwrap();
        assert!(answer(&registry, "forget n1").await.is_ok());
        assert_eq!(answer(&registry, "list").await.unwrap(), "");
        for unknown in ["", "revoke", "drop n1", "revoke n1 n2", "allow *"] {
            assert!(answer(&registry, unknown).await.is_err(), "{unknown:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_waits_for_a_name_another_machine_took() {
        let registry = registry();
        assert!(joins(&registry, "s1", 1).await);
        let (mut ours, _) = claim(registry.clone(), "s1".into(), server(&["10.0.0.1"]), None).await;
        assert!(!*ours.borrow());
        assert_eq!(
            answer(&registry, "allow s1").await.unwrap(),
            "s1 belongs to the server that waited for it.\n"
        );
        ours.wait_for(|ours| *ours).await.unwrap();
        assert!(!joins(&registry, "s1", 1).await);
        for taken in ["revoke s1", "allow s1"] {
            assert!(answer(&registry, taken).await.is_err(), "{taken}");
        }
        assert!(!joins(&registry, "s1", 1).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_cannot_ask_goes_by_the_last_answer() {
        let config = Registry::store_config(Config::default());
        let store = Store::open(Box::new(Memory::new()), config).unwrap();
        let leaderless = Arc::new(AtomicBool::new(false));
        let is_leaderless = leaderless.clone();
        store.barrier(Arc::new(move || {
            let fails = is_leaderless.load(Ordering::Relaxed);
            Box::pin(async move { if fails { Err(TxnError::Closed) } else { Ok(()) } })
        }));
        let registry = Registry::new(store);
        assert!(joins(&registry, "s1", 1).await);
        let (mut ours, _) = claim(registry.clone(), "s1".into(), server(&["10.0.0.1"]), None).await;
        assert!(!*ours.borrow());

        // The name is another machine's, whether or not somebody can say so now.
        leaderless.store(true, Ordering::Relaxed);
        tokio::time::sleep(RETRY * 10).await;
        assert!(!*ours.borrow(), "two machines are the node s1");

        // Another server, to which nothing was said yet.
        let other = ServerNode {
            member: 9,
            ..server(&["10.0.0.2"])
        };
        let (unknown, _) = claim(registry.clone(), "s2".into(), other, None).await;
        assert!(*unknown.borrow());

        leaderless.store(false, Ordering::Relaxed);
        answer(&registry, "allow s1").await.unwrap();
        ours.wait_for(|ours| *ours).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_runs_gets_a_lost_name_back() {
        let registry = registry();
        let (ours, _) = claim(registry.clone(), "s1".into(), server(&["10.0.0.1"]), None).await;
        assert!(*ours.borrow());
        // Given free where nobody knew of the server.
        let nobody = BTreeSet::new();
        super::answer(&registry, &nobody, "allow s1").await.unwrap();
        let serves = || registry.node_identities().serves("s1", &[7; 48]).unwrap();
        for _ in 0..1000 {
            if serves() {
                break;
            }
            // The store's thread does not go by the paused clock.
            std::thread::sleep(Duration::from_millis(1));
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(serves());
        assert!(!joins(&registry, "s1", 1).await);
    }

    #[tokio::test]
    async fn a_server_has_a_free_name_at_once() {
        let registry = registry();
        let (ours, _) = claim(registry.clone(), "s1".into(), server(&[]), None).await;
        assert!(*ours.borrow());
        assert!(!joins(&registry, "s1", 1).await);
    }
}
