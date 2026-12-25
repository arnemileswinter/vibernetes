//! Whose a node name is, as an operator changes it and as a server claims its own.
//!
//! The record itself is the registry's ([`v8s_apiserver::registry::node_identity`]).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use v8s_api::time::Time;
use v8s_apiserver::registry::Registry;
use v8s_apiserver::registry::node_identity::{Claim, ServerNode, State};

use crate::member::ControlSocket;
use crate::supervise;

type Error = Box<dyn std::error::Error + Send + Sync>;

const SOCKET: &str = "control/nodes.sock";
/// A verb and a node name.
const REQUEST: u64 = 512;
/// Between two attempts of a server at its node name.
const RETRY: Duration = Duration::from_secs(5);
/// Attempts between two warnings that the name is taken.
const WARN_EVERY: u32 = 60;

/// Answers [`ask`] on a socket under the data directory `dir` that only its owner
/// reaches.
pub fn serve(dir: &Path, registry: Registry) -> Result<JoinHandle<()>, Error> {
    let socket = Arc::new(ControlSocket::bind(&dir.join(SOCKET))?);
    Ok(supervise::restartable("node-socket", move || {
        let (socket, registry) = (socket.clone(), registry.clone());
        async move {
            loop {
                let registry = &registry;
                let answered =
                    |request: String| async move { answer(registry, request.trim()).await };
                socket.answer(REQUEST, answered).await;
            }
        }
    }))
}

/// Asks the server that runs on the data directory `dir` to `list` the node names, or to
/// `revoke <name>` or `allow <name>` one, and returns its answer for the operator to read.
pub fn ask(dir: &Path, request: &str) -> Result<String, Error> {
    ControlSocket::ask(&dir.join(SOCKET), request)
}

async fn answer(registry: &Registry, request: &str) -> Result<String, String> {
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
            let state = nodes.allow(name).await.map_err(|e| e.to_string())?;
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
        _ => Err("unknown request".to_owned()),
    }
}

/// Makes `name` the node name of this `server`: no other machine joins under it, and no
/// node serves under any name the server is reached under. Returns after the first
/// attempt; what it returns turns true once the server may be the node.
///
/// A name another machine holds stays with that machine until an operator allows it, and
/// the server asks again until then. When the records cannot be read or written, the
/// server is the node all the same, since it needs no certificate to be one, and asks
/// again.
pub async fn claim(registry: Registry, name: String, server: ServerNode) -> watch::Receiver<bool> {
    let (ours, told) = watch::channel(false);
    let mut attempts = 0;
    if !attempt(&registry, &name, &server, &ours, attempts).await {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(RETRY).await;
                attempts += 1;
                if attempt(&registry, &name, &server, &ours, attempts).await {
                    info!(node = name, "the node name of this server is its own now");
                    return;
                }
            }
        });
    }
    told
}

/// Whether the claim is settled.
async fn attempt(
    registry: &Registry,
    name: &str,
    server: &ServerNode,
    ours: &watch::Sender<bool>,
    attempts: u32,
) -> bool {
    let claim = registry.node_identities().claim(name, server).await;
    let warns = attempts.is_multiple_of(WARN_EVERY);
    match claim {
        Ok(Claim::Held) => {
            ours.send_replace(true);
            true
        }
        Ok(Claim::Taken) => {
            if warns {
                warn!(
                    node = name,
                    "another machine has joined under the node name of this server, or the name \
                     is revoked: this server is no node until `vibernetes node allow {name}` \
                     gives it the name. If you know of no such machine, a join token was misused: \
                     replace the tokens (docs/security.md)"
                );
            }
            false
        }
        Err(status) => {
            if warns {
                warn!(node = name, %status, "cannot record the node name of this server");
            }
            ours.send_replace(true);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_apiserver::registry::node_identity::{KeyRequest, KeyRole, Verdict};
    use v8s_store::{Config, Memory, Store};

    use super::*;

    fn registry() -> Registry {
        let config = Registry::store_config(Config::default());
        Registry::new(Store::open(Box::new(Memory::new()), config).unwrap())
    }

    fn server(names: &[&str]) -> ServerNode {
        ServerNode {
            names: names.iter().map(|&name| name.to_owned()).collect(),
            serving: [7; 48],
        }
    }

    async fn joins(registry: &Registry, node: &str, key: u8) -> bool {
        let request = KeyRequest {
            node,
            role: KeyRole::Client,
            pin: &[key; 48],
            by_node: false,
            asked: i64::MAX,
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
        assert_eq!(listed, "n1  bound       key sha384:0101010101010101…\n");

        assert!(answer(&registry, "revoke n1").await.is_ok());
        assert!(!joins(&registry, "n1", 1).await);
        let listed = answer(&registry, "list").await.unwrap();
        assert!(listed.starts_with("n1  revoked"), "{listed}");

        assert!(answer(&registry, "allow n1").await.is_ok());
        assert!(joins(&registry, "n1", 2).await);
        for unknown in ["", "revoke", "drop n1", "revoke n1 n2", "allow *"] {
            assert!(answer(&registry, unknown).await.is_err(), "{unknown:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_waits_for_a_name_another_machine_took() {
        let registry = registry();
        assert!(joins(&registry, "s1", 1).await);
        let mut ours = claim(registry.clone(), "s1".into(), server(&["10.0.0.1"])).await;
        assert!(!*ours.borrow());
        assert_eq!(
            answer(&registry, "allow s1").await.unwrap(),
            "s1 belongs to the server that waited for it.\n"
        );
        ours.wait_for(|ours| *ours).await.unwrap();
        assert!(!joins(&registry, "s1", 1).await);
        assert!(answer(&registry, "revoke s1").await.is_err());
    }

    #[tokio::test]
    async fn a_server_has_a_free_name_at_once() {
        let registry = registry();
        let ours = claim(registry.clone(), "s1".into(), server(&[])).await;
        assert!(*ours.borrow());
        assert!(!joins(&registry, "s1", 1).await);
    }
}
