//! The label that says a node is a server of the control plane. A node may not give it to
//! itself, so every server labels its own node through its registry: at every start, and
//! again when the node registered anew. A label that somebody removes stays away until
//! the next start.
//!
//! Beside the label the node notes which server set it. Once the control plane no longer
//! has that server, the others take both back; a label without the note is somebody
//! else's and stays.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;
use tracing::{info, warn};
use v8s_api::client::{Client, ListOptions, ObjectList, Patch, Result, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_consensus::{Node, NodeId};

/// Who the requests are made as. The default policy lets it read and patch nodes.
pub const IDENTITY: &str = "vibernetes:server-label";

const LABEL: &str = "node-role.kubernetes.io/control-plane";
const SET_BY: &str = "node.vibernetes.io/server";
/// The name of a server that has no others.
const ALONE: &str = "alone";
/// Until the node is there, and from then on.
const RETRY: Duration = Duration::from_secs(1);
const PERIOD: Duration = Duration::from_secs(60);

static NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");

#[derive(Clone)]
pub enum ControlPlane {
    Alone,
    Replicated(Node),
}

struct Servers {
    own: String,
    all: BTreeSet<String>,
}

impl ControlPlane {
    /// `None` while this server is not a member, when what it knows of the others may be
    /// incomplete.
    async fn servers(&self) -> Option<Servers> {
        let servers = match self {
            Self::Alone => Servers {
                own: ALONE.to_owned(),
                all: BTreeSet::from([ALONE.to_owned()]),
            },
            Self::Replicated(node) => {
                let status = node.status().await?;
                let named = |id: NodeId| format!("{id:016x}");
                Servers {
                    own: named(status.id),
                    all: status
                        .membership
                        .members
                        .keys()
                        .copied()
                        .map(named)
                        .collect(),
                }
            }
        };
        servers.all.contains(&servers.own).then_some(servers)
    }
}

/// Labels `node`: always when the server is `starting`, later only if the node does not
/// say that this server did.
async fn claim(client: &dyn Client, node: &str, own: &str, starting: bool) -> Result<()> {
    let target = ResourceRef::cluster(NODES.clone(), node);
    if !starting {
        let found = client.get(&target).await?;
        let found: Value = found.decode().map_err(Status::internal_error)?;
        if found["metadata"]["annotations"][SET_BY] == own {
            return Ok(());
        }
    }
    let patch = json!({"metadata": {"labels": {LABEL: "true"}, "annotations": {SET_BY: own}}});
    client
        .patch(
            &target,
            Patch::merge(patch.to_string()),
            &WriteOptions::default(),
        )
        .await?;
    info!(
        node,
        "this server's node is labelled as one of the control plane"
    );
    Ok(())
}

/// Takes the label from the nodes of servers there are no more, and from a node this
/// server was under another name.
async fn withdraw(
    client: &dyn Client,
    nodes: &ObjectList,
    own_node: Option<&str>,
    servers: &Servers,
) -> Result<()> {
    for object in &nodes.items {
        let name = &*object.meta.name;
        let found: Value = object.decode().map_err(Status::internal_error)?;
        let Some(set_by) = found["metadata"]["annotations"][SET_BY].as_str() else {
            continue;
        };
        if own_node == Some(name) || (set_by != servers.own && servers.all.contains(set_by)) {
            continue;
        }
        let patch = json!({"metadata": {
            "resourceVersion": &*object.meta.resource_version,
            "labels": {LABEL: null},
            "annotations": {SET_BY: null},
        }});
        let target = ResourceRef::cluster(NODES.clone(), name);
        let options = WriteOptions::default();
        match client
            .patch(&target, Patch::merge(patch.to_string()), &options)
            .await
        {
            Ok(_) => info!(
                node = name,
                "no longer labelled as one of the control plane"
            ),
            // Looked at again in the next round.
            Err(status) if status.is_conflict() || status.is_not_found() => {}
            Err(status) => return Err(status),
        }
    }
    Ok(())
}

async fn review(
    client: &dyn Client,
    own_node: Option<&str>,
    control_plane: &ControlPlane,
) -> Result<()> {
    let scope = ResourceScope::all(NODES.clone());
    let nodes = client
        .list_metadata(&scope, &ListOptions::default())
        .await?;
    // Asked after the nodes were read: a server labels its node only as a member, so
    // whoever set a label seen above is known by now.
    match control_plane.servers().await {
        Some(servers) => withdraw(client, &nodes, own_node, &servers).await,
        None => Ok(()),
    }
}

/// Keeps the label on `own_node`, the node this server is, if it is one, and off the
/// nodes that are no servers any more. Does not end.
pub async fn run(client: Arc<dyn Client>, own_node: Option<String>, control_plane: ControlPlane) {
    let mut starting = own_node.is_some();
    let mut due = Instant::now();
    loop {
        if let Some(node) = &own_node
            && let Some(servers) = control_plane.servers().await
        {
            match claim(&*client, node, &servers.own, starting).await {
                Ok(()) => starting = false,
                Err(status) if status.is_not_found() => {}
                Err(status) => warn!(node, %status, "the node of this server is not labelled yet"),
            }
        }
        if Instant::now() >= due {
            due = Instant::now() + PERIOD;
            if let Err(status) = review(&*client, own_node.as_deref(), &control_plane).await {
                warn!(%status, "the labels of former servers' nodes are not reviewed yet");
            }
        }
        tokio::time::sleep(if starting { RETRY } else { PERIOD }).await;
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::client::DeleteOptions;
    use v8s_apiserver::inprocess::InProcess;
    use v8s_apiserver::registry::Registry;

    use super::*;

    /// An administrator, and the identity the label is set under.
    async fn clients() -> (InProcess, InProcess) {
        let config = Registry::store_config(v8s_store::Config::default());
        let store = v8s_store::Store::open(Box::new(v8s_store::Memory::new()), config).unwrap();
        let registry = Registry::new(store);
        registry.bootstrap().await.unwrap();
        let admin = InProcess::new(registry.clone(), "system:test");
        (admin, InProcess::user(registry, IDENTITY))
    }

    fn at(name: &str) -> ResourceRef {
        ResourceRef::cluster(NODES.clone(), name)
    }

    async fn register(admin: &InProcess, name: &str, metadata: &Value) {
        let mut node = json!({"apiVersion": "v1", "kind": "Node", "metadata": metadata});
        node["metadata"]["name"] = json!(name);
        let scope = ResourceScope::all(NODES.clone());
        admin
            .create(&scope, node.to_string().into(), &WriteOptions::default())
            .await
            .unwrap();
    }

    async fn node(admin: &InProcess, name: &str) -> Value {
        admin.get(&at(name)).await.unwrap().decode().unwrap()
    }

    /// The value of the label, and who set it.
    async fn label(admin: &InProcess, name: &str) -> (Value, Value) {
        let metadata = node(admin, name).await["metadata"].take();
        (
            metadata["labels"][LABEL].clone(),
            metadata["annotations"][SET_BY].clone(),
        )
    }

    async fn unlabel(admin: &InProcess, name: &str) {
        let patch = json!({"metadata": {"labels": {LABEL: null}}});
        let patch = Patch::merge(patch.to_string());
        admin
            .patch(&at(name), patch, &WriteOptions::default())
            .await
            .unwrap();
    }

    fn servers(own: &str, all: &[&str]) -> Servers {
        Servers {
            own: own.to_owned(),
            all: all.iter().map(|&id| id.to_owned()).collect(),
        }
    }

    async fn all_nodes(client: &InProcess) -> ObjectList {
        let scope = ResourceScope::all(NODES.clone());
        client
            .list_metadata(&scope, &ListOptions::default())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_server_labels_its_node_at_every_start_and_when_it_registers_anew() {
        let (admin, client) = clients().await;
        let missing = claim(&client, "a", "1", true).await.unwrap_err();
        assert!(missing.is_not_found(), "{missing}");

        register(&admin, "a", &json!({"labels": {"disk": "ssd"}})).await;
        claim(&client, "a", "1", true).await.unwrap();
        assert_eq!(label(&admin, "a").await, (json!("true"), json!("1")));
        let labelled = node(&admin, "a").await;
        assert_eq!(labelled["metadata"]["labels"]["disk"], "ssd");
        assert!(labelled["spec"]["taints"].is_null());

        unlabel(&admin, "a").await;
        claim(&client, "a", "1", false).await.unwrap();
        assert_eq!(label(&admin, "a").await, (Value::Null, json!("1")));
        claim(&client, "a", "1", true).await.unwrap();
        assert_eq!(label(&admin, "a").await, (json!("true"), json!("1")));

        let options = DeleteOptions::default();
        admin.delete(&at("a"), &options).await.unwrap();
        register(&admin, "a", &json!({})).await;
        claim(&client, "a", "1", false).await.unwrap();
        assert_eq!(label(&admin, "a").await, (json!("true"), json!("1")));
    }

    #[tokio::test]
    async fn nodes_of_former_servers_lose_the_label_and_no_others() {
        let (admin, client) = clients().await;
        for (name, server) in [
            ("own", "1"),
            ("former-name", "1"),
            ("other", "2"),
            ("gone", "3"),
        ] {
            register(&admin, name, &json!({"labels": {"disk": "ssd"}})).await;
            claim(&client, name, server, true).await.unwrap();
        }
        register(&admin, "by-hand", &json!({"labels": {LABEL: ""}})).await;

        let nodes = all_nodes(&client).await;
        let servers = servers("1", &["1", "2"]);
        withdraw(&client, &nodes, Some("own"), &servers)
            .await
            .unwrap();
        let none = (Value::Null, Value::Null);
        assert_eq!(label(&admin, "own").await, (json!("true"), json!("1")));
        assert_eq!(label(&admin, "other").await, (json!("true"), json!("2")));
        assert_eq!(label(&admin, "gone").await, none);
        assert_eq!(label(&admin, "former-name").await, none);
        assert_eq!(label(&admin, "by-hand").await, (json!(""), Value::Null));
        let gone = node(&admin, "gone").await;
        assert_eq!(gone["metadata"]["labels"]["disk"], "ssd");
    }

    #[tokio::test]
    async fn a_node_claimed_since_it_was_read_keeps_its_label() {
        let (admin, client) = clients().await;
        register(&admin, "a", &json!({})).await;
        claim(&client, "a", "3", true).await.unwrap();
        let before = all_nodes(&client).await;
        claim(&client, "a", "4", true).await.unwrap();
        withdraw(&client, &before, None, &servers("1", &["1"]))
            .await
            .unwrap();
        assert_eq!(label(&admin, "a").await, (json!("true"), json!("4")));
    }

    async fn becomes(admin: &InProcess, name: &str, wanted: &(Value, Value)) {
        let labelled = async {
            while label(admin, name).await != *wanted {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), labelled)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_server_alone_labels_its_node_once_it_registers() {
        let (admin, client) = clients().await;
        let taken_over = json!({"annotations": {SET_BY: ALONE}, "labels": {LABEL: "true"}});
        register(&admin, "b", &taken_over).await;
        let own = Some("a".to_owned());
        let running = tokio::spawn(run(Arc::new(client), own, ControlPlane::Alone));
        becomes(&admin, "b", &(Value::Null, Value::Null)).await;
        register(&admin, "a", &json!({})).await;
        becomes(&admin, "a", &(json!("true"), json!(ALONE))).await;
        running.abort();
    }
}
