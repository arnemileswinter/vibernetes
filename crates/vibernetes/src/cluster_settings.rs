//! What every node has to be told alike, published where nodes read it: the pod ranges of
//! the cluster, and the parts of the pod network that are turned off. A node is told its
//! own by flags, before it knows a cluster; one that was told otherwise routes and filters
//! its pods' traffic wrongly and says so.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde_json::{Value, json};
use tokio::sync::watch;
use tracing::{error, warn};
use v8s_api::cidr::Cidr;
use v8s_api::client::{Client, Patch, PatchType, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::time::MicroTime;

use crate::Error;
use crate::pod_network::Disabled;

const MANAGER: &str = "vibernetes-cluster-cidr";
const NAMESPACE: &str = "kube-system";
const SETTINGS: &str = "kubelet-config";
const KEY: &str = "cluster-cidr";
const DISABLED_KEY: &str = "pod-network-disabled";
/// How often a node compares, and repeats that it differs.
const COMPARE: Duration = Duration::from_secs(600);
const RETRY: Duration = Duration::from_secs(30);

static EVENTS: GroupVersionResource =
    GroupVersionResource::from_static("events.k8s.io", "v1", "events");

fn target() -> ResourceRef {
    let config_maps = GroupVersionResource::from_static("", "v1", "configmaps");
    ResourceRef::namespaced(config_maps, NAMESPACE, SETTINGS)
}

fn text(ranges: &[Cidr]) -> String {
    let ranges: Vec<String> = ranges.iter().map(ToString::to_string).collect();
    ranges.join(",")
}

fn settings(ranges: &[Cidr], disabled: Disabled) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": SETTINGS, "namespace": NAMESPACE},
        "data": {KEY: text(ranges), DISABLED_KEY: disabled.to_string()},
    })
}

/// Tells the nodes the pod ranges the controllers of this server give out, and what it was
/// told to turn off.
///
/// # Errors
/// When the API refuses it.
pub async fn publish(
    client: &dyn Client,
    ranges: &[Cidr],
    disabled: Disabled,
) -> Result<(), Error> {
    let options = WriteOptions {
        field_manager: Some(MANAGER.to_owned()),
        ..WriteOptions::default()
    };
    let patch = Patch {
        patch_type: PatchType::Apply,
        body: Bytes::from(settings(ranges, disabled).to_string()),
        force: true,
    };
    let published = client.patch(&target(), patch, &options).await;
    published
        .map(drop)
        .map_err(|status| format!("the settings for the nodes: {status}").into())
}

/// The ranges the cluster publishes when they are others than `own`, in whatever order.
fn differing(config_map: &Value, own: &[Cidr]) -> Option<String> {
    let published = config_map["data"][KEY].as_str()?;
    let ranges: Vec<Cidr> = published
        .split(',')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    let same = ranges.len() == own.len() && ranges.iter().all(|range| own.contains(range));
    (!same).then(|| published.to_owned())
}

/// What the cluster turned off when it is not `own`. A server that says nothing knows none
/// of the switches.
fn differently_disabled(config_map: &Value, own: Disabled) -> Option<String> {
    let nothing = Disabled::default().to_string();
    let published = config_map["data"][DISABLED_KEY].as_str();
    let published = published.unwrap_or(&nothing);
    (published != own.to_string()).then(|| published.to_owned())
}

/// Where [`compare`] tells why this node is not ready. One that has something turned off is
/// not until it is known that the cluster has as well.
pub fn mismatch(disabled: Disabled) -> watch::Sender<Option<String>> {
    let unknown = disabled != Disabled::default();
    watch::Sender::new(
        unknown.then(|| {
            format!("this node has {disabled}, and whether the cluster has is not known yet")
        }),
    )
}

async fn report(client: &dyn Client, node: &str, reason: &str, note: &str) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let time = MicroTime::from_unix(
        i64::try_from(now.as_secs()).unwrap_or(i64::MAX),
        now.subsec_nanos(),
    );
    // Events about nodes are kept in the namespace `default`.
    let event = json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {
            "namespace": "default",
            "name": format!("{node}.{:x}", now.as_nanos()),
        },
        "regarding": {"apiVersion": "v1", "kind": "Node", "name": node},
        "type": "Warning",
        "reason": reason,
        "action": "Starting",
        "note": note,
        "eventTime": time.to_string(),
        "reportingController": "vibernetes-agent",
        "reportingInstance": node,
    });
    let scope = ResourceScope::namespaced(EVENTS.clone(), "default");
    let created = client
        .create(
            &scope,
            Bytes::from(event.to_string()),
            &WriteOptions::default(),
        )
        .await;
    if let Err(status) = created {
        warn!(%status, "the difference from the cluster is not recorded as an event");
    }
}

/// Compares the pod ranges `own` this node was started with, and what it was told to turn
/// off, to the cluster's and reports a difference in the log and as an event about the
/// node, and of what is turned off in `mismatch` too. Never returns.
pub async fn compare(
    client: &dyn Client,
    node: &str,
    own: &[Cidr],
    disabled: Disabled,
    mismatch: &watch::Sender<Option<String>>,
) {
    let mut reported = None;
    let mut reported_disabled = None;
    loop {
        let Ok(object) = client.get(&target()).await else {
            tokio::time::sleep(RETRY).await;
            continue;
        };
        let config_map = object.decode::<Value>().unwrap_or_default();
        let differs = differing(&config_map, own);
        if let Some(cluster) = &differs {
            let note = format!(
                "This node runs with --cluster-cidr={} and the cluster's pods have addresses of \
                 {cluster}: pods of this node and of others do not reach each other as they \
                 should. Start the node with --cluster-cidr={cluster}.",
                text(own)
            );
            error!("{note}");
            if reported != differs {
                report(client, node, "ClusterCIDRMismatch", &note).await;
            }
        }
        reported = differs;
        let differs = differently_disabled(&config_map, disabled);
        let note = differs.as_ref().map(|cluster| {
            format!(
                "Of --disable-pod-network, --disable-network-policy and --disable-service-proxy \
                 this node has {disabled} and the cluster {cluster}: pods of this node and of \
                 others may not reach each other, and network policies may not be enforced \
                 here. Start every node and server with the same."
            )
        });
        mismatch.send_replace(note.clone());
        if let Some(note) = note.filter(|_| reported_disabled != differs) {
            error!("{note}");
            report(client, node, "PodNetworkMismatch", &note).await;
        }
        // The node is ready again soon after the cluster agrees.
        let again = if differs.is_some() { RETRY } else { COMPARE };
        reported_disabled = differs;
        tokio::time::sleep(again).await;
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::client::ListOptions;
    use v8s_api::client::fake::FakeClient;

    use super::*;

    fn ranges(texts: &[&str]) -> Vec<Cidr> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn only_other_ranges_differ() {
        let cluster = settings(
            &ranges(&["10.42.0.0/16", "fd00:42::/48"]),
            Disabled::default(),
        );
        let same = ranges(&["fd00:42::/48", "10.42.0.0/16"]);
        assert_eq!(differing(&cluster, &same), None);
        for other in [
            &["10.42.0.0/16"][..],
            &["10.42.0.0/17", "fd00:42::/48"],
            &["10.42.0.0/16", "10.42.0.0/16"],
        ] {
            let said = differing(&cluster, &ranges(other));
            assert_eq!(said.as_deref(), Some("10.42.0.0/16,fd00:42::/48"));
        }
        // A cluster that does not tell is not held against the node.
        assert_eq!(differing(&json!({"data": {"kubelet": "{}"}}), &same), None);
        assert_eq!(differing(&Value::Null, &same), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_told_otherwise_says_so_once_where_an_operator_looks() {
        let client = FakeClient::new();
        let scope = ResourceScope::namespaced(target().gvr, NAMESPACE);
        let cluster = settings(&ranges(&["10.42.0.0/16"]), Disabled::default());
        let body = Bytes::from(cluster.to_string());
        client
            .create(&scope, body, &WriteOptions::default())
            .await
            .unwrap();
        let told = mismatch(Disabled::default());
        let events = async |own: &[&str], disabled: Disabled| {
            let own = ranges(own);
            let compared = compare(&client, "n1", &own, disabled, &told);
            let _ = tokio::time::timeout(COMPARE * 3, compared).await;
            let scope = ResourceScope::namespaced(EVENTS.clone(), "default");
            let listed = client.list(&scope, &ListOptions::default()).await.unwrap();
            listed
                .items
                .iter()
                .map(|event| event.decode::<Value>().unwrap())
                .collect::<Vec<_>>()
        };
        let nothing = Disabled::default();
        assert!(events(&["10.42.0.0/16"], nothing).await.is_empty());
        let said = events(&["10.0.0.0/8"], nothing).await;
        assert_eq!(said.len(), 1);
        assert_eq!(said[0]["regarding"]["name"], "n1");
        let note = said[0]["note"].as_str().unwrap();
        assert!(note.contains("--cluster-cidr=10.42.0.0/16"), "{note}");

        assert_eq!(*told.borrow(), None, "ready all the same");

        let disabled = Disabled {
            service_proxy: true,
            ..nothing
        };
        assert!(mismatch(disabled).borrow().is_some());
        let said = events(&["10.42.0.0/16"], disabled).await;
        assert_eq!(said.len(), 2);
        let of_parts = said
            .iter()
            .find(|event| event["reason"] == "PodNetworkMismatch");
        let note = of_parts.unwrap()["note"].as_str().unwrap();
        assert!(
            note.contains("this node has disable-service-proxy and the cluster none"),
            "{note}"
        );
        assert_eq!(told.borrow().as_deref(), Some(note));

        let cluster = settings(&ranges(&["10.42.0.0/16"]), disabled);
        let body = Patch::merge(cluster.to_string());
        let options = WriteOptions::default();
        client.patch(&target(), body, &options).await.unwrap();
        assert_eq!(events(&["10.42.0.0/16"], disabled).await.len(), 2);
        assert_eq!(*told.borrow(), None);
    }

    #[test]
    fn a_server_that_knows_no_switches_has_nothing_turned_off() {
        let before = json!({"data": {KEY: "10.42.0.0/16"}});
        let nothing = Disabled::default();
        assert_eq!(differently_disabled(&before, nothing), None);
        let disabled = Disabled {
            policy: true,
            ..nothing
        };
        let cluster = differently_disabled(&before, disabled);
        assert_eq!(cluster.as_deref(), Some("none"));
    }
}
