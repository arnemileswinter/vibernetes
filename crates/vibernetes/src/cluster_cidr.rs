//! The pod ranges of the cluster, published where nodes read them. A node is told its
//! own by a flag, before it knows a cluster; one that was told others routes and filters
//! its pods' traffic wrongly and says so.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde_json::{Value, json};
use tracing::{error, warn};
use v8s_api::cidr::Cidr;
use v8s_api::client::{Client, Patch, PatchType, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::time::MicroTime;

use crate::Error;

const MANAGER: &str = "vibernetes-cluster-cidr";
const NAMESPACE: &str = "kube-system";
const SETTINGS: &str = "kubelet-config";
const KEY: &str = "cluster-cidr";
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

fn settings(ranges: &[Cidr]) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": SETTINGS, "namespace": NAMESPACE},
        "data": {KEY: text(ranges)},
    })
}

/// Tells the nodes the pod ranges the controllers of this server give out.
///
/// # Errors
/// When the API refuses it.
pub async fn publish(client: &dyn Client, ranges: &[Cidr]) -> Result<(), Error> {
    let options = WriteOptions {
        field_manager: Some(MANAGER.to_owned()),
        ..WriteOptions::default()
    };
    let patch = Patch {
        patch_type: PatchType::Apply,
        body: Bytes::from(settings(ranges).to_string()),
        force: true,
    };
    let published = client.patch(&target(), patch, &options).await;
    published
        .map(drop)
        .map_err(|status| format!("the pod ranges for the nodes: {status}").into())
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

async fn report(client: &dyn Client, node: &str, note: &str) {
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
        "reason": "ClusterCIDRMismatch",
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
        warn!(%status, "the difference of the pod ranges is not recorded as an event");
    }
}

/// Compares the pod ranges `own` this node was started with to the cluster's and reports
/// a difference in the log and as an event about the node. Never returns.
pub async fn compare(client: &dyn Client, node: &str, own: &[Cidr]) {
    let mut reported = None;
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
                report(client, node, &note).await;
            }
        }
        reported = differs;
        tokio::time::sleep(COMPARE).await;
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
        let cluster = settings(&ranges(&["10.42.0.0/16", "fd00:42::/48"]));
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
    async fn a_node_with_other_ranges_says_so_once_where_an_operator_looks() {
        let client = FakeClient::new();
        let scope = ResourceScope::namespaced(target().gvr, NAMESPACE);
        let body = Bytes::from(settings(&ranges(&["10.42.0.0/16"])).to_string());
        client
            .create(&scope, body, &WriteOptions::default())
            .await
            .unwrap();
        let events = async |own: &[&str]| {
            let own = ranges(own);
            let compared = compare(&client, "n1", &own);
            let _ = tokio::time::timeout(COMPARE * 3, compared).await;
            let scope = ResourceScope::namespaced(EVENTS.clone(), "default");
            let listed = client.list(&scope, &ListOptions::default()).await.unwrap();
            listed
                .items
                .iter()
                .map(|event| event.decode::<Value>().unwrap())
                .collect::<Vec<_>>()
        };
        assert!(events(&["10.42.0.0/16"]).await.is_empty());
        let said = events(&["10.0.0.0/8"]).await;
        assert_eq!(said.len(), 1);
        assert_eq!(said[0]["regarding"]["name"], "n1");
        let note = said[0]["note"].as_str().unwrap();
        assert!(note.contains("--cluster-cidr=10.42.0.0/16"), "{note}");
    }
}
