use serde_json::{Value, json};

use super::*;
use crate::framework::testing::Harness;

#[test]
fn the_ttl_follows_the_size_of_the_cluster_with_hysteresis() {
    let mut size = ClusterSize::default();
    let mut seen = Vec::new();
    for _ in 0..2001 {
        size.grow();
        if seen
            .last()
            .is_none_or(|(_, ttl)| *ttl != size.ttl_seconds())
        {
            seen.push((size.nodes, size.ttl_seconds()));
        }
    }
    assert_eq!(
        seen,
        [(1, 0), (101, 15), (501, 30), (1001, 60), (2001, 300)]
    );
    seen.clear();
    for _ in 0..2001 {
        size.shrink();
        if seen
            .last()
            .is_none_or(|(_, ttl)| *ttl != size.ttl_seconds())
        {
            seen.push((size.nodes, size.ttl_seconds()));
        }
    }
    assert_eq!(
        seen,
        [(2000, 300), (1799, 60), (899, 30), (449, 15), (89, 0)]
    );
}

async fn ttl(h: &Harness, name: &str) -> Value {
    let node: Value = h.get(&NODES, "", name).await;
    node["metadata"]["annotations"][TTL_ANNOTATION].clone()
}

#[tokio::test(start_paused = true)]
async fn nodes_are_annotated_and_corrected() {
    let mut h = Harness::new();
    h.start(NodeTtlController::new(&h.ctx));
    let node = |name: &str, annotations: Value| {
        json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {"name": name, "annotations": annotations},
        })
    };
    h.create(&NODES, "", &node("plain", json!({"kept": "yes"})))
        .await;
    h.create(&NODES, "", &node("wrong", json!({TTL_ANNOTATION: "15"})))
        .await;
    h.create(
        &NODES,
        "",
        &node("garbage", json!({TTL_ANNOTATION: "soon"})),
    )
    .await;
    h.settle().await;
    for name in ["plain", "wrong", "garbage"] {
        assert_eq!(ttl(&h, name).await, "0", "{name}");
    }
    let plain: Value = h.get(&NODES, "", "plain").await;
    assert_eq!(plain["metadata"]["annotations"]["kept"], "yes");

    // Nothing is written once the annotation is right.
    let patch = json!({"metadata": {"labels": {"a": "b"}}});
    let version = h.patch(&NODES, "", "plain", &patch).await;
    h.settle().await;
    let settled = h.try_get(&NODES, "", "plain").await.unwrap();
    assert_eq!(settled.meta.resource_version, version.meta.resource_version);
    h.stop().await;
}
