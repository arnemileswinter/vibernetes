use serde_json::{Value, json};

use super::*;
use crate::framework::testing::{Harness, START};

const NS: &str = "default";

fn start() -> Harness {
    let mut h = Harness::new();
    let controller = DeviceTaintEvictionController::new(&h.ctx);
    h.start(controller.rules());
    h.start(controller);
    h
}

fn at(offset: i64) -> String {
    Time(Timestamp::from_second(START + offset).unwrap())
        .0
        .to_string()
}

fn no_execute(added: i64) -> Value {
    json!({"key": "example.com/broken", "value": "yes", "effect": "NoExecute", "timeAdded": at(added)})
}

fn slice(name: &str, generation: i64, taints: &[Value]) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceSlice",
        "metadata": {"name": name},
        "spec": {
            "driver": "gpu.example",
            "nodeName": "node-1",
            "pool": {"name": "node-1", "generation": generation, "resourceSliceCount": 1},
            "devices": [{"name": "gpu-0", "taints": taints}, {"name": "gpu-1"}],
        },
    })
}

fn rule(name: &str, effect: &str) -> Value {
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "DeviceTaintRule",
        "metadata": {"name": name},
        "spec": {
            "deviceSelector": {"driver": "gpu.example"},
            "taint": {"key": "example.com/maintenance", "effect": effect, "timeAdded": at(0)},
        },
    })
}

/// A pod on a node, with a finalizer so that it stays visible after its eviction.
async fn pod(h: &Harness, name: &str, node: &str) -> Object {
    let mut body = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "finalizers": ["example.com/keep"]},
        "spec": {
            "containers": [{"name": "main", "image": "registry.example/app:1"}],
            "resourceClaims": [{"name": "gpu", "resourceClaimName": format!("{name}-gpu")}],
        },
    });
    if !node.is_empty() {
        body["spec"]["nodeName"] = node.into();
    }
    h.create(&PODS, NS, &body).await
}

/// The claim of [`pod`], allocated `gpu-0` and reserved for the pod.
async fn claim(h: &Harness, pod: &Object, tolerations: &Value) {
    let body = json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaim",
        "metadata": {"name": format!("{}-gpu", pod.meta.name)},
        "spec": {"devices": {"requests": [{"name": "req-0", "exactly": {"deviceClassName": "gpu"}}]}},
        "status": {
            "allocation": {"devices": {"results": [{
                "request": "req-0", "driver": "gpu.example", "pool": "node-1", "device": "gpu-0",
                "tolerations": tolerations,
            }]}},
            "reservedFor": [{"resource": "pods", "name": &*pod.meta.name, "uid": &*pod.meta.uid}],
        },
    });
    h.create(&RESOURCE_CLAIMS, NS, &body).await;
}

async fn evicted(h: &Harness, name: &str) -> bool {
    let pod: Value = h.get(&PODS, NS, name).await;
    let marked = pod["status"]["conditions"]
        .as_array()
        .is_some_and(|conditions| {
            conditions.iter().any(|condition| {
                condition["type"] == "DisruptionTarget"
                    && condition["status"] == "True"
                    && condition["reason"] == "DeletionByDeviceTaintManager"
                    && condition["message"]
                        == "Device Taint manager: deleting due to NoExecute taint"
            })
        });
    let deleting = !pod["metadata"]["deletionTimestamp"].is_null();
    assert_eq!(marked, deleting, "{pod}");
    deleting
}

async fn messages(h: &Harness) -> Vec<String> {
    h.events()
        .await
        .into_iter()
        .filter(|(reason, _)| reason == "DeviceTaintManagerEviction")
        .map(|(_, message)| message)
        .collect()
}

async fn condition(h: &Harness, rule: &str) -> Value {
    let rule: Value = h.get(&DEVICE_TAINT_RULES, "", rule).await;
    let mut condition = rule["status"]["conditions"][0].clone();
    if let Some(fields) = condition.as_object_mut() {
        fields.remove("lastTransitionTime");
        fields.remove("observedGeneration");
    }
    condition
}

async fn settle(h: &Harness) {
    for _ in 0..3 {
        h.settle().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_pod_on_an_untainted_device_stays() {
    let h = start();
    h.create(&RESOURCE_SLICES, "", &slice("slice", 1, &[]))
        .await;
    let user = pod(&h, "user", "node-1").await;
    claim(&h, &user, &json!([])).await;
    settle(&h).await;
    assert!(!evicted(&h, "user").await);
    assert!(messages(&h).await.is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_pod_on_a_tainted_device_is_evicted() {
    let h = start();
    let user = pod(&h, "user", "node-1").await;
    claim(&h, &user, &json!([])).await;
    settle(&h).await;
    h.create(&RESOURCE_SLICES, "", &slice("slice", 1, &[no_execute(0)]))
        .await;
    settle(&h).await;
    assert!(evicted(&h, "user").await);
    assert_eq!(messages(&h).await, ["Marking for deletion"]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn other_effects_and_other_devices_evict_nobody() {
    let h = start();
    let mut other = slice("slice", 1, &[]);
    other["spec"]["devices"][0]["taints"] =
        json!([{"key": "example.com/broken", "effect": "NoSchedule", "timeAdded": at(0)}]);
    other["spec"]["devices"][1]["taints"] = json!([no_execute(0)]);
    h.create(&RESOURCE_SLICES, "", &other).await;
    let user = pod(&h, "user", "node-1").await;
    claim(&h, &user, &json!([])).await;
    settle(&h).await;
    assert!(!evicted(&h, "user").await);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn only_bound_pods_the_claim_is_reserved_for_are_evicted() {
    let h = start();
    h.create(&RESOURCE_SLICES, "", &slice("slice", 1, &[no_execute(0)]))
        .await;
    let pending = pod(&h, "pending", "").await;
    claim(&h, &pending, &json!([])).await;
    let stranger = pod(&h, "stranger", "node-1").await;
    claim(&h, &stranger, &json!([])).await;
    h.patch(
        &RESOURCE_CLAIMS,
        NS,
        "stranger-gpu",
        &json!({"status": {"reservedFor": [{"resource": "pods", "name": "stranger", "uid": "other"}]}}),
    )
    .await;
    settle(&h).await;
    assert!(!evicted(&h, "pending").await);
    assert!(!evicted(&h, "stranger").await);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_toleration_without_a_time_limit_keeps_the_pod() {
    let h = start();
    h.create(&RESOURCE_SLICES, "", &slice("slice", 1, &[no_execute(0)]))
        .await;
    let user = pod(&h, "user", "node-1").await;
    let tolerations = json!([
        {"key": "example.com/broken", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 5},
        {"key": "example.com/broken", "operator": "Equal", "value": "yes"},
    ]);
    claim(&h, &user, &tolerations).await;
    h.advance(Duration::from_secs(60)).await;
    assert!(!evicted(&h, "user").await);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_tolerated_taint_evicts_when_the_shortest_time_is_over() {
    let h = start();
    h.create(&RESOURCE_SLICES, "", &slice("slice", 1, &[no_execute(0)]))
        .await;
    let user = pod(&h, "user", "node-1").await;
    let tolerations = json!([
        {"operator": "Exists", "tolerationSeconds": 300},
        {"key": "example.com/broken", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 60},
        {"key": "example.com/other", "operator": "Exists", "tolerationSeconds": 1},
        {"key": "example.com/broken", "operator": "Exists", "effect": "NoSchedule"},
    ]);
    claim(&h, &user, &tolerations).await;
    h.advance(Duration::from_secs(50)).await;
    assert!(!evicted(&h, "user").await);
    h.advance(Duration::from_secs(15)).await;
    assert!(evicted(&h, "user").await);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_taint_removed_in_time_cancels_the_eviction() {
    let h = start();
    h.create(&RESOURCE_SLICES, "", &slice("slice", 1, &[no_execute(0)]))
        .await;
    let user = pod(&h, "user", "node-1").await;
    claim(
        &h,
        &user,
        &json!([{"operator": "Exists", "tolerationSeconds": 60}]),
    )
    .await;
    h.advance(Duration::from_secs(10)).await;
    h.patch(
        &RESOURCE_SLICES,
        "",
        "slice",
        &json!({"spec": slice("slice", 1, &[])["spec"]}),
    )
    .await;
    h.advance(Duration::from_secs(120)).await;
    assert!(!evicted(&h, "user").await);
    assert_eq!(messages(&h).await, ["Cancelling deletion"]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn taints_of_a_superseded_pool_generation_do_not_count() {
    let h = start();
    h.create(&RESOURCE_SLICES, "", &slice("old", 1, &[no_execute(0)]))
        .await;
    h.create(&RESOURCE_SLICES, "", &slice("new", 2, &[])).await;
    let user = pod(&h, "user", "node-1").await;
    claim(&h, &user, &json!([])).await;
    settle(&h).await;
    assert!(!evicted(&h, "user").await);

    h.delete(&RESOURCE_SLICES, "", "new").await;
    settle(&h).await;
    assert!(evicted(&h, "user").await);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_rule_evicts_the_pods_on_the_devices_it_selects_and_reports_it() {
    let h = start();
    h.create(&RESOURCE_SLICES, "", &slice("slice", 1, &[]))
        .await;
    let user = pod(&h, "user", "node-1").await;
    claim(&h, &user, &json!([])).await;
    let tolerant = pod(&h, "tolerant", "node-1").await;
    claim(
        &h,
        &tolerant,
        &json!([{"operator": "Exists", "tolerationSeconds": 120}]),
    )
    .await;
    settle(&h).await;

    h.create(&DEVICE_TAINT_RULES, "", &rule("maintenance", "NoExecute"))
        .await;
    settle(&h).await;
    assert!(evicted(&h, "user").await);
    assert!(!evicted(&h, "tolerant").await);
    h.advance(Duration::from_secs(30)).await;
    assert_eq!(
        condition(&h, "maintenance").await,
        json!({
            "type": "EvictionInProgress", "status": "True", "reason": "PodsPendingEviction",
            "message": "1 pod needs to be evicted in 1 namespace. \
                        1 pod evicted since starting the controller.",
        })
    );

    h.advance(Duration::from_secs(120)).await;
    assert!(evicted(&h, "tolerant").await);
    assert_eq!(
        condition(&h, "maintenance").await,
        json!({
            "type": "EvictionInProgress", "status": "False", "reason": "Completed",
            "message": "2 pods evicted since starting the controller.",
        })
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_rule_that_selects_other_devices_or_none_evicts_nobody() {
    let h = start();
    let user = pod(&h, "user", "node-1").await;
    claim(&h, &user, &json!([])).await;
    let mut elsewhere = rule("elsewhere", "NoExecute");
    elsewhere["spec"]["deviceSelector"] = json!({"driver": "gpu.example", "device": "gpu-1"});
    h.create(&DEVICE_TAINT_RULES, "", &elsewhere).await;
    let mut nothing = rule("nothing", "NoExecute");
    nothing["spec"]
        .as_object_mut()
        .unwrap()
        .remove("deviceSelector");
    h.create(&DEVICE_TAINT_RULES, "", &nothing).await;
    settle(&h).await;
    assert!(!evicted(&h, "user").await);
    assert_eq!(
        condition(&h, "nothing").await,
        json!({"type": "EvictionInProgress", "status": "False", "reason": "NotStarted", "message": ""})
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_rule_without_effect_reports_what_it_would_do() {
    let h = start();
    h.create(&RESOURCE_SLICES, "", &slice("slice", 1, &[]))
        .await;
    let user = pod(&h, "user", "node-1").await;
    claim(&h, &user, &json!([])).await;
    settle(&h).await;
    h.create(&DEVICE_TAINT_RULES, "", &rule("dry-run", "None"))
        .await;
    settle(&h).await;
    assert!(!evicted(&h, "user").await);
    assert_eq!(
        condition(&h, "dry-run").await,
        json!({
            "type": "EvictionInProgress", "status": "False", "reason": "NoEffect",
            "message": "2 published devices selected. 1 allocated device selected. 1 pod would \
                        be evicted in 1 namespace if the effect was NoExecute. This information \
                        will not be updated again. Recreate the DeviceTaintRule to trigger an \
                        update.",
        })
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_rule_with_another_effect_says_so() {
    let h = start();
    h.create(&DEVICE_TAINT_RULES, "", &rule("keep-out", "NoSchedule"))
        .await;
    settle(&h).await;
    assert_eq!(
        condition(&h, "keep-out").await,
        json!({
            "type": "EvictionInProgress", "status": "False", "reason": "OtherEffect",
            "message": "Eviction only happens for the NoExecute effect.",
        })
    );
    h.stop().await;
}

#[test]
fn a_taint_without_a_time_counts_from_the_creation_of_its_object() {
    let body = json!({
        "apiVersion": "resource.k8s.io/v1", "kind": "DeviceTaintRule",
        "metadata": {"name": "r", "uid": "u", "creationTimestamp": at(7)},
        "spec": {"deviceSelector": {}, "taint": {"key": "k", "effect": "NoExecute"}},
    });
    let rule = Rule::of(&Object::from_bytes(Bytes::from(body.to_string())).unwrap()).unwrap();
    let claim: Claim = serde_json::from_value(json!({"status": {"allocation": {"devices": {"results": [
        {"driver": "d", "pool": "p", "device": "x", "tolerations": [{"operator": "Exists", "tolerationSeconds": 3}]},
    ]}}}}))
    .unwrap();
    let eviction = claim_eviction(&claim, &BTreeMap::new(), &[rule]).unwrap();
    assert_eq!(eviction.when, Timestamp::from_second(START + 10).unwrap());
}
