use serde_json::json;
use v8s_api::ident::GroupResource;
use v8s_api::status::Status as ApiStatus;

use super::*;
use crate::framework::resource::EVENTS;
use crate::framework::testing::Harness;

const NS: &str = "ns";
const V1: &str = "registry.example/agent:1";
const V2: &str = "registry.example/agent:2";
const V3: &str = "registry.example/agent:3";

fn node(name: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": name}})
}

fn tainted_node(name: &str, taints: &Value) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Node",
        "metadata": {"name": name},
        "spec": {"taints": taints},
    })
}

fn template(image: &str) -> Value {
    json!({
        "metadata": {"labels": {"app": "agent"}},
        "spec": {"containers": [{"name": "main", "image": image}]},
    })
}

/// A DaemonSet named `agent` as the API server stores it, defaults filled in.
fn daemon_set(image: &str) -> Value {
    json!({
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {"name": "agent", "namespace": NS},
        "spec": {
            "selector": {"matchLabels": {"app": "agent"}},
            "template": template(image),
            "updateStrategy": {
                "type": "RollingUpdate",
                "rollingUpdate": {"maxUnavailable": 1, "maxSurge": 0},
            },
            "minReadySeconds": 0,
            "revisionHistoryLimit": 10,
        },
    })
}

fn image_patch(image: &str) -> Value {
    json!({"spec": {"template": {"spec": {"containers": [{"name": "main", "image": image}]}}}})
}

async fn start(nodes: &[&str]) -> Harness {
    let mut h = Harness::new();
    for name in nodes {
        h.create(&NODES, "", &node(name)).await;
    }
    h.start(DaemonSetController::new(&h.ctx));
    h.settle().await;
    h
}

fn typed(pod: &Value) -> Pod {
    serde_json::from_value(pod.clone()).unwrap()
}

fn name(object: &Value) -> &str {
    object["metadata"]["name"].as_str().unwrap()
}

fn image(pod: &Value) -> &str {
    pod["spec"]["containers"][0]["image"].as_str().unwrap()
}

fn hash_label(object: &Value) -> &str {
    object["metadata"]["labels"][UNIQUE_LABEL]
        .as_str()
        .unwrap_or_default()
}

async fn pods(h: &Harness) -> Vec<Value> {
    h.list_as(&PODS, NS).await
}

/// The pods that are not being deleted, by the node they are on or meant for.
async fn pods_by_node(h: &Harness) -> BTreeMap<String, Vec<Value>> {
    let mut by_node: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for pod in pods(h).await {
        if !pod["metadata"]["deletionTimestamp"].is_null() {
            continue;
        }
        let node = pod::target_node_name(&typed(&pod))
            .expect("a daemon pod names its node")
            .to_owned();
        by_node.entry(node).or_default().push(pod);
    }
    by_node
}

async fn nodes_with_pods(h: &Harness) -> Vec<String> {
    pods_by_node(h).await.into_keys().collect()
}

/// Scheduler and kubelet: binds every new pod to the node its affinity names and reports
/// it running and ready. Returns how many.
async fn kubelet(h: &Harness) -> usize {
    let mut started = 0;
    for pod in pods(h).await {
        let phase = pod["status"]["phase"].as_str().unwrap_or_default();
        if !(phase.is_empty() || phase == "Pending")
            || !pod["metadata"]["deletionTimestamp"].is_null()
        {
            continue;
        }
        if pod["spec"]["nodeName"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
        {
            let node = pod::target_node_name(&typed(&pod)).unwrap().to_owned();
            h.patch(&PODS, NS, name(&pod), &json!({"spec": {"nodeName": node}}))
                .await;
        }
        h.run_pod(NS, name(&pod)).await;
        started += 1;
    }
    started
}

/// Lets controller and kubelet work until neither has anything left to do.
async fn converge(h: &Harness) {
    for _ in 0..50 {
        h.settle().await;
        if kubelet(h).await == 0 {
            h.settle().await;
            if kubelet(h).await == 0 {
                return;
            }
        }
    }
    panic!("no rest after 50 rounds");
}

async fn status(h: &Harness) -> Value {
    let set: Value = h.get(&DAEMON_SETS, NS, "agent").await;
    set["status"].clone()
}

/// desired, current, ready, updated, available, unavailable, misscheduled
async fn numbers(h: &Harness) -> [i64; 7] {
    let status = status(h).await;
    [
        "desiredNumberScheduled",
        "currentNumberScheduled",
        "numberReady",
        "updatedNumberScheduled",
        "numberAvailable",
        "numberUnavailable",
        "numberMisscheduled",
    ]
    .map(|field| status[field].as_i64().unwrap_or(0))
}

/// The set's revisions, oldest first.
async fn revisions(h: &Harness) -> Vec<Value> {
    let mut revisions: Vec<Value> = h.list_as(&CONTROLLER_REVISIONS, NS).await;
    revisions.sort_by_key(|revision| revision["revision"].as_i64());
    revisions
}

async fn events(h: &Harness, reason: &str) -> Vec<String> {
    h.events()
        .await
        .into_iter()
        .filter(|(r, _)| r == reason)
        .map(|(_, message)| message)
        .collect()
}

#[tokio::test(start_paused = true)]
async fn every_node_gets_one_pod_pinned_to_it() {
    let h = start(&["node-1", "node-2", "node-3"]).await;
    h.create(&DAEMON_SETS, NS, &daemon_set(V1)).await;
    h.settle().await;

    let by_node = pods_by_node(&h).await;
    assert_eq!(nodes_with_pods(&h).await, ["node-1", "node-2", "node-3"]);
    let revisions_now = revisions(&h).await;
    assert_eq!(revisions_now.len(), 1);
    let revision = &revisions_now[0];
    let hash = hash_label(revision).to_owned();
    assert!(!hash.is_empty());
    assert_eq!(name(revision), format!("agent-{hash}"));
    assert_eq!(revision["revision"], 1);
    assert_eq!(revision["metadata"]["labels"]["app"], "agent");
    assert_eq!(
        revision["metadata"]["ownerReferences"][0]["kind"],
        "DaemonSet"
    );
    assert_eq!(
        revision["data"],
        json!({"spec": {"template": {
            "$patch": "replace",
            "metadata": {"labels": {"app": "agent"}},
            "spec": {"containers": [{"name": "main", "image": V1}]},
        }}})
    );

    for (node, on_node) in &by_node {
        assert_eq!(on_node.len(), 1);
        let pod = &on_node[0];
        // The scheduler binds the pod; the affinity leaves it one node to choose.
        assert!(pod["spec"].get("nodeName").is_none());
        assert_eq!(
            pod["spec"]["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"],
            json!({"nodeSelectorTerms": [{"matchFields": [
                {"key": "metadata.name", "operator": "In", "values": [node]},
            ]}]})
        );
        assert_eq!(pod["metadata"]["generateName"], "agent-");
        assert_eq!(
            pod["metadata"]["labels"],
            json!({"app": "agent", "controller-revision-hash": hash})
        );
        let owner = &pod["metadata"]["ownerReferences"][0];
        assert_eq!(
            (&owner["kind"], &owner["controller"]),
            (&json!("DaemonSet"), &json!(true))
        );
        let tolerated: Vec<&str> = pod["spec"]["tolerations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|toleration| toleration["key"].as_str().unwrap())
            .collect();
        assert_eq!(
            tolerated,
            [
                "node.kubernetes.io/not-ready",
                "node.kubernetes.io/unreachable",
                "node.kubernetes.io/disk-pressure",
                "node.kubernetes.io/memory-pressure",
                "node.kubernetes.io/pid-pressure",
                "node.kubernetes.io/unschedulable",
            ]
        );
    }
    assert_eq!(numbers(&h).await, [3, 3, 0, 3, 0, 3, 0]);
    assert_eq!(status(&h).await["observedGeneration"], 1);
    assert_eq!(events(&h, "SuccessfulCreate").await.len(), 3);

    converge(&h).await;
    assert_eq!(numbers(&h).await, [3, 3, 3, 3, 3, 0, 0]);
    assert_eq!(pods(&h).await.len(), 3);

    // A pod that goes is replaced, a new node gets a pod, and a node that goes is forgotten.
    let victim = name(&by_node["node-2"][0]).to_owned();
    h.delete(&PODS, NS, &victim).await;
    h.create(&NODES, "", &node("node-4")).await;
    converge(&h).await;
    assert_eq!(
        nodes_with_pods(&h).await,
        ["node-1", "node-2", "node-3", "node-4"]
    );
    assert_ne!(name(&pods_by_node(&h).await["node-2"][0]), victim);
    assert_eq!(numbers(&h).await, [4, 4, 4, 4, 4, 0, 0]);
    h.delete(&NODES, "", "node-4").await;
    h.settle().await;
    assert_eq!(numbers(&h).await, [3, 3, 3, 3, 3, 0, 0]);
    assert_eq!(revisions(&h).await.len(), 1);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn pods_follow_node_labels_and_the_node_selector() {
    let h = start(&["node-1", "node-2"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["template"]["spec"]["nodeSelector"] = json!({"color": "blue"});
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;
    assert!(pods(&h).await.is_empty());
    assert_eq!(numbers(&h).await, [0, 0, 0, 0, 0, 0, 0]);

    let label = |color: Value| json!({"metadata": {"labels": {"color": color}}});
    h.patch(&NODES, "", "node-1", &label(json!("blue"))).await;
    converge(&h).await;
    assert_eq!(nodes_with_pods(&h).await, ["node-1"]);
    assert_eq!(numbers(&h).await, [1, 1, 1, 1, 1, 0, 0]);

    h.patch(&NODES, "", "node-1", &label(json!("green"))).await;
    converge(&h).await;
    assert!(pods(&h).await.is_empty());
    assert_eq!(numbers(&h).await, [0, 0, 0, 0, 0, 0, 0]);

    // The selector moves to the node's colour: a new revision, and a pod for the node.
    let selector = json!({"spec": {"template": {"spec": {"nodeSelector": {"color": "green"}}}}});
    h.patch(&DAEMON_SETS, NS, "agent", &selector).await;
    converge(&h).await;
    assert_eq!(nodes_with_pods(&h).await, ["node-1"]);
    assert_eq!(numbers(&h).await, [1, 1, 1, 1, 1, 0, 0]);
    assert_eq!(status(&h).await["observedGeneration"], 2);
    assert_eq!(revisions(&h).await.len(), 2);

    h.patch(&NODES, "", "node-1", &label(Value::Null)).await;
    converge(&h).await;
    assert!(pods(&h).await.is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn node_affinity_of_the_template_limits_the_nodes() {
    let h = start(&["node-1", "node-2", "node-3"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["template"]["spec"]["affinity"] = json!({
        "podAntiAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": []},
        "nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
            {"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["node-1"]}]},
            {"matchExpressions": [{"key": "role", "operator": "Exists"}]},
        ]}},
    });
    h.create(&DAEMON_SETS, NS, &set).await;
    h.patch(
        &NODES,
        "",
        "node-3",
        &json!({"metadata": {"labels": {"role": "edge"}}}),
    )
    .await;
    converge(&h).await;
    assert_eq!(nodes_with_pods(&h).await, ["node-1", "node-3"]);
    let pod = &pods_by_node(&h).await["node-3"][0];
    assert_eq!(
        pod["spec"]["affinity"],
        json!({
            "podAntiAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": []},
            "nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
                {"matchFields": [{"key": "metadata.name", "operator": "In", "values": ["node-3"]}]},
            ]}},
        })
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn taints_decide_where_pods_start_and_stay() {
    let h = start(&[]).await;
    let taint = |key: &str, effect: &str| json!([{"key": key, "effect": effect}]);
    h.create(
        &NODES,
        "",
        &json!({
            "apiVersion": "v1", "kind": "Node", "metadata": {"name": "cordoned"},
            "spec": {
                "unschedulable": true,
                "taints": taint("node.kubernetes.io/unschedulable", "NoSchedule"),
            },
        }),
    )
    .await;
    let not_ready = json!([
        {"key": "node.kubernetes.io/not-ready", "effect": "NoSchedule"},
        {"key": "node.kubernetes.io/not-ready", "effect": "NoExecute"},
    ]);
    h.create(&NODES, "", &tainted_node("not-ready", &not_ready))
        .await;
    h.create(
        &NODES,
        "",
        &tainted_node("dedicated", &taint("dedicated", "NoSchedule")),
    )
    .await;
    h.create(&NODES, "", &node("plain")).await;
    h.create(&DAEMON_SETS, NS, &daemon_set(V1)).await;
    converge(&h).await;
    // A node that is not ready takes no new pod: the daemon tolerations cover its NoExecute
    // taint only.
    assert_eq!(nodes_with_pods(&h).await, ["cordoned", "plain"]);
    assert_eq!(numbers(&h).await, [2, 2, 2, 2, 2, 0, 0]);

    // A taint that keeps new pods away leaves the running pod alone, and the status counts
    // it as misscheduled.
    let set_taints = |taints: Value| json!({"spec": {"taints": taints}});
    h.patch(
        &NODES,
        "",
        "plain",
        &set_taints(taint("dedicated", "NoSchedule")),
    )
    .await;
    converge(&h).await;
    assert_eq!(nodes_with_pods(&h).await, ["cordoned", "plain"]);
    assert_eq!(numbers(&h).await, [1, 1, 1, 1, 1, 0, 1]);

    // A taint that evicts removes it.
    h.patch(
        &NODES,
        "",
        "plain",
        &set_taints(taint("dedicated", "NoExecute")),
    )
    .await;
    converge(&h).await;
    assert_eq!(nodes_with_pods(&h).await, ["cordoned"]);
    assert_eq!(numbers(&h).await, [1, 1, 1, 1, 1, 0, 0]);

    h.patch(&NODES, "", "plain", &set_taints(Value::Null)).await;
    h.patch(&NODES, "", "dedicated", &set_taints(Value::Null))
        .await;
    h.patch(&NODES, "", "not-ready", &set_taints(Value::Null))
        .await;
    converge(&h).await;
    assert_eq!(
        nodes_with_pods(&h).await,
        ["cordoned", "dedicated", "not-ready", "plain"]
    );
    assert_eq!(numbers(&h).await, [4, 4, 4, 4, 4, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn only_labels_and_taints_of_a_node_matter() {
    let h = start(&["node-1"]).await;
    let old = h.try_get(&NODES, "", "node-1").await.unwrap();
    let heartbeat = json!({"status": {"conditions": [{"type": "Ready", "status": "False"}]}});
    let new = h.patch(&NODES, "", "node-1", &heartbeat).await;
    assert!(!taints_or_labels_changed(&old, &new));
    let labelled = h
        .patch(
            &NODES,
            "",
            "node-1",
            &json!({"metadata": {"labels": {"a": "b"}}}),
        )
        .await;
    assert!(taints_or_labels_changed(&new, &labelled));
    let tainted = h
        .patch(
            &NODES,
            "",
            "node-1",
            &json!({"spec": {"taints": [{"key": "k", "effect": "PreferNoSchedule"}]}}),
        )
        .await;
    assert!(taints_or_labels_changed(&labelled, &tainted));
    let annotated = h
        .patch(
            &NODES,
            "",
            "node-1",
            &json!({"metadata": {"annotations": {"a": "b"}}}),
        )
        .await;
    assert!(!taints_or_labels_changed(&tainted, &annotated));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failed_pods_are_replaced_with_a_growing_delay() {
    let h = start(&["node-1", "node-2"]).await;
    h.create(&DAEMON_SETS, NS, &daemon_set(V1)).await;
    converge(&h).await;
    let on_node_1 = || async { name(&pods_by_node(&h).await["node-1"][0]).to_owned() };

    let first = on_node_1().await;
    h.finish_pod(NS, &first, "Failed").await;
    converge(&h).await;
    let second = on_node_1().await;
    assert_ne!(second, first);
    assert_eq!(
        events(&h, "FailedDaemonPod").await,
        [format!(
            "Found failed daemon pod ns/{first} on node node-1, will try to kill it"
        )]
    );
    assert_eq!(numbers(&h).await, [2, 2, 2, 2, 2, 0, 0]);

    // The second failure on the node follows too soon and has to wait a second.
    h.finish_pod(NS, &second, "Failed").await;
    h.settle().await;
    assert_eq!(on_node_1().await, second);
    assert_eq!(events(&h, "FailedDaemonPod").await.len(), 1);
    h.advance(Duration::from_secs(1)).await;
    converge(&h).await;
    let third = on_node_1().await;
    assert_ne!(third, second);
    assert_eq!(events(&h, "FailedDaemonPod").await.len(), 2);

    // The third waits two. Another node is not held back by this one.
    h.finish_pod(NS, &third, "Failed").await;
    let other = name(&pods_by_node(&h).await["node-2"][0]).to_owned();
    h.finish_pod(NS, &other, "Failed").await;
    h.advance(Duration::from_millis(500)).await;
    converge(&h).await;
    assert_eq!(on_node_1().await, third);
    assert_ne!(name(&pods_by_node(&h).await["node-2"][0]), other);
    h.advance(Duration::from_secs(2)).await;
    converge(&h).await;
    assert_ne!(on_node_1().await, third);
    assert_eq!(events(&h, "FailedDaemonPod").await.len(), 4);
    assert_eq!(numbers(&h).await, [2, 2, 2, 2, 2, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn succeeded_pods_are_replaced_at_once() {
    let h = start(&["node-1"]).await;
    h.create(&DAEMON_SETS, NS, &daemon_set(V1)).await;
    converge(&h).await;
    for _ in 0..2 {
        let pod = name(&pods(&h).await[0]).to_owned();
        h.finish_pod(NS, &pod, "Succeeded").await;
        converge(&h).await;
        let replacement = pods(&h).await;
        assert_eq!(replacement.len(), 1);
        assert_ne!(name(&replacement[0]), pod);
        assert_eq!(
            events(&h, "SucceededDaemonPod").await.last().unwrap(),
            &format!("Found succeeded daemon pod ns/{pod} on node node-1, will try to delete it")
        );
    }
    h.stop().await;
}

/// Runs an update to its end and returns the most nodes that were without an available pod
/// and the most pods that existed at any moment.
async fn roll_out(h: &Harness, nodes: usize) -> (usize, usize) {
    let mut most_unavailable = 0;
    let mut most_pods = 0;
    for _ in 0..100 {
        h.settle().await;
        let by_node = pods_by_node(h).await;
        let available = by_node
            .values()
            .filter(|on_node| on_node.iter().any(|pod| is_pod_ready(&typed(pod))))
            .count();
        most_unavailable = most_unavailable.max(nodes - available);
        most_pods = most_pods.max(by_node.values().map(Vec::len).sum());
        if kubelet(h).await == 0 {
            h.settle().await;
            if kubelet(h).await == 0 {
                return (most_unavailable, most_pods);
            }
        }
    }
    panic!("the update did not finish");
}

#[tokio::test(start_paused = true)]
async fn a_rolling_update_replaces_pods_within_max_unavailable() {
    let h = start(&["node-1", "node-2", "node-3", "node-4"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["updateStrategy"]["rollingUpdate"]["maxUnavailable"] = "50%".into();
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;
    let first_hash = hash_label(&revisions(&h).await[0]).to_owned();

    h.patch(&DAEMON_SETS, NS, "agent", &image_patch(V2)).await;
    assert_eq!(roll_out(&h, 4).await, (2, 4));

    let revisions_now = revisions(&h).await;
    assert_eq!(revisions_now.len(), 2);
    assert_eq!(hash_label(&revisions_now[0]), first_hash);
    assert_eq!(
        (&revisions_now[0]["revision"], &revisions_now[1]["revision"]),
        (&json!(1), &json!(2))
    );
    let hash = hash_label(&revisions_now[1]).to_owned();
    assert_ne!(hash, first_hash);
    let all = pods(&h).await;
    assert_eq!(all.len(), 4);
    for pod in &all {
        assert_eq!((image(pod), hash_label(pod)), (V2, hash.as_str()));
    }
    assert_eq!(numbers(&h).await, [4, 4, 4, 4, 4, 0, 0]);
    assert_eq!(status(&h).await["observedGeneration"], 2);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_status_counts_updated_pods_during_an_update() {
    let h = start(&["node-1", "node-2", "node-3"]).await;
    h.create(&DAEMON_SETS, NS, &daemon_set(V1)).await;
    converge(&h).await;
    h.patch(&DAEMON_SETS, NS, "agent", &image_patch(V2)).await;
    h.settle().await;
    // One pod was replaced and its successor does not run yet.
    assert_eq!(numbers(&h).await, [3, 3, 2, 1, 2, 1, 0]);
    let images: Vec<String> = pods(&h)
        .await
        .iter()
        .map(|pod| image(pod).to_owned())
        .collect();
    assert_eq!(images.iter().filter(|image| *image == V2).count(), 1);
    // Without the kubelet the update does not move on.
    h.advance(Duration::from_secs(60)).await;
    assert_eq!(numbers(&h).await, [3, 3, 2, 1, 2, 1, 0]);
    assert_eq!(roll_out(&h, 3).await.0, 1);
    assert_eq!(numbers(&h).await, [3, 3, 3, 3, 3, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_surging_update_starts_new_pods_before_old_ones_go() {
    let h = start(&["node-1", "node-2", "node-3"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["updateStrategy"]["rollingUpdate"] = json!({"maxUnavailable": 0, "maxSurge": 1});
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;

    h.patch(&DAEMON_SETS, NS, "agent", &image_patch(V2)).await;
    h.settle().await;
    let by_node = pods_by_node(&h).await;
    let sizes: Vec<usize> = by_node.values().map(Vec::len).collect();
    assert_eq!(sizes, [2, 1, 1]);
    // The old pod stays until the new one is ready.
    h.advance(Duration::from_secs(60)).await;
    assert_eq!(pods(&h).await.len(), 4);

    assert_eq!(roll_out(&h, 3).await, (0, 4));
    let all = pods(&h).await;
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|pod| image(pod) == V2));
    assert_eq!(numbers(&h).await, [3, 3, 3, 3, 3, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn on_delete_updates_only_pods_that_are_deleted() {
    let h = start(&["node-1", "node-2"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["updateStrategy"] = json!({"type": "OnDelete"});
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;

    h.patch(&DAEMON_SETS, NS, "agent", &image_patch(V2)).await;
    converge(&h).await;
    h.advance(Duration::from_secs(60)).await;
    assert!(pods(&h).await.iter().all(|pod| image(pod) == V1));
    assert_eq!(revisions(&h).await.len(), 2);
    assert_eq!(numbers(&h).await, [2, 2, 2, 0, 2, 0, 0]);

    let victim = name(&pods_by_node(&h).await["node-1"][0]).to_owned();
    h.delete(&PODS, NS, &victim).await;
    converge(&h).await;
    let by_node = pods_by_node(&h).await;
    assert_eq!(image(&by_node["node-1"][0]), V2);
    assert_eq!(image(&by_node["node-2"][0]), V1);
    assert_eq!(numbers(&h).await, [2, 2, 2, 1, 2, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn min_ready_seconds_delays_availability_and_the_update() {
    let h = start(&["node-1", "node-2"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["minReadySeconds"] = 30.into();
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;
    assert_eq!(numbers(&h).await, [2, 2, 2, 2, 0, 2, 0]);
    h.advance(Duration::from_secs(25)).await;
    assert_eq!(numbers(&h).await, [2, 2, 2, 2, 0, 2, 0]);
    h.advance(Duration::from_secs(7)).await;
    assert_eq!(numbers(&h).await, [2, 2, 2, 2, 2, 0, 0]);

    // The second pod is replaced only when the first new one has been ready for 30 seconds.
    h.patch(&DAEMON_SETS, NS, "agent", &image_patch(V2)).await;
    converge(&h).await;
    let images = |by_node: &BTreeMap<String, Vec<Value>>| -> Vec<String> {
        by_node
            .values()
            .map(|on_node| image(&on_node[0]).to_owned())
            .collect()
    };
    assert_eq!(images(&pods_by_node(&h).await), [V2, V1]);
    h.advance(Duration::from_secs(20)).await;
    assert_eq!(images(&pods_by_node(&h).await), [V2, V1]);
    h.advance(Duration::from_secs(12)).await;
    converge(&h).await;
    assert_eq!(images(&pods_by_node(&h).await), [V2, V2]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn restoring_a_template_reuses_its_revision_and_its_pods() {
    let h = start(&["node-1", "node-2"]).await;
    h.create(&DAEMON_SETS, NS, &daemon_set(V1)).await;
    converge(&h).await;
    let first = revisions(&h).await.remove(0);
    let kept = pods_by_node(&h).await["node-2"][0].clone();

    // The update gets as far as replacing the pod on node-1, and its new pod never runs.
    h.patch(&DAEMON_SETS, NS, "agent", &image_patch(V2)).await;
    h.settle().await;
    let by_node = pods_by_node(&h).await;
    assert_eq!(
        (image(&by_node["node-1"][0]), image(&by_node["node-2"][0])),
        (V2, V1)
    );

    h.patch(&DAEMON_SETS, NS, "agent", &image_patch(V1)).await;
    converge(&h).await;
    let revisions_now = revisions(&h).await;
    assert_eq!(revisions_now.len(), 2);
    assert_eq!(
        (
            &revisions_now[0]["revision"],
            image_of_revision(&revisions_now[0])
        ),
        (&json!(2), V2)
    );
    assert_eq!(name(&revisions_now[1]), name(&first));
    assert_eq!(revisions_now[1]["revision"], 3);
    assert_eq!(
        revisions_now[1]["metadata"]["uid"],
        first["metadata"]["uid"]
    );

    let by_node = pods_by_node(&h).await;
    assert_eq!(
        by_node["node-2"][0]["metadata"]["uid"],
        kept["metadata"]["uid"]
    );
    assert_eq!(image(&by_node["node-1"][0]), V1);
    assert_eq!(hash_label(&by_node["node-1"][0]), hash_label(&first));
    assert_eq!(pods(&h).await.len(), 2);
    assert_eq!(numbers(&h).await, [2, 2, 2, 2, 2, 0, 0]);
    h.stop().await;
}

fn image_of_revision(revision: &Value) -> &str {
    revision["data"]["spec"]["template"]["spec"]["containers"][0]["image"]
        .as_str()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn old_revisions_beyond_the_history_limit_are_deleted() {
    let h = start(&["node-1"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["revisionHistoryLimit"] = 1.into();
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;
    for image in [V2, V3] {
        h.patch(&DAEMON_SETS, NS, "agent", &image_patch(image))
            .await;
        converge(&h).await;
    }
    let left = revisions(&h).await;
    let seen: Vec<(i64, &str)> = left
        .iter()
        .map(|revision| {
            (
                revision["revision"].as_i64().unwrap(),
                image_of_revision(revision),
            )
        })
        .collect();
    assert_eq!(seen, [(2, V2), (3, V3)]);

    // A revision whose pods still run is kept beyond the limit.
    let h2 = start(&["node-1"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["revisionHistoryLimit"] = 0.into();
    set["spec"]["updateStrategy"] = json!({"type": "OnDelete"});
    h2.create(&DAEMON_SETS, NS, &set).await;
    converge(&h2).await;
    h2.patch(&DAEMON_SETS, NS, "agent", &image_patch(V2)).await;
    converge(&h2).await;
    h2.patch(&DAEMON_SETS, NS, "agent", &image_patch(V3)).await;
    converge(&h2).await;
    let seen: Vec<String> = revisions(&h2)
        .await
        .iter()
        .map(|revision| image_of_revision(revision).to_owned())
        .collect();
    assert_eq!(seen, [V1, V3]);
    h.stop().await;
    h2.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_revision_name_taken_by_other_data_raises_the_collision_count() {
    let h = start(&["node-1"]).await;
    let set = daemon_set(V1);
    let template = &set["spec"]["template"];
    let taken = format!("agent-{}", template_hash(template, None));
    h.create(
        &CONTROLLER_REVISIONS,
        NS,
        &json!({
            "apiVersion": "apps/v1", "kind": "ControllerRevision",
            "metadata": {"name": taken, "namespace": NS},
            "data": {"other": true},
            "revision": 1,
        }),
    )
    .await;
    h.create(&DAEMON_SETS, NS, &set).await;
    h.advance(Duration::from_secs(5)).await;
    converge(&h).await;

    assert_eq!(status(&h).await["collisionCount"], 1);
    let hash = template_hash(template, Some(1));
    let created: Value = h
        .get(&CONTROLLER_REVISIONS, NS, &format!("agent-{hash}"))
        .await;
    assert_eq!(hash_label(&created), hash);
    assert_eq!(hash_label(&pods(&h).await[0]), hash);
    assert_eq!(numbers(&h).await, [1, 1, 1, 1, 1, 0, 0]);
    // The status writes that follow keep the count.
    h.patch(&DAEMON_SETS, NS, "agent", &image_patch(V2)).await;
    converge(&h).await;
    assert_eq!(status(&h).await["collisionCount"], 1);
    assert_eq!(status(&h).await["observedGeneration"], 2);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn duplicate_and_orphan_revisions_are_tidied() {
    let h = start(&["node-1"]).await;
    let set = daemon_set(V1);
    let patch = revision::template_patch(&set["spec"]["template"]);
    let orphan = |name: &str, number: i64, data: &Value, labels: Value| {
        json!({
            "apiVersion": "apps/v1", "kind": "ControllerRevision",
            "metadata": {"name": name, "namespace": NS, "labels": labels},
            "data": data,
            "revision": number,
        })
    };
    let labelled = |hash: &str| json!({"app": "agent", "controller-revision-hash": hash});
    h.create(
        &CONTROLLER_REVISIONS,
        NS,
        &orphan("dup-a", 4, &patch, labelled("dup-a")),
    )
    .await;
    h.create(
        &CONTROLLER_REVISIONS,
        NS,
        &orphan("dup-b", 2, &patch, labelled("dup-b")),
    )
    .await;
    // From before revisions were labelled with their hash.
    h.create(
        &CONTROLLER_REVISIONS,
        NS,
        &orphan(
            "ancient",
            7,
            &json!({"spec": {"template": {}}}),
            json!({"app": "agent"}),
        ),
    )
    .await;
    h.create(
        &CONTROLLER_REVISIONS,
        NS,
        &orphan("foreign", 9, &patch, json!({"app": "other"})),
    )
    .await;
    // A pod of the duplicate that goes away.
    let mut stray = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "stray", "namespace": NS, "labels": labelled("dup-b")},
        "spec": template(V1)["spec"].clone(),
    });
    stray["spec"]["nodeName"] = "node-1".into();
    h.create(&PODS, NS, &stray).await;
    h.settle().await;
    h.run_pod(NS, "stray").await;

    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;

    let names: Vec<(String, i64)> = revisions(&h)
        .await
        .iter()
        .map(|revision| {
            (
                name(revision).to_owned(),
                revision["revision"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        names,
        [
            ("ancient".to_owned(), 7),
            ("dup-a".to_owned(), 8),
            ("foreign".to_owned(), 9)
        ]
    );
    let ancient: Value = h.get(&CONTROLLER_REVISIONS, NS, "ancient").await;
    assert_eq!(hash_label(&ancient), "ancient");
    assert_eq!(ancient["metadata"]["ownerReferences"][0]["name"], "agent");
    let foreign: Value = h.get(&CONTROLLER_REVISIONS, NS, "foreign").await;
    assert!(foreign["metadata"].get("ownerReferences").is_none());

    // The adopted pod now names the revision that was kept, so it is not replaced.
    let all = pods(&h).await;
    assert_eq!(all.len(), 1);
    assert_eq!((name(&all[0]), hash_label(&all[0])), ("stray", "dup-a"));
    assert_eq!(all[0]["metadata"]["ownerReferences"][0]["name"], "agent");
    assert_eq!(numbers(&h).await, [1, 1, 1, 1, 1, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn pods_are_adopted_and_released_by_their_labels() {
    let h = start(&["node-1", "node-2"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["updateStrategy"] = json!({"type": "OnDelete"});
    let mut orphan = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "orphan", "namespace": NS, "labels": {"app": "agent"}},
        "spec": template(V1)["spec"].clone(),
    });
    orphan["spec"]["nodeName"] = "node-1".into();
    h.create(&PODS, NS, &orphan).await;
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;

    let by_node = pods_by_node(&h).await;
    assert_eq!(name(&by_node["node-1"][0]), "orphan");
    assert_eq!(
        by_node["node-1"][0]["metadata"]["ownerReferences"][0]["name"],
        "agent"
    );
    assert_eq!(pods(&h).await.len(), 2);
    // An adopted pod is of no known revision.
    assert_eq!(numbers(&h).await, [2, 2, 2, 1, 2, 0, 0]);

    let relabel = json!({"metadata": {"labels": {"app": "something-else"}}});
    h.patch(&PODS, NS, "orphan", &relabel).await;
    converge(&h).await;
    let released: Value = h.get(&PODS, NS, "orphan").await;
    assert!(
        released["metadata"]["ownerReferences"]
            .as_array()
            .is_none_or(Vec::is_empty)
    );
    assert_eq!(pods(&h).await.len(), 3);
    assert_eq!(numbers(&h).await, [2, 2, 2, 2, 2, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn surplus_pods_on_a_node_are_deleted_oldest_kept() {
    let h = start(&["node-1"]).await;
    h.create(&DAEMON_SETS, NS, &daemon_set(V1)).await;
    converge(&h).await;
    let original = pods(&h).await.remove(0);
    h.advance(Duration::from_secs(10)).await;

    let mut copy = json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {
            "name": "copy", "namespace": NS,
            "labels": original["metadata"]["labels"].clone(),
            "ownerReferences": original["metadata"]["ownerReferences"].clone(),
        },
        "spec": original["spec"].clone(),
    });
    copy["spec"]["nodeName"] = "node-1".into();
    h.create(&PODS, NS, &copy).await;
    converge(&h).await;
    let left = pods(&h).await;
    assert_eq!(left.len(), 1);
    assert_eq!(name(&left[0]), name(&original));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_unscheduled_pod_for_a_node_that_is_gone_is_deleted() {
    let h = start(&["node-1", "node-2"]).await;
    h.create(&DAEMON_SETS, NS, &daemon_set(V1)).await;
    h.settle().await;
    assert_eq!(pods(&h).await.len(), 2);
    h.delete(&NODES, "", "node-2").await;
    converge(&h).await;
    assert_eq!(nodes_with_pods(&h).await, ["node-1"]);
    assert_eq!(numbers(&h).await, [1, 1, 1, 1, 1, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_waits_for_its_terminating_pod_to_go() {
    let h = start(&["node-1"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["template"]["metadata"]["finalizers"] = json!(["example.com/hold"]);
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;
    let pod = name(&pods(&h).await[0]).to_owned();

    h.delete(&PODS, NS, &pod).await;
    converge(&h).await;
    h.advance(Duration::from_secs(600)).await;
    let all = pods(&h).await;
    assert_eq!(all.len(), 1);
    assert!(!all[0]["metadata"]["deletionTimestamp"].is_null());
    // The pod still runs, so the node is not without one yet.
    assert_eq!(numbers(&h).await, [1, 1, 1, 1, 1, 0, 0]);

    h.patch(&PODS, NS, &pod, &json!({"metadata": {"finalizers": null}}))
        .await;
    converge(&h).await;
    let all = pods(&h).await;
    assert_eq!(all.len(), 1);
    assert_ne!(name(&all[0]), pod);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_template_with_a_node_name_runs_on_that_node_only() {
    let h = start(&["node-1", "node-2"]).await;
    let mut set = daemon_set(V1);
    set["spec"]["template"]["spec"]["nodeName"] = "node-9".into();
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;
    assert!(pods(&h).await.is_empty());
    assert_eq!(numbers(&h).await, [0, 0, 0, 0, 0, 0, 0]);

    let rename = json!({"spec": {"template": {"spec": {"nodeName": "node-2"}}}});
    h.patch(&DAEMON_SETS, NS, "agent", &rename).await;
    converge(&h).await;
    assert_eq!(nodes_with_pods(&h).await, ["node-2"]);
    assert_eq!(numbers(&h).await, [1, 1, 1, 1, 1, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failed_creates_are_reported_and_retried() {
    let h = start(&["node-1", "node-2", "node-3"]).await;
    let quota = ApiStatus::forbidden(
        &GroupResource::new("", "pods"),
        "",
        "exceeded quota: pods=0",
    );
    h.fail_creates(Some((&PODS, quota)));
    h.create(&DAEMON_SETS, NS, &daemon_set(V1)).await;
    h.settle().await;
    assert!(pods(&h).await.is_empty());
    // One attempt per sync: the first failure ends the slow start.
    let failures: Vec<Value> = h.list_as(&EVENTS, NS).await;
    assert!(
        failures
            .iter()
            .all(|event| event["reason"] == "FailedCreate")
    );
    assert!(
        failures[0]["message"]
            .as_str()
            .unwrap()
            .starts_with("Error creating: ")
    );
    assert_eq!(numbers(&h).await, [3, 0, 0, 0, 0, 3, 0]);
    assert_eq!(status(&h).await["observedGeneration"], 1);

    h.fail_creates(None);
    h.advance(Duration::from_secs(30)).await;
    converge(&h).await;
    assert_eq!(numbers(&h).await, [3, 3, 3, 3, 3, 0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_set_selecting_everything_or_being_deleted_is_left_alone() {
    let h = start(&["node-1"]).await;
    let mut everything = daemon_set(V1);
    everything["spec"]["selector"] = json!({});
    h.create(&DAEMON_SETS, NS, &everything).await;
    h.settle().await;
    assert!(pods(&h).await.is_empty());
    assert!(revisions(&h).await.is_empty());
    assert_eq!(
        events(&h, "SelectingAll").await[0],
        "This daemon set is selecting all pods. A non-empty selector is required."
    );
    h.delete(&DAEMON_SETS, NS, "agent").await;
    h.settle().await;

    let mut held = daemon_set(V1);
    held["metadata"]["finalizers"] = json!(["example.com/hold"]);
    h.create(&DAEMON_SETS, NS, &held).await;
    converge(&h).await;
    assert_eq!(pods(&h).await.len(), 1);
    h.delete(&DAEMON_SETS, NS, "agent").await;
    let pod = name(&pods(&h).await[0]).to_owned();
    h.delete(&PODS, NS, &pod).await;
    converge(&h).await;
    assert!(pods(&h).await.is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_template_generation_annotation_labels_pods() {
    let h = start(&["node-1"]).await;
    let mut set = daemon_set(V1);
    set["metadata"]["annotations"] = json!({"deprecated.daemonset.template.generation": "4"});
    h.create(&DAEMON_SETS, NS, &set).await;
    converge(&h).await;
    let pod = pods(&h).await.remove(0);
    assert_eq!(pod["metadata"]["labels"]["pod-template-generation"], "4");
    let revision = revisions(&h).await.remove(0);
    assert_eq!(
        revision["metadata"]["annotations"],
        json!({"deprecated.daemonset.template.generation": "4"})
    );
    h.stop().await;
}

#[test]
fn status_fields_the_api_omits_when_zero_are_removed() {
    let counts = Counts {
        desired_number_scheduled: 2,
        current_number_scheduled: 2,
        number_misscheduled: 0,
        number_ready: 1,
        updated_number_scheduled: 0,
        number_available: 2,
    };
    let before = json!({
        "numberUnavailable": 5, "updatedNumberScheduled": 3, "collisionCount": 2,
        "observedGeneration": 1, "conditions": [{"type": "X"}],
    });
    assert_eq!(
        status_with(before.clone(), &counts, Some(4)),
        json!({
            "desiredNumberScheduled": 2, "currentNumberScheduled": 2, "numberMisscheduled": 0,
            "numberReady": 1, "numberAvailable": 2, "collisionCount": 2,
            "observedGeneration": 4, "conditions": [{"type": "X"}],
        })
    );
    assert_eq!(status_with(before, &counts, None)["observedGeneration"], 1);
    assert_eq!(
        status_with(Value::Null, &Counts::default(), None),
        json!({
            "desiredNumberScheduled": 0, "currentNumberScheduled": 0,
            "numberMisscheduled": 0, "numberReady": 0,
        })
    );
}
