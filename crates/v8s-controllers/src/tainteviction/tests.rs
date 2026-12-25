use serde_json::json;
use v8s_api::client::Patch;
use v8s_api::client::fake::FakeClient;

use super::*;
use crate::framework::testing::{FakeClock, Harness};
use v8s_api::ident::ResourceScope;

fn taint(index: u32) -> Value {
    json!({"key": format!("testTaint{index}"), "value": format!("test{index}"), "effect": "NoExecute"})
}

/// A toleration of [`taint`] `index`; negative `seconds` means without a time limit.
fn toleration(index: u32, seconds: i64) -> Value {
    let mut toleration = taint(index);
    if seconds >= 0 {
        toleration["tolerationSeconds"] = seconds.into();
    }
    toleration
}

fn typed<T: serde::de::DeserializeOwned>(values: &[Value]) -> Vec<T> {
    values
        .iter()
        .map(|v| serde_json::from_value(v.clone()).unwrap())
        .collect()
}

fn node(name: &str, taints: &[Value]) -> Value {
    json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": name}, "spec": {"taints": taints}})
}

fn pod(name: &str, node: &str, tolerations: &[Value]) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"nodeName": node, "tolerations": tolerations},
    })
}

struct Cluster {
    api: Arc<FakeClient>,
    _tasks: tokio::task::JoinSet<()>,
    _stop: tokio::sync::watch::Sender<bool>,
}

impl Cluster {
    async fn start(objects: Vec<Value>) -> Self {
        let api = Arc::new(FakeClient::new());
        let ctx = Arc::new(Context::new(api.clone(), Arc::new(FakeClock::new())));
        let controller = TaintEvictionController::new(&ctx);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(controller.run(stopped.clone()));
        tasks.spawn(async move { ctx.run(stopped).await });
        let cluster = Self {
            api,
            _tasks: tasks,
            _stop: stop,
        };
        for object in objects {
            cluster.create(object).await;
        }
        cluster.settle().await;
        cluster
    }

    fn scope(object: &Value) -> ResourceScope {
        if object["kind"] == "Node" {
            ResourceScope::all(NODES.clone())
        } else {
            ResourceScope::namespaced(PODS.clone(), "default")
        }
    }

    async fn create(&self, object: Value) {
        self.api
            .create(
                &Self::scope(&object),
                serde_json::to_vec(&object).unwrap().into(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn replace(&self, object: Value) {
        let name = object["metadata"]["name"].as_str().unwrap().to_owned();
        self.api
            .update(
                &Self::scope(&object).object(name.as_str()),
                serde_json::to_vec(&object).unwrap().into(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    async fn after(&self, time: Duration) {
        tokio::time::sleep(time).await;
    }

    async fn exists(&self, pod: &str) -> bool {
        self.api
            .get(&ResourceRef::namespaced(PODS.clone(), "default", pod))
            .await
            .is_ok()
    }
}

#[test]
fn toleration_matching() {
    let taint: Taint =
        serde_json::from_value(json!({"key": "k", "value": "v", "effect": "NoExecute"})).unwrap();
    let cases = [
        (
            json!({"key": "k", "value": "v", "effect": "NoExecute"}),
            true,
        ),
        (json!({"key": "k", "operator": "Equal", "value": "v"}), true),
        (json!({"key": "k", "value": "other"}), false),
        (json!({"key": "k", "operator": "Exists"}), true),
        (json!({"operator": "Exists"}), true),
        (
            json!({"key": "k", "operator": "Exists", "effect": "NoSchedule"}),
            false,
        ),
        (json!({"key": "other", "operator": "Exists"}), false),
        (json!({"key": "k"}), false),
        (json!({"key": "k", "operator": "Gt", "value": "0"}), false),
        (json!({"key": "k", "operator": "Lt", "value": "9"}), false),
        (json!({"key": "k", "operator": "Bogus"}), false),
    ];
    for (toleration, expected) in cases {
        let parsed: Toleration = serde_json::from_value(toleration.clone()).unwrap();
        assert_eq!(tolerates(&parsed, &taint), expected, "{toleration}");
    }
}

#[test]
fn only_no_execute_taints_count() {
    let taints: Vec<Taint> = typed(&[
        json!({"key": "one", "effect": "NoExecute"}),
        json!({"key": "two", "effect": "NoSchedule"}),
        json!({"key": "three", "effect": "PreferNoSchedule"}),
    ]);
    let kept = no_execute(&taints);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].key, "one");
}

#[test]
fn stay_table() {
    let one = Stay::For(Duration::from_secs(1));
    let now = Stay::For(Duration::ZERO);
    let cases: Vec<(&str, Vec<Value>, Vec<Value>, Stay)> = vec![
        ("no tolerations", vec![taint(1)], vec![], now),
        (
            "tolerated without limit",
            vec![taint(1)],
            vec![toleration(1, -1)],
            Stay::Forever,
        ),
        (
            "shortest of two",
            vec![taint(1), taint(2)],
            vec![toleration(1, 1), toleration(2, 2)],
            one,
        ),
        (
            "limited then unlimited",
            vec![taint(1), taint(2)],
            vec![toleration(1, 1), toleration(2, -1)],
            one,
        ),
        (
            "unlimited then limited",
            vec![taint(1), taint(2)],
            vec![toleration(1, -1), toleration(2, 1)],
            one,
        ),
        ("zero seconds", vec![taint(1)], vec![toleration(1, 0)], now),
        (
            "one of two taints not tolerated",
            vec![taint(1), taint(2)],
            vec![toleration(1, 100)],
            now,
        ),
        (
            "the first matching toleration is the one used",
            vec![taint(1)],
            vec![toleration(1, 5), toleration(1, -1)],
            Stay::For(Duration::from_secs(5)),
        ),
        (
            "tolerations of other taints are ignored",
            vec![taint(1)],
            vec![toleration(2, 1), toleration(1, -1)],
            Stay::Forever,
        ),
    ];
    for (name, taints, tolerations, expected) in cases {
        assert_eq!(
            stay(&typed::<Taint>(&taints), &typed::<Toleration>(&tolerations)),
            expected,
            "{name}"
        );
    }
}

#[test]
fn disruption_target_condition() {
    let mut pod = json!({"metadata": {"generation": 3}, "status": {"conditions": [
        {"type": "Ready", "status": "True"},
    ]}});
    assert!(set_disruption_target(
        &mut pod,
        "R",
        "m",
        Time::from_unix(60)
    ));
    assert_eq!(
        pod["status"]["conditions"][1],
        json!({
            "type": "DisruptionTarget", "status": "True", "reason": "R", "message": "m",
            "lastTransitionTime": "1970-01-01T00:01:00Z", "observedGeneration": 3,
        })
    );
    assert!(!set_disruption_target(
        &mut pod,
        "R",
        "m",
        Time::from_unix(90)
    ));
    assert!(set_disruption_target(
        &mut pod,
        "Other",
        "m",
        Time::from_unix(90)
    ));
    // The status did not change, so neither did the transition time.
    assert_eq!(
        pod["status"]["conditions"][1]["lastTransitionTime"],
        "1970-01-01T00:01:00Z"
    );

    let mut bare = json!({"metadata": {}});
    assert!(set_disruption_target(
        &mut bare,
        "R",
        "m",
        Time::from_unix(0)
    ));
    assert!(bare["status"]["conditions"][0]["observedGeneration"].is_null());
}

#[tokio::test(start_paused = true)]
async fn pods_on_tainted_nodes() {
    type Case = (&'static str, &'static str, Vec<Value>, Vec<Value>, bool);
    let cases: Vec<Case> = vec![
        ("not scheduled - ignore", "", vec![], vec![taint(1)], true),
        ("scheduled on untainted node", "node1", vec![], vec![], true),
        (
            "scheduled on tainted node",
            "node1",
            vec![],
            vec![taint(1)],
            false,
        ),
        (
            "tainted node with finite toleration",
            "node1",
            vec![toleration(1, 100)],
            vec![taint(1)],
            true,
        ),
        (
            "tainted node with infinite toleration",
            "node1",
            vec![toleration(1, -1)],
            vec![taint(1)],
            true,
        ),
        (
            "toleration of another taint",
            "node1",
            vec![toleration(2, -1)],
            vec![taint(1)],
            false,
        ),
        (
            "only one of two taints tolerated",
            "node1",
            vec![toleration(1, 100)],
            vec![taint(1), taint(2)],
            false,
        ),
    ];
    for (name, node_name, tolerations, taints, survives) in cases {
        // The pod comes after the node here, before it in the second round.
        for pod_first in [false, true] {
            let mut objects = vec![node("node1", &taints), pod("pod1", node_name, &tolerations)];
            if pod_first {
                objects.reverse();
            }
            let cluster = Cluster::start(objects).await;
            cluster.after(Duration::from_secs(2)).await;
            assert_eq!(
                cluster.exists("pod1").await,
                survives,
                "{name}, pod first: {pod_first}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn eviction_marks_the_pod_as_disrupted() {
    let mut held = pod("pod1", "node1", &[]);
    held["metadata"]["finalizers"] = json!(["test/hold"]);
    let cluster = Cluster::start(vec![node("node1", &[taint(1)]), held]).await;
    let pod: Value = cluster
        .api
        .get(&ResourceRef::namespaced(PODS.clone(), "default", "pod1"))
        .await
        .unwrap()
        .decode()
        .unwrap();
    assert!(pod["metadata"]["deletionTimestamp"].is_string());
    let condition = &pod["status"]["conditions"][0];
    assert_eq!(condition["type"], "DisruptionTarget");
    assert_eq!(condition["status"], "True");
    assert_eq!(condition["reason"], "DeletionByTaintManager");
    assert_eq!(
        condition["message"],
        "Taint manager: deleting due to NoExecute taint"
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_taint_evicts_when_the_toleration_runs_out() {
    let cluster = Cluster::start(vec![
        node("node1", &[]),
        pod("pod1", "node1", &[toleration(1, 4)]),
        pod("pod2", "node1", &[toleration(1, 10)]),
        pod("forever", "node1", &[toleration(1, -1)]),
        pod("elsewhere", "node2", &[]),
    ])
    .await;
    cluster.replace(node("node1", &[taint(1)])).await;

    cluster.after(Duration::from_millis(3900)).await;
    assert!(cluster.exists("pod1").await);
    cluster.after(Duration::from_millis(200)).await;
    assert!(!cluster.exists("pod1").await);

    cluster.after(Duration::from_millis(5700)).await;
    assert!(cluster.exists("pod2").await);
    cluster.after(Duration::from_millis(300)).await;
    assert!(!cluster.exists("pod2").await);

    cluster.after(Duration::from_secs(3600)).await;
    assert!(cluster.exists("forever").await);
    assert!(cluster.exists("elsewhere").await);
}

#[tokio::test(start_paused = true)]
async fn removing_the_taint_cancels_the_eviction() {
    let cluster = Cluster::start(vec![
        node("node1", &[taint(1)]),
        pod("pod1", "node1", &[toleration(1, 10)]),
    ])
    .await;
    cluster.after(Duration::from_secs(5)).await;
    cluster.replace(node("node1", &[])).await;
    cluster.after(Duration::from_secs(60)).await;
    assert!(cluster.exists("pod1").await);

    // A taint that comes back starts a new full toleration period.
    cluster.replace(node("node1", &[taint(1)])).await;
    cluster.after(Duration::from_secs(9)).await;
    assert!(cluster.exists("pod1").await);
    cluster.after(Duration::from_secs(2)).await;
    assert!(!cluster.exists("pod1").await);
}

#[tokio::test(start_paused = true)]
async fn an_eviction_that_fails_is_tried_again_while_the_taint_is_there() {
    let mut h = Harness::new();
    let controller = TaintEvictionController::new(&h.ctx);
    h.spawn(move |stop| controller.run(stop));
    h.fail_deletes(true);
    for name in ["node1", "node2"] {
        h.create(&NODES, "", &node(name, &[taint(1)])).await;
    }
    h.create(&PODS, "default", &pod("pod1", "node1", &[])).await;
    h.create(&PODS, "default", &pod("pod2", "node2", &[])).await;
    h.settle().await;
    let untainted = json!({"spec": {"taints": []}});
    h.patch(&NODES, "", "node2", &untainted).await;
    h.advance(EVICTION_RETRY * 3).await;
    assert_eq!(h.pods("default").await.len(), 2);

    h.fail_deletes(false);
    h.advance(EVICTION_RETRY).await;
    let left = h.pods("default").await;
    assert_eq!(left.len(), 1, "the pod of the tainted node went");
    assert_eq!(&*left[0].meta.name, "pod2");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn node_with_multiple_taints() {
    let tolerations = [
        json!({"key": "testTaint1", "operator": "Exists", "effect": "NoExecute"}),
        json!({"key": "testTaint2", "operator": "Exists", "effect": "NoExecute",
               "tolerationSeconds": 60}),
    ];
    let cluster =
        Cluster::start(vec![node("node1", &[]), pod("pod1", "node1", &tolerations)]).await;

    // Permanently tolerated taint: nothing is scheduled.
    cluster.replace(node("node1", &[taint(1)])).await;
    cluster.after(Duration::from_secs(120)).await;
    assert!(cluster.exists("pod1").await);

    // A temporarily tolerated taint joins, then leaves again before its time is up.
    cluster.replace(node("node1", &[taint(1), taint(2)])).await;
    cluster.after(Duration::from_secs(30)).await;
    cluster.replace(node("node1", &[taint(1)])).await;
    cluster.after(Duration::from_secs(120)).await;
    assert!(cluster.exists("pod1").await);

    cluster.replace(node("node1", &[taint(1), taint(2)])).await;
    cluster.after(Duration::from_secs(59)).await;
    assert!(cluster.exists("pod1").await);
    cluster.after(Duration::from_secs(2)).await;
    assert!(!cluster.exists("pod1").await);
}

#[tokio::test(start_paused = true)]
async fn pods_with_several_tolerations_go_when_the_first_runs_out() {
    let cluster = Cluster::start(vec![
        node("node1", &[]),
        pod("pod1", "node1", &[toleration(1, 1), toleration(2, 100)]),
    ])
    .await;
    cluster.replace(node("node1", &[taint(1), taint(2)])).await;
    cluster.after(Duration::from_millis(900)).await;
    assert!(cluster.exists("pod1").await);
    cluster.after(Duration::from_millis(300)).await;
    assert!(!cluster.exists("pod1").await);
}

#[tokio::test(start_paused = true)]
async fn binding_to_a_tainted_node_evicts() {
    let cluster = Cluster::start(vec![
        node("node1", &[taint(1)]),
        pod("pod1", "", &[]),
        pod("pod2", "", &[toleration(1, -1)]),
    ])
    .await;
    cluster.replace(pod("pod1", "node1", &[])).await;
    cluster
        .replace(pod("pod2", "node1", &[toleration(1, -1)]))
        .await;
    cluster.settle().await;
    assert!(!cluster.exists("pod1").await);
    assert!(cluster.exists("pod2").await);
}

#[tokio::test(start_paused = true)]
async fn changed_tolerations() {
    let cluster = Cluster::start(vec![
        node("node1", &[taint(1)]),
        pod("removed", "node1", &[toleration(1, 100)]),
        pod("lengthened", "node1", &[toleration(1, 1)]),
        pod("status-only", "node1", &[toleration(1, 5)]),
    ])
    .await;
    cluster.replace(pod("removed", "node1", &[])).await;
    cluster
        .replace(pod("lengthened", "node1", &[toleration(1, 100)]))
        .await;
    cluster.settle().await;
    assert!(!cluster.exists("removed").await);

    // An eviction under way is not postponed by a longer toleration.
    cluster.after(Duration::from_secs(1)).await;
    assert!(!cluster.exists("lengthened").await);

    // Changes that touch neither tolerations nor the node do not restart the clock.
    cluster.after(Duration::from_secs(2)).await;
    cluster
        .api
        .patch(
            &ResourceRef::namespaced(PODS.clone(), "default", "status-only"),
            Patch::merge(r#"{"status":{"phase":"Running"}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    cluster.after(Duration::from_secs(2)).await;
    assert!(!cluster.exists("status-only").await);
}

#[tokio::test(start_paused = true)]
async fn a_deleted_pod_is_forgotten() {
    let cluster = Cluster::start(vec![
        node("node1", &[taint(1)]),
        pod("pod1", "node1", &[toleration(1, 5)]),
    ])
    .await;
    let target = ResourceRef::namespaced(PODS.clone(), "default", "pod1");
    cluster
        .api
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap();
    cluster.settle().await;
    // A pod of the same name gets its own full toleration period.
    cluster
        .create(pod("pod1", "node1", &[toleration(1, 5)]))
        .await;
    cluster.after(Duration::from_millis(4800)).await;
    assert!(cluster.exists("pod1").await);
    cluster.after(Duration::from_millis(400)).await;
    assert!(!cluster.exists("pod1").await);
}

#[tokio::test(start_paused = true)]
async fn evictions_and_cancellations_are_recorded() {
    let cluster = Cluster::start(vec![
        node("node1", &[taint(1)]),
        pod("pod1", "node1", &[]),
        pod("pod2", "node1", &[toleration(1, 10)]),
    ])
    .await;
    cluster.replace(node("node1", &[])).await;
    cluster.settle().await;

    let events = cluster
        .api
        .list(
            &ResourceScope::all(crate::framework::resource::EVENTS.clone()),
            &v8s_api::client::ListOptions::default(),
        )
        .await
        .unwrap();
    let mut recorded: Vec<(String, String)> = events
        .items
        .iter()
        .map(|event| {
            let event: Value = event.decode().unwrap();
            let text = |field: &str| event[field].as_str().unwrap_or_default().to_owned();
            (text("reason"), text("message"))
        })
        .collect();
    recorded.sort();
    let reason = "TaintManagerEviction".to_owned();
    assert_eq!(
        recorded,
        [
            (
                reason.clone(),
                "Cancelling deletion of Pod default/pod2".to_owned()
            ),
            (reason, "Marking for deletion Pod default/pod1".to_owned()),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_panics_its_eviction_is_tried_again_and_holds_up_no_other() {
    let mut h = Harness::new();
    let controller = TaintEvictionController::new(&h.ctx);
    h.spawn(move |shutdown| controller.run(shutdown));
    h.break_at(Some("a-broken"));
    h.create(&NODES, "", &node("n1", &[taint(1)])).await;
    for name in ["a-broken", "b"] {
        h.create(&PODS, "default", &pod(name, "n1", &[])).await;
    }
    h.advance(Duration::from_secs(1)).await;
    assert!(h.try_get(&PODS, "default", "a-broken").await.is_some());
    assert!(h.try_get(&PODS, "default", "b").await.is_none());

    h.break_at(None);
    h.advance(EVICTION_RETRY).await;
    assert!(h.try_get(&PODS, "default", "a-broken").await.is_none());
    h.stop().await;
}
