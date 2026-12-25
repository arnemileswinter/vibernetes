use v8s_api::client::fake::FakeClient;

use super::*;
use crate::framework::testing::{FakeClock, Harness};
use v8s_api::ident::{GroupVersionResource, ResourceScope};

fn info(name: &str, phase: &str, reason: &str, created: i64) -> Pod {
    Pod {
        key: ObjectKey::new("default", name),
        uid: name.into(),
        node: "node".to_owned(),
        phase: phase.to_owned(),
        evicted: phase == "Failed" && reason == "Evicted",
        terminating: false,
        created: Some(Time::from_unix(created)),
    }
}

fn names(pods: &[&Pod]) -> Vec<String> {
    pods.iter().map(|pod| pod.key.name.to_string()).collect()
}

#[test]
fn terminated_pods_beyond_the_threshold() {
    type Case = (
        &'static str,
        Vec<(&'static str, &'static str, &'static str)>,
        usize,
        Vec<&'static str>,
    );
    let cases: Vec<Case> = vec![
        (
            "the two oldest of three",
            vec![
                ("a", "Failed", ""),
                ("b", "Succeeded", ""),
                ("c", "Failed", ""),
            ],
            1,
            vec!["a", "b"],
        ),
        (
            "threshold 0 disables",
            vec![("a", "Failed", ""), ("b", "Succeeded", "")],
            0,
            vec![],
        ),
        (
            "running pods do not count",
            vec![
                ("a", "Running", ""),
                ("b", "Succeeded", ""),
                ("c", "Failed", ""),
            ],
            1,
            vec!["b"],
        ),
        (
            "one over",
            vec![("a", "Failed", ""), ("b", "Succeeded", "")],
            1,
            vec!["a"],
        ),
        (
            "under the threshold",
            vec![("a", "Failed", ""), ("b", "Succeeded", "")],
            5,
            vec![],
        ),
        (
            "evicted pods go first",
            vec![
                ("a", "Failed", ""),
                ("b", "Succeeded", ""),
                ("c", "Failed", "Evicted"),
            ],
            1,
            vec!["c", "a"],
        ),
        (
            "evicted first among the terminated",
            vec![
                ("a", "Running", ""),
                ("b", "Succeeded", ""),
                ("c", "Failed", "Evicted"),
            ],
            1,
            vec!["c"],
        ),
        (
            "pending and unknown are not terminated",
            vec![
                ("a", "Pending", ""),
                ("b", "Unknown", ""),
                ("c", "Failed", ""),
            ],
            1,
            vec![],
        ),
    ];
    for (name, pods, threshold, expected) in cases {
        let pods: Vec<Pod> = pods
            .iter()
            .zip(0..)
            .map(|((name, phase, reason), created)| info(name, phase, reason, created))
            .collect();
        assert_eq!(
            names(&terminated_beyond(&pods, threshold)),
            expected,
            "{name}"
        );
    }
}

#[test]
fn equal_ages_are_ordered_by_name() {
    let pods = [
        info("b", "Failed", "", 5),
        info("a", "Failed", "", 5),
        info("c", "Failed", "", 1),
    ];
    assert_eq!(names(&terminated_beyond(&pods, 1)), ["c", "a"]);
}

#[test]
fn unscheduled_terminating_pods() {
    let pod = |name: &str, phase: &str, terminating: bool, node: &str| Pod {
        terminating,
        node: node.to_owned(),
        ..info(name, phase, "", 0)
    };
    let pods = [
        pod("a", "Failed", true, ""),
        pod("b", "Succeeded", true, ""),
        pod("c", "Running", true, ""),
        pod("d", "Failed", false, ""),
        pod("e", "Succeeded", false, "node"),
        pod("f", "Running", true, "node"),
    ];
    assert_eq!(names(&unscheduled_terminating(&pods)), ["a", "b", "c"]);
}

#[test]
fn terminating_pods_on_out_of_service_nodes() {
    let pod = |name: &str, terminating: bool, node: &str| Pod {
        terminating,
        node: node.to_owned(),
        ..info(name, "Running", "", 0)
    };
    let pods = [
        pod("a1", false, "worker-0"),
        pod("b1", true, "worker-0"),
        pod("b2", true, "worker-1"),
        pod("b3", true, ""),
    ];
    let out: BTreeSet<Box<str>> = ["worker-0".into()].into();
    assert_eq!(names(&terminating_on(&pods, &out)), ["b1"]);
}

fn node(name: &str, ready: &str, taints: &Value) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
        "spec": {"taints": taints},
        "status": {"conditions": [{"type": "Ready", "status": ready}]},
    })
}

fn object(value: &Value) -> Object {
    Object::from_bytes(serde_json::to_vec(value).unwrap().into()).unwrap()
}

#[test]
fn out_of_service_needs_the_taint_and_an_unready_node() {
    let taint = json!([{"key": OUT_OF_SERVICE_TAINT, "effect": "NoExecute"}]);
    assert!(out_of_service(&object(&node("n", "False", &taint))));
    assert!(out_of_service(&object(&node("n", "Unknown", &taint))));
    assert!(!out_of_service(&object(&node("n", "True", &taint))));
    assert!(!out_of_service(&object(&node("n", "False", &json!([])))));
    let no_status = json!({"metadata": {"name": "n"}, "spec": {"taints": [
        {"key": OUT_OF_SERVICE_TAINT, "effect": "NoExecute"},
    ]}});
    assert!(out_of_service(&object(&no_status)));
}

#[test]
fn quarantine_before_a_missing_node_counts_as_gone() {
    let on = |node: &str| Pod {
        node: node.to_owned(),
        ..info("p", "Running", "", 0)
    };
    let pods = [on("existing"), on("missing"), on("")];
    let existing: BTreeSet<Box<str>> = ["existing".into()].into();
    let quarantine = Duration::from_secs(40);
    let start = Instant::now();
    let mut q = Quarantine::default();

    assert!(
        q.missing_long_enough(&pods, &existing, start, quarantine)
            .is_empty()
    );
    let later = start + Duration::from_secs(20);
    assert!(
        q.missing_long_enough(&pods, &existing, later, quarantine)
            .is_empty()
    );
    let due = start + Duration::from_secs(40);
    assert_eq!(
        q.missing_long_enough(&pods, &existing, due, quarantine),
        ["missing".into()]
    );
    // Seen again, the clock starts over.
    assert!(
        q.missing_long_enough(&pods, &existing, due, quarantine)
            .is_empty()
    );

    // A node that shows up during the quarantine is not reported.
    let mut q = Quarantine::default();
    q.missing_long_enough(&pods, &existing, start, quarantine);
    let both: BTreeSet<Box<str>> = ["existing".into(), "missing".into()].into();
    assert!(
        q.missing_long_enough(&pods, &both, due, quarantine)
            .is_empty()
    );
    assert!(q.0.is_empty());
}

#[test]
fn marking_failed() {
    let mut running = json!({"metadata": {"generation": 2}, "status": {"phase": "Running"}});
    let condition = json!({"type": "DisruptionTarget", "status": "True", "reason": "R"});
    assert!(mark_failed(&mut running, Some(condition)));
    assert_eq!(
        running["status"],
        json!({
            "phase": "Failed", "observedGeneration": 2,
            "conditions": [{"type": "DisruptionTarget", "status": "True", "reason": "R",
                            "observedGeneration": 2}],
        })
    );
    for phase in ["Succeeded", "Failed"] {
        let mut done = json!({"status": {"phase": phase}});
        assert!(!mark_failed(&mut done, None));
        assert_eq!(done, json!({"status": {"phase": phase}}));
    }
    let mut bare = json!({"metadata": {}});
    assert!(mark_failed(&mut bare, None));
    assert_eq!(bare["status"], json!({"phase": "Failed"}));
}

struct Cluster {
    api: Arc<FakeClient>,
    _tasks: tokio::task::JoinSet<()>,
    _stop: tokio::sync::watch::Sender<bool>,
}

impl Cluster {
    fn start(threshold: usize) -> Self {
        let api = Arc::new(FakeClient::new());
        let config = PodGcConfig {
            terminated_pod_threshold: threshold,
            ..PodGcConfig::default()
        };
        let ctx = Arc::new(Context::new(api.clone(), Arc::new(FakeClock::new())));
        let controller = PodGcController::new(&ctx, config);
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(controller.run(stopped.clone()));
        tasks.spawn(async move { ctx.run(stopped).await });
        Self {
            api,
            _tasks: tasks,
            _stop: stop,
        }
    }

    async fn create(&self, gvr: GroupVersionResource, body: &Value) {
        let scope = if gvr == PODS {
            ResourceScope::namespaced(gvr, "default")
        } else {
            ResourceScope::all(gvr)
        };
        self.api
            .create(
                &scope,
                serde_json::to_vec(body).unwrap().into(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn pod(&self, name: &str, node: &str, phase: &str, finalizers: &[&str]) {
        let body = json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "finalizers": finalizers},
            "spec": {"nodeName": node},
            "status": {"phase": phase},
        });
        self.create(PODS.clone(), &body).await;
    }

    async fn get(&self, name: &str) -> Option<Value> {
        self.api
            .get(&ResourceRef::namespaced(PODS.clone(), "default", name))
            .await
            .ok()
            .map(|pod| pod.decode().unwrap())
    }

    async fn delete(&self, gvr: GroupVersionResource, name: &str) {
        let target = if gvr == PODS {
            ResourceRef::namespaced(gvr, "default", name)
        } else {
            ResourceRef::cluster(gvr, name)
        };
        self.api
            .delete(&target, &DeleteOptions::default())
            .await
            .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn orphans_are_failed_and_deleted_after_the_quarantine() {
    let cluster = Cluster::start(0);
    cluster
        .create(NODES.clone(), &node("alive", "True", &json!([])))
        .await;
    cluster
        .create(NODES.clone(), &node("doomed", "True", &json!([])))
        .await;
    cluster.pod("stays", "alive", "Running", &[]).await;
    cluster.pod("orphan", "doomed", "Running", &[]).await;
    cluster
        .pod("held", "doomed", "Running", &["test/hold"])
        .await;
    cluster.pod("unscheduled", "", "Pending", &[]).await;
    cluster.pod("ghost", "never-existed", "Running", &[]).await;

    tokio::time::sleep(Duration::from_secs(30)).await;
    cluster.delete(NODES.clone(), "doomed").await;

    // First noticed at the next pass, then 40 s of quarantine, then the pass after that.
    tokio::time::sleep(Duration::from_secs(45)).await;
    assert!(cluster.get("orphan").await.is_some());
    assert!(cluster.get("ghost").await.is_none());
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(cluster.get("orphan").await.is_none());
    assert!(cluster.get("stays").await.is_some());
    assert!(cluster.get("unscheduled").await.is_some());

    let held = cluster.get("held").await.unwrap();
    assert_eq!(held["status"]["phase"], "Failed");
    let condition = &held["status"]["conditions"][0];
    assert_eq!(condition["type"], "DisruptionTarget");
    assert_eq!(condition["reason"], "DeletionByPodGC");
    assert_eq!(condition["message"], "PodGC: node no longer exists");
    assert!(held["metadata"]["deletionTimestamp"].is_string());
}

#[tokio::test(start_paused = true)]
async fn a_node_that_returns_keeps_its_pods() {
    let cluster = Cluster::start(0);
    cluster.pod("early", "late-node", "Running", &[]).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    cluster
        .create(NODES.clone(), &node("late-node", "True", &json!([])))
        .await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(cluster.get("early").await.is_some());
}

#[tokio::test(start_paused = true)]
async fn terminated_pods_are_trimmed_to_the_threshold() {
    let cluster = Cluster::start(2);
    cluster
        .create(NODES.clone(), &node("n", "True", &json!([])))
        .await;
    for (time, name, phase) in [
        (1, "oldest", "Succeeded"),
        (2, "old", "Failed"),
        (3, "new", "Succeeded"),
        (4, "newest", "Failed"),
        (5, "running", "Running"),
    ] {
        cluster.api.set_now(Time::from_unix(time));
        cluster.pod(name, "n", phase, &[]).await;
    }
    tokio::time::sleep(Duration::from_secs(25)).await;
    for (name, kept) in [
        ("oldest", false),
        ("old", false),
        ("new", true),
        ("newest", true),
        ("running", true),
    ] {
        assert_eq!(cluster.get(name).await.is_some(), kept, "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn stuck_terminating_pods_are_removed() {
    let cluster = Cluster::start(0);
    let taint = json!([{"key": OUT_OF_SERVICE_TAINT, "effect": "NoExecute"}]);
    cluster
        .create(NODES.clone(), &node("out", "False", &taint))
        .await;
    cluster
        .create(NODES.clone(), &node("down", "False", &json!([])))
        .await;
    for (name, node) in [("on-out", "out"), ("on-down", "down"), ("nowhere", "")] {
        cluster.pod(name, node, "Running", &["kubelet"]).await;
    }
    cluster.pod("running-on-out", "out", "Running", &[]).await;
    for name in ["on-out", "on-down", "nowhere"] {
        cluster.delete(PODS.clone(), name).await;
    }

    tokio::time::sleep(Duration::from_secs(25)).await;
    // The finalizer keeps the pods visible; the forced deletion shows as the failed phase.
    let phase = |pod: Option<Value>| pod.unwrap()["status"]["phase"].clone();
    assert_eq!(phase(cluster.get("on-out").await), "Failed");
    assert_eq!(phase(cluster.get("nowhere").await), "Failed");
    assert_eq!(phase(cluster.get("on-down").await), "Running");
    assert_eq!(phase(cluster.get("running-on-out").await), "Running");
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_panics_its_collection_holds_up_no_other() {
    let mut h = Harness::new();
    let config = PodGcConfig {
        terminated_pod_threshold: 1,
        ..PodGcConfig::default()
    };
    let controller = PodGcController::new(&h.ctx, config);
    h.break_at(Some("a-broken"));
    for name in ["a-broken", "b", "c"] {
        h.create(&PODS, "default", &json!({"metadata": {"name": name}}))
            .await;
        h.finish_pod("default", name, "Failed").await;
        h.advance(Duration::from_secs(2)).await;
    }
    h.spawn(move |shutdown| controller.run(shutdown));
    h.settle().await;
    assert!(h.try_get(&PODS, "default", "a-broken").await.is_some());
    assert!(h.try_get(&PODS, "default", "b").await.is_none());
    assert!(h.try_get(&PODS, "default", "c").await.is_some());
    h.stop().await;
}
