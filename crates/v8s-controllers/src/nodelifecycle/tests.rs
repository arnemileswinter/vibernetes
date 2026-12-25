use v8s_api::client::DeleteOptions;
use v8s_api::client::fake::FakeClient;
use v8s_api::time::MicroTime as ApiMicroTime;
use v8s_metrics::{Format, parse, render};

use super::*;
use v8s_api::ident::ResourceScope;

const START: i64 = 100_000;

fn object(value: &Value) -> Object {
    Object::from_bytes(serde_json::to_vec(value).unwrap().into()).unwrap()
}

fn view(value: &Value) -> NodeView {
    NodeView::of(&object(value))
}

fn taint(key: &str, effect: &str) -> Value {
    json!({"key": key, "effect": effect})
}

#[test]
fn no_schedule_taints_follow_conditions() {
    let cond = |type_: &str, status: &str| json!({"type": type_, "status": status});
    let cases: Vec<(&str, Value, Vec<&str>, Vec<&str>)> = vec![
        (
            "network unavailable",
            json!({"status": {"conditions": [
                cond("Ready", "True"), cond("NetworkUnavailable", "True"),
            ]}}),
            vec!["node.kubernetes.io/network-unavailable"],
            vec![],
        ),
        (
            "every pressure and unschedulable",
            json!({
                "spec": {"unschedulable": true},
                "status": {"conditions": [
                    cond("Ready", "True"), cond("MemoryPressure", "True"),
                    cond("DiskPressure", "True"), cond("PIDPressure", "True"),
                ]},
            }),
            vec![
                "node.kubernetes.io/memory-pressure",
                "node.kubernetes.io/disk-pressure",
                "node.kubernetes.io/pid-pressure",
                UNSCHEDULABLE,
            ],
            vec![],
        ),
        (
            "not ready",
            json!({"status": {"conditions": [cond("Ready", "False")]}}),
            vec![NOT_READY],
            vec![],
        ),
        (
            "unreachable replaces not ready",
            json!({
                "spec": {"taints": [taint(NOT_READY, NO_SCHEDULE)]},
                "status": {"conditions": [cond("Ready", "Unknown")]},
            }),
            vec![UNREACHABLE],
            vec![NOT_READY],
        ),
        (
            "recovered",
            json!({
                "spec": {"taints": [
                    taint(NOT_READY, NO_SCHEDULE),
                    taint(UNSCHEDULABLE, NO_SCHEDULE),
                    taint("node.kubernetes.io/disk-pressure", NO_SCHEDULE),
                ]},
                "status": {"conditions": [cond("Ready", "True"), cond("DiskPressure", "False")]},
            }),
            vec![],
            vec![NOT_READY, UNSCHEDULABLE, "node.kubernetes.io/disk-pressure"],
        ),
        (
            "taints of others and other effects are not touched",
            json!({
                "spec": {"taints": [
                    taint("example.com/mine", NO_SCHEDULE),
                    taint(NOT_READY, NO_EXECUTE),
                    taint(UNREACHABLE, NO_EXECUTE),
                ]},
                "status": {"conditions": [cond("Ready", "True")]},
            }),
            vec![],
            vec![],
        ),
        (
            "already in place",
            json!({
                "spec": {"unschedulable": true, "taints": [
                    taint(UNSCHEDULABLE, NO_SCHEDULE), taint(NOT_READY, NO_SCHEDULE),
                ]},
                "status": {"conditions": [cond("Ready", "False")]},
            }),
            vec![],
            vec![],
        ),
        ("no status at all", json!({}), vec![], vec![]),
    ];
    for (name, node, add, remove) in cases {
        assert_eq!(
            no_schedule_changes(&view(&node)),
            (add, own(&remove)),
            "{name}"
        );
    }
}

fn own(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

#[test]
fn legacy_labels_mirror_the_stable_ones() {
    let labels = |value: Value| {
        object(&json!({"metadata": {"labels": value}}))
            .meta
            .labels
            .clone()
    };
    let cases = [
        (json!({}), vec![]),
        (json!({"beta.kubernetes.io/os": "linux"}), vec![]),
        (
            json!({"kubernetes.io/os": "linux", "kubernetes.io/arch": "arm64"}),
            vec![
                ("beta.kubernetes.io/os", "linux".to_owned()),
                ("beta.kubernetes.io/arch", "arm64".to_owned()),
            ],
        ),
        (
            json!({"kubernetes.io/os": "linux", "beta.kubernetes.io/os": "windows",
                   "kubernetes.io/arch": "arm64", "beta.kubernetes.io/arch": "arm64"}),
            vec![("beta.kubernetes.io/os", "linux".to_owned())],
        ),
    ];
    for (given, expected) in cases {
        assert_eq!(label_changes(&labels(given.clone())), expected, "{given}");
    }
}

fn ready(status: &str, heartbeat: i64) -> NodeCondition {
    NodeCondition {
        type_: "Ready".to_owned(),
        status: status.to_owned(),
        last_heartbeat_time: Some(meta_time(Time::from_unix(heartbeat))),
        last_transition_time: Some(meta_time(Time::from_unix(1))),
        ..NodeCondition::default()
    }
}

fn at(seconds: i64) -> Time {
    Time::from_unix(seconds)
}

fn lease_at(seconds: i64) -> Option<Timestamp> {
    Some(Timestamp::from_second(seconds).unwrap())
}

#[test]
fn a_node_that_never_reported_gets_the_startup_grace_from_its_creation() {
    let config = NodeLifecycleConfig::default();
    let first = probe(None, None, at(100), None, at(110), &config);
    assert_eq!(first.health.probe, at(100));
    assert_eq!(first.observed.status, "Unknown");
    assert_eq!(first.observed.last_heartbeat_time, Some(meta_time(at(100))));
    assert!(!first.silent);

    let on_time = probe(
        Some(first.health.clone()),
        None,
        at(100),
        None,
        at(160),
        &config,
    );
    assert!(!on_time.silent);
    let late = probe(Some(first.health), None, at(100), None, at(161), &config);
    assert!(late.silent);
}

#[test]
fn heartbeats_and_lease_renewals_are_signs_of_life() {
    let config = NodeLifecycleConfig::default();
    let first = probe(
        None,
        Some(&ready("True", 5)),
        at(0),
        None,
        at(1000),
        &config,
    );
    assert_eq!(first.health.probe, at(1000));
    assert_eq!(first.observed, ready("True", 5));

    // Nothing new: the probe time stays, and the grace runs out after 50 s.
    let quiet = probe(
        Some(first.health.clone()),
        Some(&ready("True", 5)),
        at(0),
        None,
        at(1050),
        &config,
    );
    assert_eq!(quiet.health, first.health);
    assert!(!quiet.silent);
    let silent = probe(
        Some(first.health.clone()),
        Some(&ready("True", 5)),
        at(0),
        None,
        at(1051),
        &config,
    );
    assert!(silent.silent);

    let heartbeat = probe(
        Some(first.health.clone()),
        Some(&ready("True", 1040)),
        at(0),
        None,
        at(1051),
        &config,
    );
    assert_eq!(heartbeat.health.probe, at(1051));
    assert!(!heartbeat.silent);

    let leased = probe(
        Some(first.health.clone()),
        Some(&ready("True", 5)),
        at(0),
        lease_at(1045),
        at(1051),
        &config,
    );
    assert_eq!(leased.health.probe, at(1051));
    assert_eq!(leased.health.lease_renewed, lease_at(1045));
    assert!(!leased.silent);

    // The same renewal seen again is no news.
    let stale = probe(
        Some(leased.health.clone()),
        Some(&ready("True", 5)),
        at(0),
        lease_at(1045),
        at(1102),
        &config,
    );
    assert_eq!(stale.health, leased.health);
    assert!(stale.silent);
    let renewed = probe(
        Some(leased.health),
        Some(&ready("True", 5)),
        at(0),
        lease_at(1100),
        at(1102),
        &config,
    );
    assert!(!renewed.silent);
}

#[test]
fn a_first_status_starts_a_fresh_grace_period() {
    let config = NodeLifecycleConfig::default();
    let waiting = probe(None, None, at(100), None, at(150), &config);
    let reported = probe(
        Some(waiting.health),
        Some(&ready("True", 155)),
        at(100),
        None,
        at(159),
        &config,
    );
    assert_eq!(reported.health.probe, at(159));
    assert_eq!(reported.health.ready, Some(ready("True", 155)));
}

#[test]
fn unknown_conditions_for_a_silent_node() {
    let mut node = json!({"status": {"conditions": [
        {"type": "Ready", "status": "True", "reason": "KubeletReady",
         "lastHeartbeatTime": "2000-01-01T00:00:00Z", "lastTransitionTime": "2000-01-01T00:00:00Z"},
        {"type": "MemoryPressure", "status": "Unknown", "reason": "Kept"},
        {"type": "NetworkUnavailable", "status": "False"},
    ]}});
    mark_unknown(&mut node, at(0), at(60));
    assert_eq!(
        node["status"]["conditions"],
        json!([
            {"type": "Ready", "status": "Unknown", "reason": "NodeStatusUnknown",
             "message": "Kubelet stopped posting node status.",
             "lastHeartbeatTime": "2000-01-01T00:00:00Z",
             "lastTransitionTime": "1970-01-01T00:01:00Z"},
            {"type": "MemoryPressure", "status": "Unknown", "reason": "Kept"},
            {"type": "NetworkUnavailable", "status": "False"},
            {"type": "DiskPressure", "status": "Unknown", "reason": "NodeStatusNeverUpdated",
             "message": "Kubelet never posted node status.",
             "lastHeartbeatTime": "1970-01-01T00:00:00Z",
             "lastTransitionTime": "1970-01-01T00:01:00Z"},
            {"type": "PIDPressure", "status": "Unknown", "reason": "NodeStatusNeverUpdated",
             "message": "Kubelet never posted node status.",
             "lastHeartbeatTime": "1970-01-01T00:00:00Z",
             "lastTransitionTime": "1970-01-01T00:01:00Z"},
        ])
    );

    let mut bare = json!({});
    mark_unknown(&mut bare, at(0), at(60));
    assert_eq!(bare["status"]["conditions"].as_array().unwrap().len(), 4);
    assert_eq!(
        bare["status"]["conditions"][0]["reason"],
        "NodeStatusNeverUpdated"
    );
}

#[test]
fn swapping_taints() {
    let other = json!({"key": "example.com/x", "effect": NO_SCHEDULE, "value": "v"});
    let old = json!({"key": NOT_READY, "effect": NO_EXECUTE, "timeAdded": "old"});
    let new = json!({"key": NOT_READY, "effect": NO_EXECUTE, "timeAdded": "new"});
    let unreachable = json!({"key": UNREACHABLE, "effect": NO_EXECUTE});
    let no_schedule = json!({"key": UNREACHABLE, "effect": NO_SCHEDULE});

    assert_eq!(
        swapped_taints(
            std::slice::from_ref(&other),
            std::slice::from_ref(&new),
            &[(UNREACHABLE, NO_EXECUTE)]
        ),
        Some(vec![other.clone(), new.clone()])
    );
    assert_eq!(
        swapped_taints(
            &[
                unreachable.clone(),
                other.clone(),
                no_schedule.clone(),
                old.clone()
            ],
            std::slice::from_ref(&new),
            &[(UNREACHABLE, NO_EXECUTE)]
        ),
        Some(vec![other.clone(), no_schedule, new.clone()])
    );
    assert_eq!(
        swapped_taints(
            std::slice::from_ref(&other),
            &[],
            &[(NOT_READY, NO_EXECUTE)]
        ),
        None
    );
    assert_eq!(
        swapped_taints(std::slice::from_ref(&new), std::slice::from_ref(&new), &[]),
        None
    );
    assert_eq!(
        swapped_taints(&[old], &[], &[(NOT_READY, NO_EXECUTE)]),
        Some(vec![])
    );
}

#[test]
fn only_pods_claiming_readiness_are_marked() {
    let mut ready = json!({"status": {"conditions": [
        {"type": "Initialized", "status": "True"},
        {"type": "Ready", "status": "True", "lastTransitionTime": "2000-01-01T00:00:00Z"},
    ]}});
    assert!(claims_ready(&object(&ready)));
    assert!(mark_not_ready(&mut ready, at(60)));
    assert_eq!(
        ready["status"]["conditions"],
        json!([
            {"type": "Initialized", "status": "True"},
            {"type": "Ready", "status": "False", "lastTransitionTime": "1970-01-01T00:01:00Z"},
        ])
    );
    assert!(!claims_ready(&object(&ready)));
    assert!(!mark_not_ready(&mut ready, at(90)));
    let mut none = json!({"status": {"conditions": [{"type": "Initialized", "status": "True"}]}});
    assert!(!claims_ready(&object(&none)));
    assert!(!mark_not_ready(&mut none, at(0)));
    assert!(!mark_not_ready(&mut json!({}), at(0)));
}

struct Cluster {
    api: Arc<FakeClient>,
    started: Instant,
    _tasks: tokio::task::JoinSet<()>,
    kubelets: Vec<tokio::task::JoinHandle<()>>,
    _stop: tokio::sync::watch::Sender<bool>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for kubelet in &self.kubelets {
            kubelet.abort();
        }
    }
}

struct Wall(Instant);

impl Clock for Wall {
    fn now(&self) -> Timestamp {
        Timestamp::from_second(wall(self.0).unix()).unwrap()
    }
}

fn wall(started: Instant) -> Time {
    Time::from_unix(START + i64::try_from(started.elapsed().as_secs()).unwrap())
}

async fn put_lease(api: &FakeClient, node: &str, renewed: Time) {
    let body = json!({
        "apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
        "metadata": {"name": node, "namespace": NODE_LEASE_NAMESPACE},
        "spec": {"holderIdentity": node,
                 "renewTime": ApiMicroTime::from_unix(renewed.unix(), 0).to_string()},
    });
    let scope = ResourceScope::namespaced(LEASES.clone(), NODE_LEASE_NAMESPACE);
    let bytes: Bytes = serde_json::to_vec(&body).unwrap().into();
    let options = WriteOptions::default();
    if api
        .update(&scope.object(node), bytes.clone(), &options)
        .await
        .is_err()
    {
        api.create(&scope, bytes, &options).await.unwrap();
    }
}

impl Cluster {
    fn start() -> Self {
        let api = Arc::new(FakeClient::new());
        let started = Instant::now();
        api.set_now(Time::from_unix(START));
        let ctx = Arc::new(Context::new(api.clone(), Arc::new(Wall(started))));
        let controller = NodeLifecycleController::new(&ctx, NodeLifecycleConfig::default());
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(controller.run(stopped.clone()));
        tasks.spawn(async move { ctx.run(stopped).await });
        Self {
            api,
            started,
            _tasks: tasks,
            kubelets: Vec::new(),
            _stop: stop,
        }
    }

    /// A node whose kubelet reported ready once, at creation.
    async fn node(&self, name: &str) {
        self.node_with_labels(name, &json!({})).await;
    }

    async fn node_with_labels(&self, name: &str, labels: &Value) {
        let now = wall(self.started).to_string();
        self.api.set_now(wall(self.started));
        let body = json!({
            "apiVersion": "v1", "kind": "Node",
            "metadata": {"name": name, "labels": labels},
            "status": {"conditions": [
                {"type": "Ready", "status": "True", "reason": "KubeletReady",
                 "lastHeartbeatTime": now, "lastTransitionTime": now},
            ]},
        });
        self.create(ResourceScope::all(NODES.clone()), &body).await;
    }

    async fn create(&self, scope: ResourceScope, body: &Value) {
        self.api
            .create(
                &scope,
                serde_json::to_vec(body).unwrap().into(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    /// Keeps renewing the leases of the nodes, as their kubelets would.
    fn kubelets(&mut self, nodes: &[&str]) -> usize {
        let api = self.api.clone();
        let started = self.started;
        let nodes = own(nodes);
        self.kubelets.push(tokio::spawn(async move {
            loop {
                for node in &nodes {
                    put_lease(&api, node, wall(started)).await;
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }));
        self.kubelets.len() - 1
    }

    async fn pod(&self, name: &str, node: &str, ready: &str) {
        let body = json!({
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": name},
            "spec": {"nodeName": node},
            "status": {"conditions": [{"type": "Ready", "status": ready}]},
        });
        self.create(ResourceScope::namespaced(PODS.clone(), "default"), &body)
            .await;
    }

    async fn get(&self, target: ResourceRef) -> Value {
        self.api.get(&target).await.unwrap().decode().unwrap()
    }

    async fn get_node(&self, name: &str) -> Value {
        self.get(ResourceRef::cluster(NODES.clone(), name)).await
    }

    async fn ready_of(&self, node: &str) -> Value {
        let node = self.get_node(node).await;
        node["status"]["conditions"]
            .as_array()
            .and_then(|c| c.iter().find(|c| c["type"] == "Ready").cloned())
            .unwrap_or(Value::Null)
    }

    /// The node's taints as `key:effect`, sorted.
    async fn taints(&self, node: &str) -> Vec<String> {
        let node = self.get_node(node).await;
        let mut taints: Vec<String> = node["spec"]["taints"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|t| {
                format!(
                    "{}:{}",
                    t["key"]
                        .as_str()
                        .unwrap()
                        .trim_start_matches("node.kubernetes.io/"),
                    t["effect"].as_str().unwrap()
                )
            })
            .collect();
        taints.sort();
        taints
    }

    async fn pod_ready(&self, name: &str) -> Value {
        let pod = self
            .get(ResourceRef::namespaced(PODS.clone(), "default", name))
            .await;
        pod["status"]["conditions"][0]["status"].clone()
    }

    async fn set_ready(&self, node: &str, status: &str) {
        let now = wall(self.started).to_string();
        let patch = json!({"status": {"conditions": [
            {"type": "Ready", "status": status, "reason": "Kubelet",
             "lastHeartbeatTime": now, "lastTransitionTime": now},
        ]}});
        self.api
            .patch(
                &ResourceRef::cluster(NODES.clone(), node),
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }
}

async fn sleep(seconds: u64) {
    tokio::time::sleep(Duration::from_secs(seconds)).await;
}

#[tokio::test(start_paused = true)]
async fn a_node_that_stops_renewing_its_lease_becomes_unreachable() {
    let mut cluster = Cluster::start();
    cluster.node("alive").await;
    cluster.node("dying").await;
    cluster.kubelets(&["alive"]);
    let dying = cluster.kubelets(&["dying"]);
    cluster.pod("on-dying", "dying", "True").await;
    cluster.pod("unready-on-dying", "dying", "False").await;
    cluster.pod("on-alive", "alive", "True").await;

    sleep(123).await;
    assert_eq!(cluster.ready_of("dying").await["status"], "True");
    assert!(cluster.taints("dying").await.is_empty());

    // The last renewal was at 120 s; the grace of 50 s is over at the look after 170 s.
    cluster.kubelets[dying].abort();
    sleep(45).await;
    assert_eq!(cluster.ready_of("dying").await["status"], "True");
    sleep(20).await;
    let ready = cluster.ready_of("dying").await;
    assert_eq!(ready["status"], "Unknown");
    assert_eq!(ready["reason"], "NodeStatusUnknown");
    assert_eq!(ready["message"], "Kubelet stopped posting node status.");
    assert_eq!(
        cluster.taints("dying").await,
        ["unreachable:NoExecute", "unreachable:NoSchedule"]
    );
    assert_eq!(cluster.pod_ready("on-dying").await, "False");
    assert_eq!(cluster.pod_ready("unready-on-dying").await, "False");
    assert_eq!(cluster.pod_ready("on-alive").await, "True");
    assert_eq!(cluster.ready_of("alive").await["status"], "True");
    assert!(cluster.taints("alive").await.is_empty());

    // A pod bound to the dead node later is marked as well.
    cluster.pod("late", "dying", "True").await;
    sleep(1).await;
    assert_eq!(cluster.pod_ready("late").await, "False");

    // The kubelet comes back and reports.
    cluster.kubelets(&["dying"]);
    cluster.set_ready("dying", "True").await;
    sleep(6).await;
    assert!(cluster.taints("dying").await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_node_that_never_reports_is_unknown_after_the_startup_grace() {
    let mut cluster = Cluster::start();
    cluster.node("alive").await;
    cluster.kubelets(&["alive"]);
    cluster
        .create(
            ResourceScope::all(NODES.clone()),
            &json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "fake"}}),
        )
        .await;
    sleep(58).await;
    assert_eq!(cluster.ready_of("fake").await, Value::Null);
    sleep(8).await;
    let ready = cluster.ready_of("fake").await;
    assert_eq!(ready["status"], "Unknown");
    assert_eq!(ready["reason"], "NodeStatusNeverUpdated");
    assert_eq!(ready["message"], "Kubelet never posted node status.");
    assert_eq!(
        cluster.taints("fake").await,
        ["unreachable:NoExecute", "unreachable:NoSchedule"]
    );

    // Its deletion is taken in stride.
    cluster
        .api
        .delete(
            &ResourceRef::cluster(NODES.clone(), "fake"),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    sleep(30).await;
    assert_eq!(cluster.ready_of("alive").await["status"], "True");
}

#[tokio::test(start_paused = true)]
async fn when_every_node_is_silent_none_is_evicted_from() {
    let mut cluster = Cluster::start();
    cluster.node("only").await;
    let kubelet = cluster.kubelets(&["only"]);
    cluster.pod("pod", "only", "True").await;
    sleep(30).await;
    cluster.kubelets[kubelet].abort();
    sleep(120).await;
    assert_eq!(cluster.ready_of("only").await["status"], "Unknown");
    // New pods are kept away, running ones are left alone.
    assert_eq!(cluster.taints("only").await, ["unreachable:NoSchedule"]);
    assert_eq!(cluster.pod_ready("pod").await, "False");
}

#[tokio::test(start_paused = true)]
async fn not_ready_nodes_are_tainted_at_the_eviction_rate() {
    let mut cluster = Cluster::start();
    let names = ["n1", "n2", "n3", "n4", "n5"];
    for name in names {
        cluster.node(name).await;
    }
    cluster.kubelets(&names);
    sleep(12).await;
    cluster.set_ready("n1", "False").await;
    cluster.set_ready("n2", "False").await;
    sleep(6).await;
    let no_execute = |taints: Vec<String>| taints.contains(&"not-ready:NoExecute".to_owned());
    let tainted = [
        no_execute(cluster.taints("n1").await),
        no_execute(cluster.taints("n2").await),
    ];
    assert_eq!(
        tainted.iter().filter(|t| **t).count(),
        1,
        "one node per ten seconds"
    );
    assert!(
        cluster
            .taints("n1")
            .await
            .contains(&"not-ready:NoSchedule".to_owned())
    );
    assert!(
        cluster
            .taints("n2")
            .await
            .contains(&"not-ready:NoSchedule".to_owned())
    );
    sleep(10).await;
    assert!(no_execute(cluster.taints("n1").await));
    assert!(no_execute(cluster.taints("n2").await));

    // Not ready turning unreachable swaps the taint without waiting for a token.
    cluster.set_ready("n1", "Unknown").await;
    sleep(6).await;
    assert_eq!(
        cluster.taints("n1").await,
        ["unreachable:NoExecute", "unreachable:NoSchedule"]
    );

    cluster.set_ready("n1", "True").await;
    cluster.set_ready("n2", "True").await;
    sleep(6).await;
    assert!(cluster.taints("n1").await.is_empty());
    assert!(cluster.taints("n2").await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn each_zone_is_tainted_at_its_own_rate_until_no_zone_answers() {
    let mut cluster = Cluster::start();
    let names = ["a1", "a2", "b1", "b2"];
    for name in names {
        let labels = json!({"topology.kubernetes.io/zone": &name[..1]});
        cluster.node_with_labels(name, &labels).await;
    }
    cluster.kubelets(&names);
    let tainted = async |cluster: &Cluster| {
        let mut tainted = Vec::new();
        for name in names {
            let taints = cluster.taints(name).await;
            if taints.contains(&"not-ready:NoExecute".to_owned()) {
                tainted.push(name);
            }
        }
        tainted
    };
    sleep(12).await;
    cluster.set_ready("a2", "False").await;
    cluster.set_ready("b2", "False").await;
    sleep(6).await;
    assert_eq!(tainted(&cluster).await, ["a2", "b2"]);

    // One zone without a ready node is that zone's trouble while another answers.
    cluster.set_ready("b1", "False").await;
    sleep(16).await;
    assert_eq!(tainted(&cluster).await, ["a2", "b1", "b2"]);

    cluster.set_ready("a1", "False").await;
    sleep(60).await;
    assert!(tainted(&cluster).await.is_empty());

    // Each zone starts over without a token.
    cluster.set_ready("a1", "True").await;
    sleep(6).await;
    assert!(tainted(&cluster).await.is_empty());
    sleep(10).await;
    let again = tainted(&cluster).await;
    assert_eq!(again.len(), 2, "{again:?}");
    assert_eq!(again[0], "a2");
    sleep(10).await;
    assert_eq!(tainted(&cluster).await, ["a2", "b1", "b2"]);
}

#[tokio::test(start_paused = true)]
async fn node_changes_are_mirrored_into_taints_and_labels() {
    let mut cluster = Cluster::start();
    cluster.node("n").await;
    cluster.node("other").await;
    cluster.kubelets(&["n", "other"]);
    let patch = json!({
        "metadata": {"labels": {"kubernetes.io/os": "linux", "kubernetes.io/arch": "arm64"}},
        "spec": {"unschedulable": true,
                 "taints": [{"key": "example.com/mine", "effect": "NoExecute"}]},
    });
    let target = ResourceRef::cluster(NODES.clone(), "n");
    cluster
        .api
        .patch(
            &target,
            Patch::merge(patch.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    sleep(1).await;
    assert_eq!(
        cluster.taints("n").await,
        ["example.com/mine:NoExecute", "unschedulable:NoSchedule"]
    );
    let node = cluster.get_node("n").await;
    assert_eq!(node["metadata"]["labels"]["beta.kubernetes.io/os"], "linux");
    assert_eq!(
        node["metadata"]["labels"]["beta.kubernetes.io/arch"],
        "arm64"
    );
    assert!(node["spec"]["taints"][1]["timeAdded"].is_string());

    cluster
        .api
        .patch(
            &target,
            Patch::merge(r#"{"spec":{"unschedulable":null}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    sleep(1).await;
    assert_eq!(cluster.taints("n").await, ["example.com/mine:NoExecute"]);
}

#[tokio::test(start_paused = true)]
async fn registration_unreachability_and_removal_are_recorded() {
    let mut cluster = Cluster::start();
    cluster.node("alive").await;
    cluster.node("dying").await;
    cluster.kubelets(&["alive"]);
    cluster.pod("on-dying", "dying", "True").await;
    sleep(70).await;
    cluster
        .api
        .delete(
            &ResourceRef::cluster(NODES.clone(), "dying"),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    sleep(10).await;

    let events = cluster
        .api
        .list(
            &ResourceScope::all(crate::framework::resource::EVENTS.clone()),
            &v8s_api::client::ListOptions::default(),
        )
        .await
        .unwrap();
    let mut recorded: Vec<(String, String, String)> = events
        .items
        .iter()
        .map(|event| {
            let event: Value = event.decode().unwrap();
            let text = |field: &str| event[field].as_str().unwrap_or_default().to_owned();
            (text("type"), text("reason"), text("message"))
        })
        .filter(|(_, _, message)| !message.contains("alive"))
        .collect();
    recorded.sort();
    let expected = [
        (
            "Normal",
            "NodeNotReady",
            "Node dying status is now: NodeNotReady",
        ),
        (
            "Normal",
            "RegisteredNode",
            "Node dying event: Registered Node dying in Controller",
        ),
        (
            "Normal",
            "RemovingNode",
            "Node dying event: Removing Node dying from Controller",
        ),
        ("Warning", "NodeNotReady", "Node is not ready"),
    ];
    let recorded: Vec<(&str, &str, &str)> = recorded
        .iter()
        .map(|(t, r, m)| (t.as_str(), r.as_str(), m.as_str()))
        .collect();
    assert_eq!(recorded, expected);
}

/// The value of a series, with the zone it is of if it has one.
fn metric(name: &str, zone: Option<&str>) -> Option<f64> {
    let text = render(Format::Text, &[&metrics::METRICS]);
    let key = zone.map(|zone| format!(":\0:{zone}"));
    parse(&text)
        .map(Result::unwrap)
        .find(|sample| sample.name == name && sample.label("zone") == key.as_deref())
        .map(|sample| sample.value)
}

#[tokio::test(start_paused = true)]
async fn the_state_of_each_zone_and_its_evictions_are_measured() {
    let mut cluster = Cluster::start();
    for (name, zone) in [
        ("n1", "m1"),
        ("n2", "m1"),
        ("n3", "m1"),
        ("n4", "m1"),
        ("gone", "m2"),
    ] {
        let labels = json!({"topology.kubernetes.io/zone": zone});
        cluster.node_with_labels(name, &labels).await;
    }
    cluster.kubelets(&["n1", "n2", "n3", "n4", "gone"]);
    let measured = |zone: &str| {
        [
            "node_collector_zone_size",
            "node_collector_unhealthy_nodes_in_zone",
            "node_collector_zone_health",
            "node_collector_evictions_total",
        ]
        .map(|name| metric(name, Some(zone)))
    };
    sleep(12).await;
    assert_eq!(measured("m1"), [4.0, 0.0, 100.0, 0.0].map(Some));
    assert_eq!(measured("m2"), [1.0, 0.0, 100.0, 0.0].map(Some));

    cluster.set_ready("n1", "False").await;
    let target = ResourceRef::cluster(NODES.clone(), "gone");
    let options = DeleteOptions::default();
    cluster.api.delete(&target, &options).await.unwrap();
    sleep(11).await;
    assert_eq!(measured("m1"), [4.0, 1.0, 75.0, 1.0].map(Some));
    assert_eq!(measured("m2"), [0.0, 0.0, 100.0, 0.0].map(Some));

    // Swapping one taint for the other is no other eviction.
    cluster.set_ready("n1", "Unknown").await;
    sleep(11).await;
    assert_eq!(measured("m1"), [4.0, 1.0, 75.0, 1.0].map(Some));

    for histogram in ["update_node_health", "update_all_nodes_health"] {
        let name = format!("node_collector_{histogram}_duration_seconds_count");
        assert!(
            metric(&name, None).is_some_and(|count| count > 0.0),
            "{name}"
        );
    }
}
