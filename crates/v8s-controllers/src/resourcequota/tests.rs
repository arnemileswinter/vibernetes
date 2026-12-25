use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use serde_json::json;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{DeleteOptions, Patch};

use super::*;
use crate::discovery::Discovered;
use crate::framework::run_workers;

const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
const SECRETS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "secrets");
const SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");
const REPLICA_SETS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "replicasets");
const WIDGETS: GroupVersionResource =
    GroupVersionResource::from_static("example.com", "v1", "widgets");

const NOW: Time = Time::from_unix(5000);

type Expected = Vec<(&'static str, &'static str)>;

fn list(entries: &[(&str, &str)]) -> ResourceList {
    entries
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.parse().unwrap()))
        .collect()
}

fn object(value: &Value) -> Object {
    Object::from_bytes(Bytes::from(serde_json::to_vec(value).unwrap())).unwrap()
}

fn pod(name: &str, phase: &str, cpu: &str, memory: &str, priority: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name},
        "spec": {
            "priorityClassName": priority,
            "containers": [{"name": "c", "resources": {"requests": {"cpu": cpu, "memory": memory}}}],
        },
        "status": {"phase": phase},
    })
}

/// Two running pods and one that has failed.
fn test_pods() -> Vec<Object> {
    [
        pod("pod-running", "Running", "100m", "1Gi", "high"),
        pod("pod-running-2", "Running", "500m", "50Gi", "low"),
        pod("pod-failed", "Failed", "100m", "1Gi", ""),
    ]
    .iter()
    .map(object)
    .collect()
}

fn listed(gvr: &GroupVersionResource, objects: Result<Vec<Object>, &str>) -> Listed {
    Listed {
        evaluator: Evaluator::for_resource(&gvr.group_resource()),
        objects: objects.map_err(str::to_owned),
    }
}

#[expect(clippy::needless_pass_by_value, reason = "callers pass json! literals")]
fn quota(spec: Value, status: Value) -> Quota {
    serde_json::from_value(json!({"spec": spec, "status": status})).unwrap()
}

fn synced(quota: &Quota, listed: &[Listed]) -> (Option<QuotaStatus>, Vec<String>) {
    let hard = quota.spec.hard.clone().unwrap_or_default();
    let (usage, errors) = calculate_usage(&hard, &quota.scope_requirements(), listed, NOW);
    (next_status(quota, usage), errors)
}

fn assert_status(
    name: &str,
    status: Option<QuotaStatus>,
    hard: &ResourceList,
    used: &[(&str, &str)],
) {
    let status = status.unwrap_or_else(|| panic!("{name}: no status update"));
    assert!(
        equals(status.hard.as_ref().unwrap(), hard),
        "{name}: {status:?}"
    );
    assert!(
        equals(status.used.as_ref().unwrap(), &list(used)),
        "{name}: {status:?}"
    );
}

#[test]
fn sync_table() {
    let hard = json!({"cpu": "3", "memory": "100Gi", "pods": "5"});
    let hard_list = list(&[("cpu", "3"), ("memory", "100Gi"), ("pods", "5")]);
    let zero = [("cpu", "0"), ("memory", "0"), ("pods", "0")];
    let both = [("cpu", "600m"), ("memory", "51Gi"), ("pods", "2")];
    let scoped = |scopes: Value, selector: Value| {
        quota(
            json!({"hard": hard, "scopes": scopes, "scopeSelector": selector}),
            json!({}),
        )
    };
    let expressions = |operator: &str, values: &[&str]| {
        json!({"matchExpressions": [
            {"scopeName": "PriorityClass", "operator": operator, "values": values},
        ]})
    };
    let cases: Vec<(&str, Quota, Expected)> = vec![
        (
            "pods",
            quota(json!({"hard": hard}), json!({})),
            both.to_vec(),
        ),
        (
            "non-matching-best-effort-scoped-quota",
            scoped(json!(["BestEffort"]), json!(null)),
            zero.to_vec(),
        ),
        (
            "matching-not-best-effort-scoped-quota",
            scoped(json!(["NotBestEffort"]), json!(null)),
            both.to_vec(),
        ),
        (
            "matching-priorityclass-scoped-quota-OpExists",
            scoped(json!(null), expressions("Exists", &[])),
            both.to_vec(),
        ),
        (
            "matching-priorityclass-scoped-quota-OpIn",
            scoped(json!(null), expressions("In", &["high", "low"])),
            both.to_vec(),
        ),
        (
            "matching-priorityclass-scoped-quota-OpIn-high",
            scoped(json!(null), expressions("In", &["high"])),
            vec![("cpu", "100m"), ("memory", "1Gi"), ("pods", "1")],
        ),
        (
            "matching-priorityclass-scoped-quota-OpNotIn-low",
            scoped(json!(null), expressions("NotIn", &["low"])),
            vec![("cpu", "100m"), ("memory", "1Gi"), ("pods", "1")],
        ),
        (
            "non-matching-priorityclass-scoped-quota-OpIn",
            scoped(json!(null), expressions("In", &["random"])),
            zero.to_vec(),
        ),
        (
            "matching-priorityclass-scoped-quota-OpDoesNotExist",
            scoped(json!(null), expressions("DoesNotExist", &[])),
            zero.to_vec(),
        ),
    ];
    for (name, quota, used) in cases {
        let (status, errors) = synced(&quota, &[listed(&PODS, Ok(test_pods()))]);
        assert!(errors.is_empty(), "{name}: {errors:?}");
        assert_status(name, status, &hard_list, &used);
    }
}

#[test]
fn a_failed_pod_under_not_in_still_counts_only_while_it_holds_resources() {
    // NotIn low matches the running high pod and the failed pod without a class; the failed
    // one is in scope but holds nothing.
    let quota = quota(
        json!({
            "hard": {"count/pods": "9", "pods": "9"},
            "scopeSelector": {"matchExpressions": [
                {"scopeName": "PriorityClass", "operator": "NotIn", "values": ["low"]},
            ]},
        }),
        json!({}),
    );
    let (status, _) = synced(&quota, &[listed(&PODS, Ok(test_pods()))]);
    assert_status(
        "counts",
        status,
        &list(&[("count/pods", "9"), ("pods", "9")]),
        &[("count/pods", "2"), ("pods", "1")],
    );
}

#[test]
fn status_follows_the_spec_and_settles() {
    let pods = || [listed(&PODS, Ok(test_pods()))];

    // spec.hard changed: status.hard follows even though usage did not move.
    let updated = quota(
        json!({"hard": {"cpu": "4"}}),
        json!({"hard": {"cpu": "3"}, "used": {"cpu": "600m"}}),
    );
    let (status, _) = synced(&updated, &pods());
    assert_status(
        "quota-spec-hard-updated",
        status,
        &list(&[("cpu", "4")]),
        &[("cpu", "600m")],
    );

    // A name dropped from spec.hard leaves the status.
    let narrowed = quota(
        json!({"hard": {"cpu": "4"}}),
        json!({"hard": {"cpu": "4", "pods": "1"}, "used": {"cpu": "600m", "pods": "2"}}),
    );
    let (status, _) = synced(&narrowed, &pods());
    assert_status(
        "narrowed",
        status,
        &list(&[("cpu", "4")]),
        &[("cpu", "600m")],
    );

    let unchanged = quota(
        json!({"hard": {"cpu": "4"}}),
        json!({"hard": {"cpu": "4000m"}, "used": {"cpu": "0.6"}}),
    );
    assert_eq!(synced(&unchanged, &pods()), (None, vec![]));

    // A quota limiting nothing gets an empty status once.
    let empty = quota(json!({}), json!({}));
    let (status, _) = synced(&empty, &[]);
    assert_status("empty", status, &ResourceList::new(), &[]);
    let settled = quota(json!({}), json!({"hard": {}, "used": {}}));
    assert_eq!(synced(&settled, &[]), (None, vec![]));
}

#[test]
fn names_nothing_charges_never_get_usage() {
    let quota = quota(
        json!({"hard": {"example.com/unknown": "1", "count/gone.example.com": "1", "pods": "1"}}),
        json!({}),
    );
    let (status, errors) = synced(&quota, &[listed(&PODS, Ok(vec![]))]);
    assert!(errors.is_empty());
    assert_status(
        "unknown",
        status,
        quota.spec.hard.as_ref().unwrap(),
        &[("pods", "0")],
    );
}

#[test]
fn a_failed_list_keeps_the_last_usage_of_its_names() {
    let spec = json!({"hard": {"cpu": "1", "secrets": "5"}});
    let secrets = || {
        listed(
            &SECRETS,
            Ok(vec![object(&json!({"metadata": {"name": "s"}}))]),
        )
    };

    // quota-missing-status-with-calculation-error: the status is still initialised.
    let fresh = quota(spec.clone(), json!({}));
    let (status, errors) = synced(&fresh, &[listed(&PODS, Err("error listing"))]);
    assert_eq!(errors, ["failed to list content: error listing"]);
    assert_status("fresh", status, fresh.spec.hard.as_ref().unwrap(), &[]);

    // quota-missing-status-with-partial-calculation-error
    let (status, errors) = synced(&fresh, &[listed(&PODS, Err("error listing")), secrets()]);
    assert_eq!(errors.len(), 1);
    assert_status(
        "partial",
        status,
        fresh.spec.hard.as_ref().unwrap(),
        &[("secrets", "1")],
    );

    let known = quota(
        spec,
        json!({"hard": {"cpu": "1", "secrets": "5"}, "used": {"cpu": "700m", "secrets": "0"}}),
    );
    let (status, errors) = synced(&known, &[listed(&PODS, Err("error listing")), secrets()]);
    assert_eq!(errors.len(), 1);
    assert_status(
        "known",
        status,
        known.spec.hard.as_ref().unwrap(),
        &[("cpu", "700m"), ("secrets", "1")],
    );
}

struct Resources(Mutex<Vec<ApiResource>>);

impl Discovery for Resources {
    fn preferred_resources(&self) -> Discovered {
        Discovered {
            resources: self.0.lock().unwrap().clone(),
            failures: Vec::new(),
        }
    }
}

fn resource(gvr: GroupVersionResource) -> ApiResource {
    ApiResource {
        gvr,
        kind: "Kind".into(),
        namespaced: true,
        verbs: Verbs::ALL,
    }
}

struct Fixture {
    client: Arc<FakeClient>,
    resources: Arc<Resources>,
    clock: Arc<AtomicI64>,
    ctx: Arc<Context>,
    controller: Arc<ResourceQuotaController>,
    stop: tokio::sync::watch::Sender<bool>,
}

struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> k8s_openapi::jiff::Timestamp {
        k8s_openapi::jiff::Timestamp::from_second(self.0.load(Ordering::SeqCst)).unwrap()
    }
}

fn fixture() -> Fixture {
    let client = Arc::new(FakeClient::new());
    client.set_now(NOW);
    let resources = Arc::new(Resources(Mutex::new(vec![
        resource(PODS),
        resource(SECRETS),
        resource(SERVICES),
        resource(REPLICA_SETS),
        resource(RESOURCE_QUOTAS.clone()),
        ApiResource {
            verbs: Verbs::GET.union(Verbs::LIST),
            ..resource(GroupVersionResource::from_static(
                "",
                "v1",
                "persistentvolumeclaims",
            ))
        },
    ])));
    let clock = Arc::new(AtomicI64::new(NOW.unix()));
    let ctx = Arc::new(Context::new(
        client.clone(),
        Arc::new(TestClock(clock.clone())),
    ));
    let controller = ResourceQuotaController::new(&ctx, resources.clone());
    Fixture {
        client,
        resources,
        clock,
        ctx,
        controller,
        stop: tokio::sync::watch::Sender::new(false),
    }
}

impl Fixture {
    async fn create(&self, gvr: GroupVersionResource, namespace: &str, body: &Value) {
        self.client
            .create(
                &ResourceScope::namespaced(gvr, namespace),
                Bytes::from(serde_json::to_vec(body).unwrap()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn create_quota(&self, namespace: &str, name: &str, spec: Value) {
        let body = json!({
            "apiVersion": "v1", "kind": "ResourceQuota",
            "metadata": {"name": name},
            "spec": spec,
        });
        self.create(RESOURCE_QUOTAS.clone(), namespace, &body).await;
    }

    async fn delete(&self, gvr: GroupVersionResource, namespace: &str, name: &str) {
        self.client
            .delete(
                &ResourceRef::namespaced(gvr, namespace, name),
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn patch(&self, gvr: GroupVersionResource, namespace: &str, name: &str, patch: Value) {
        self.client
            .patch(
                &ResourceRef::namespaced(gvr, namespace, name),
                Patch::merge(serde_json::to_vec(&patch).unwrap()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn status(&self, namespace: &str, name: &str) -> QuotaStatus {
        let object = self
            .client
            .get(&ResourceRef::namespaced(
                RESOURCE_QUOTAS.clone(),
                namespace,
                name,
            ))
            .await
            .unwrap();
        Quota::from_json(&object.bytes).unwrap().status
    }

    async fn assert_used(&self, namespace: &str, name: &str, used: &[(&str, &str)]) {
        let status = self.status(namespace, name).await;
        let actual = status.used.unwrap_or_default();
        assert!(
            equals(&actual, &list(used)),
            "expected {used:?}, got {actual:?}"
        );
    }

    fn start(&self) -> tokio::task::JoinHandle<()> {
        let (ctx, controller) = (self.ctx.clone(), self.controller.clone());
        let stopped = self.stop.subscribe();
        tokio::spawn(async move {
            tokio::join!(
                ctx.run(stopped.clone()),
                run_workers(
                    ctx.informers.clone(),
                    controller.clone(),
                    1,
                    stopped.clone()
                ),
                controller.run(stopped),
            );
        })
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_secs(1)).await;
}

#[tokio::test(start_paused = true)]
async fn a_new_quota_gets_its_status_promptly() {
    let f = fixture();
    f.create(SECRETS, "ns", &json!({"metadata": {"name": "s"}}))
        .await;
    f.create(SECRETS, "other", &json!({"metadata": {"name": "s"}}))
        .await;
    let running = f.start();
    f.create_quota(
        "ns",
        "q",
        json!({"hard": {"secrets": "10", "resourcequotas": "1", "pods": "5", "count/replicasets.apps": "2"}}),
    )
    .await;
    settle().await;
    let status = f.status("ns", "q").await;
    assert!(equals(
        &status.hard.unwrap(),
        &list(&[
            ("secrets", "10"),
            ("resourcequotas", "1"),
            ("pods", "5"),
            ("count/replicasets.apps", "2"),
        ])
    ));
    f.assert_used(
        "ns",
        "q",
        &[
            ("secrets", "1"),
            ("resourcequotas", "1"),
            ("pods", "0"),
            ("count/replicasets.apps", "0"),
        ],
    )
    .await;
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn deletions_replenish_and_creations_wait_for_admission_or_resync() {
    let f = fixture();
    let running = f.start();
    f.create_quota(
        "ns",
        "q",
        json!({"hard": {"secrets": "10", "count/replicasets.apps": "2"}}),
    )
    .await;
    settle().await;
    f.create(SECRETS, "ns", &json!({"metadata": {"name": "a"}}))
        .await;
    f.create(SECRETS, "ns", &json!({"metadata": {"name": "b"}}))
        .await;
    f.create(REPLICA_SETS, "ns", &json!({"metadata": {"name": "rs"}}))
        .await;
    settle().await;
    // Charging creations is admission's part.
    f.assert_used(
        "ns",
        "q",
        &[("secrets", "0"), ("count/replicasets.apps", "0")],
    )
    .await;

    f.delete(SECRETS, "ns", "a").await;
    settle().await;
    f.assert_used(
        "ns",
        "q",
        &[("secrets", "1"), ("count/replicasets.apps", "1")],
    )
    .await;

    f.delete(REPLICA_SETS, "ns", "rs").await;
    settle().await;
    f.assert_used(
        "ns",
        "q",
        &[("secrets", "1"), ("count/replicasets.apps", "0")],
    )
    .await;

    f.create(SECRETS, "ns", &json!({"metadata": {"name": "c"}}))
        .await;
    tokio::time::sleep(FULL_RESYNC).await;
    f.assert_used(
        "ns",
        "q",
        &[("secrets", "2"), ("count/replicasets.apps", "0")],
    )
    .await;
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn pod_and_service_updates_that_free_usage_replenish() {
    let f = fixture();
    let running = f.start();
    f.create(PODS, "ns", &pod("p", "Running", "500m", "1Gi", ""))
        .await;
    f.create(
        SERVICES,
        "ns",
        &json!({"metadata": {"name": "svc"}, "spec": {"type": "NodePort", "ports": [{"port": 80}]}}),
    )
    .await;
    f.create_quota(
        "ns",
        "q",
        json!({"hard": {"pods": "5", "requests.cpu": "2", "services.nodeports": "3"}}),
    )
    .await;
    settle().await;
    f.assert_used(
        "ns",
        "q",
        &[
            ("pods", "1"),
            ("requests.cpu", "500m"),
            ("services.nodeports", "1"),
        ],
    )
    .await;

    // A label change frees nothing.
    let revision = f.client.revision();
    f.patch(PODS, "ns", "p", json!({"metadata": {"labels": {"a": "b"}}}))
        .await;
    settle().await;
    assert_eq!(f.client.revision(), revision + 1);

    f.patch(PODS, "ns", "p", json!({"status": {"phase": "Succeeded"}}))
        .await;
    f.patch(
        SERVICES,
        "ns",
        "svc",
        json!({"spec": {"type": "ClusterIP"}}),
    )
    .await;
    settle().await;
    f.assert_used(
        "ns",
        "q",
        &[
            ("pods", "0"),
            ("requests.cpu", "0"),
            ("services.nodeports", "0"),
        ],
    )
    .await;
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn scoped_quotas_and_a_changed_spec() {
    let f = fixture();
    let running = f.start();
    let mut terminating = pod("job", "Running", "1", "1Gi", "");
    terminating["spec"]["activeDeadlineSeconds"] = json!(60);
    f.create(PODS, "ns", &terminating).await;
    f.create(PODS, "ns", &pod("server", "Running", "2", "1Gi", ""))
        .await;
    f.create_quota(
        "ns",
        "terminating",
        json!({"hard": {"pods": "5", "requests.cpu": "9"}, "scopes": ["Terminating"]}),
    )
    .await;
    f.create_quota(
        "ns",
        "lasting",
        json!({"hard": {"pods": "5"}, "scopes": ["NotTerminating"]}),
    )
    .await;
    settle().await;
    f.assert_used("ns", "terminating", &[("pods", "1"), ("requests.cpu", "1")])
        .await;
    f.assert_used("ns", "lasting", &[("pods", "1")]).await;

    f.patch(
        RESOURCE_QUOTAS.clone(),
        "ns",
        "lasting",
        json!({"spec": {"hard": {"pods": "7", "requests.memory": "8Gi"}}}),
    )
    .await;
    settle().await;
    let status = f.status("ns", "lasting").await;
    assert!(equals(
        &status.hard.unwrap(),
        &list(&[("pods", "7"), ("requests.memory", "8Gi")])
    ));
    f.assert_used(
        "ns",
        "lasting",
        &[("pods", "1"), ("requests.memory", "1Gi")],
    )
    .await;
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_deleted_pod_stops_counting_once_its_grace_has_passed() {
    let f = fixture();
    let running = f.start();
    let mut held = pod("p", "Running", "1", "1Gi", "");
    held["metadata"]["finalizers"] = json!(["kubelet"]);
    f.create(PODS, "ns", &held).await;
    f.create_quota("ns", "q", json!({"hard": {"pods": "5"}}))
        .await;
    settle().await;
    f.delete(PODS, "ns", "p").await;
    settle().await;
    f.assert_used("ns", "q", &[("pods", "1")]).await;

    f.clock.store(NOW.unix() + 400, Ordering::SeqCst);
    tokio::time::sleep(FULL_RESYNC).await;
    f.assert_used("ns", "q", &[("pods", "0")]).await;
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn deleting_a_quota_replenishes_those_counting_quotas() {
    let f = fixture();
    let running = f.start();
    f.create_quota("ns", "counter", json!({"hard": {"resourcequotas": "5"}}))
        .await;
    f.create_quota("ns", "other", json!({"hard": {"secrets": "5"}}))
        .await;
    tokio::time::sleep(FULL_RESYNC).await;
    f.assert_used("ns", "counter", &[("resourcequotas", "2")])
        .await;
    f.delete(RESOURCE_QUOTAS.clone(), "ns", "other").await;
    settle().await;
    f.assert_used("ns", "counter", &[("resourcequotas", "1")])
        .await;
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn custom_resources_are_counted_once_they_are_served() {
    let f = fixture();
    let running = f.start();
    f.create(WIDGETS, "ns", &json!({"metadata": {"name": "w1"}}))
        .await;
    f.create(WIDGETS, "ns", &json!({"metadata": {"name": "w2"}}))
        .await;
    f.create_quota(
        "ns",
        "q",
        json!({"hard": {"count/widgets.example.com": "5", "persistentvolumeclaims": "1"}}),
    )
    .await;
    settle().await;
    // Not served, or not quotable: no usage is reported for the name.
    f.assert_used("ns", "q", &[]).await;

    f.resources.0.lock().unwrap().push(resource(WIDGETS));
    tokio::time::sleep(FULL_RESYNC).await;
    f.assert_used("ns", "q", &[("count/widgets.example.com", "2")])
        .await;

    // The monitor for the new resource is running by now.
    f.delete(WIDGETS, "ns", "w1").await;
    settle().await;
    f.assert_used("ns", "q", &[("count/widgets.example.com", "1")])
        .await;

    f.resources.0.lock().unwrap().retain(|r| r.gvr != WIDGETS);
    tokio::time::sleep(FULL_RESYNC).await;
    f.delete(WIDGETS, "ns", "w2").await;
    settle().await;
    // The last known usage stays while the resource is gone.
    f.assert_used("ns", "q", &[("count/widgets.example.com", "1")])
        .await;
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_relisting_monitor_replenishes_what_it_may_have_missed() {
    let f = fixture();
    let running = f.start();
    f.create(SECRETS, "ns", &json!({"metadata": {"name": "a"}}))
        .await;
    f.create_quota("ns", "q", json!({"hard": {"secrets": "5"}}))
        .await;
    settle().await;
    f.assert_used("ns", "q", &[("secrets", "1")]).await;

    // The watch ends before the change and cannot resume from where it was.
    f.client.close_watches();
    f.create(SECRETS, "ns", &json!({"metadata": {"name": "b"}}))
        .await;
    f.client.compact();
    settle().await;
    f.assert_used("ns", "q", &[("secrets", "2")]).await;
    running.abort();
}
