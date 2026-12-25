use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{BoxFuture, ObjectList, Patch, WatchOptions, WatchStream};
use v8s_api::ident::GroupResource;

use super::*;
use crate::discovery::{Discovered, DiscoveryFailure, Undiscovered};
use crate::framework::run_workers;

const CONFIGMAPS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "configmaps");
const DEPLOYMENTS: GroupVersionResource =
    GroupVersionResource::from_static("apps", "v1", "deployments");
const WIDGETS: GroupVersionResource =
    GroupVersionResource::from_static("example.com", "v1", "widgets");

/// The fake API with what the namespace controller relies on and the fake does not know:
/// a namespace stays while `spec.finalizers` is not empty, `finalize` replaces that list, and
/// chosen requests fail.
struct Api {
    fake: FakeClient,
    failing_lists: Mutex<Vec<GroupVersionResource>>,
    /// Resources whose objects stay for a while after they were deleted.
    lingering: Mutex<Vec<GroupVersionResource>>,
    conflicts: AtomicI64,
    /// The bodies of the namespace updates that were let through, by subresource.
    updates: Mutex<Vec<(String, Value)>>,
}

/// Stands in for `spec.finalizers` in the fake's bookkeeping.
const HOLD: &str = "test/spec-finalizers";

impl Api {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            fake: FakeClient::new(),
            failing_lists: Mutex::default(),
            lingering: Mutex::default(),
            conflicts: AtomicI64::new(0),
            updates: Mutex::default(),
        })
    }

    async fn create(&self, gvr: GroupVersionResource, namespace: Option<&str>, body: Value) {
        let scope = ResourceScope {
            gvr,
            namespace: namespace.map(Into::into),
        };
        self.fake
            .create(
                &scope,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn create_namespace(&self, name: &str) {
        self.create(
            NAMESPACES,
            None,
            json!({
                "apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": name, "finalizers": [HOLD]},
                "spec": {"finalizers": ["kubernetes"]},
                "status": {"phase": "Active"},
            }),
        )
        .await;
    }

    async fn delete_namespace(&self, name: &str) {
        self.fake
            .delete(
                &ResourceRef::cluster(NAMESPACES, name),
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn namespace(&self, name: &str) -> Option<Namespace> {
        match self.fake.get(&ResourceRef::cluster(NAMESPACES, name)).await {
            Ok(object) => Some(object.decode().unwrap()),
            Err(status) if status.is_not_found() => None,
            Err(status) => panic!("{status}"),
        }
    }

    async fn names(&self, gvr: GroupVersionResource, namespace: &str) -> Vec<String> {
        self.fake
            .list(
                &ResourceScope::namespaced(gvr, namespace),
                &ListOptions::default(),
            )
            .await
            .unwrap()
            .items
            .iter()
            .map(|o| o.meta.name.to_string())
            .collect()
    }
}

impl Client for Api {
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object, Status>> {
        self.fake.get(target)
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList, Status>> {
        if self.failing_lists.lock().unwrap().contains(&scope.gvr) {
            return Box::pin(async { Err(Status::internal_error("list is broken")) });
        }
        self.fake.list(scope, options)
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream, Status>> {
        self.fake.watch(scope, options)
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object, Status>> {
        self.fake.create(scope, body, options)
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes, Status>> {
        self.fake.create_subresource(target, body, options)
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object, Status>> {
        if target.gvr == NAMESPACES && self.conflicts.fetch_sub(1, Ordering::SeqCst) > 0 {
            return Box::pin(async {
                Err(Status::conflict(
                    &GroupResource::from_static("", "namespaces"),
                    &target.name,
                    "the object has been modified",
                ))
            });
        }
        if target.gvr == NAMESPACES {
            let subresource = target.subresource.as_deref().unwrap_or_default();
            self.updates.lock().unwrap().push((
                subresource.to_owned(),
                serde_json::from_slice(&body).unwrap(),
            ));
        }
        if target.subresource.as_deref() != Some("finalize") {
            return self.fake.update(target, body, options);
        }
        Box::pin(async move {
            let mut object = ResourceRef::cluster(NAMESPACES, target.name.clone());
            object.subresource = None;
            let sent: Value = serde_json::from_slice(&body).unwrap();
            let mut stored: Value = self.fake.get(&object).await?.decode().unwrap();
            let finalizers = sent["spec"]["finalizers"].clone();
            if finalizers.as_array().is_none_or(Vec::is_empty) {
                stored["metadata"]["finalizers"] = json!([]);
            }
            stored["spec"]["finalizers"] = finalizers;
            stored["metadata"]["resourceVersion"] = sent["metadata"]["resourceVersion"].clone();
            let stored = Bytes::from(stored.to_string());
            self.fake.update(&object, stored, options).await
        })
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object, Status>> {
        self.fake.patch(target, patch, options)
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>, Status>> {
        self.fake.delete(target, options)
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<(), Status>> {
        if self.lingering.lock().unwrap().contains(&scope.gvr) {
            return Box::pin(async { Ok(()) });
        }
        self.fake.delete_collection(scope, selection, options)
    }
}

struct Resources(Mutex<Discovered>);

impl Discovery for Resources {
    fn preferred_resources(&self) -> Discovered {
        self.0.lock().unwrap().clone()
    }
}

fn resource(gvr: GroupVersionResource, verbs: Verbs) -> ApiResource {
    ApiResource {
        gvr,
        kind: "Kind".into(),
        namespaced: true,
        verbs,
    }
}

fn standard_resources() -> Vec<ApiResource> {
    vec![
        resource(CONFIGMAPS, Verbs::ALL),
        resource(DEPLOYMENTS, Verbs::ALL),
        resource(PODS, Verbs::ALL),
        ApiResource {
            namespaced: false,
            ..resource(NAMESPACES, Verbs::ALL)
        },
    ]
}

struct Fixture {
    api: Arc<Api>,
    clock: Arc<AtomicI64>,
    ctx: Arc<Context>,
    controller: Arc<NamespaceController>,
}

struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_second(self.0.load(Ordering::SeqCst)).unwrap()
    }
}

fn fixture(discovered: Discovered) -> Fixture {
    let api = Api::new();
    let clock = Arc::new(AtomicI64::new(1000));
    api.fake.set_now(Time::from_unix(1000));
    let ctx = Arc::new(Context::new(
        api.clone(),
        Arc::new(TestClock(clock.clone())),
    ));
    let controller = NamespaceController::new(&ctx, Arc::new(Resources(Mutex::new(discovered))));
    Fixture {
        api,
        clock,
        ctx,
        controller,
    }
}

fn standard() -> Fixture {
    fixture(Discovered {
        resources: standard_resources(),
        failures: Vec::new(),
    })
}

fn pod(name: &str, grace: i64, phase: &str, finalizers: &[&str]) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "finalizers": finalizers},
        "spec": {"terminationGracePeriodSeconds": grace, "containers": []},
        "status": {"phase": phase},
    })
}

fn configmap(name: &str, finalizers: &[&str]) -> Value {
    json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": name, "finalizers": finalizers},
    })
}

fn find<'a>(namespace: &'a Namespace, type_: &str) -> &'a NamespaceCondition {
    namespace
        .status
        .as_ref()
        .unwrap()
        .conditions
        .as_ref()
        .unwrap()
        .iter()
        .find(|c| c.type_ == type_)
        .unwrap()
}

fn ok(type_: &str) -> NamespaceCondition {
    let (_, reason, message) = CONDITION_TYPES
        .into_iter()
        .find(|(t, _, _)| *t == type_)
        .unwrap();
    condition(type_, "False", reason, message.to_owned())
}

fn bare(type_: &str, status: &str) -> NamespaceCondition {
    NamespaceCondition {
        type_: type_.to_owned(),
        status: status.to_owned(),
        ..NamespaceCondition::default()
    }
}

#[test]
fn update_conditions_table() {
    let failure = condition(GV_PARSING_FAILURE, "True", "foo", "bar".to_owned());
    let cases: Vec<(&str, Vec<NamespaceCondition>, Vec<_>, Vec<_>)> = vec![
        (
            "leave unknown",
            vec![],
            vec![bare("unknown", "True")],
            vec![
                bare("unknown", "True"),
                ok(DISCOVERY_FAILURE),
                ok(GV_PARSING_FAILURE),
                ok(CONTENT_FAILURE),
                ok(CONTENT_REMAINING),
                ok(FINALIZERS_REMAINING),
            ],
        ),
        (
            "replace with success",
            vec![],
            vec![bare(DISCOVERY_FAILURE, "True")],
            vec![
                ok(DISCOVERY_FAILURE),
                ok(GV_PARSING_FAILURE),
                ok(CONTENT_FAILURE),
                ok(CONTENT_REMAINING),
                ok(FINALIZERS_REMAINING),
            ],
        ),
        (
            "leave different order",
            vec![],
            vec![
                bare(GV_PARSING_FAILURE, "True"),
                bare(DISCOVERY_FAILURE, "True"),
            ],
            vec![
                ok(GV_PARSING_FAILURE),
                ok(DISCOVERY_FAILURE),
                ok(CONTENT_FAILURE),
                ok(CONTENT_REMAINING),
                ok(FINALIZERS_REMAINING),
            ],
        ),
        (
            "overwrite with failure",
            vec![failure.clone()],
            vec![
                bare(GV_PARSING_FAILURE, "False"),
                bare(DISCOVERY_FAILURE, "True"),
            ],
            vec![
                failure.clone(),
                ok(DISCOVERY_FAILURE),
                ok(CONTENT_FAILURE),
                ok(CONTENT_REMAINING),
                ok(FINALIZERS_REMAINING),
            ],
        ),
        (
            "write new failure",
            vec![failure.clone()],
            vec![bare(DISCOVERY_FAILURE, "True")],
            vec![
                ok(DISCOVERY_FAILURE),
                failure,
                ok(CONTENT_FAILURE),
                ok(CONTENT_REMAINING),
                ok(FINALIZERS_REMAINING),
            ],
        ),
    ];
    for (name, new, mut current, expected) in cases {
        assert!(
            update_conditions(&mut current, &new, Time::from_unix(7)),
            "{name}"
        );
        for condition in &mut current {
            condition.last_transition_time = None;
        }
        assert_eq!(current, expected, "{name}");
        assert!(
            !update_conditions(&mut current, &new, Time::from_unix(8)),
            "{name}: a second pass changes nothing"
        );
    }
}

#[test]
fn transition_time_moves_only_with_the_status() {
    let mut current = Vec::new();
    update_conditions(&mut current, &[], Time::from_unix(10));
    let failing = [condition(CONTENT_FAILURE, "True", "r", "first".to_owned())];
    update_conditions(&mut current, &failing, Time::from_unix(20));
    let failing = [condition(CONTENT_FAILURE, "True", "r", "second".to_owned())];
    update_conditions(&mut current, &failing, Time::from_unix(30));
    let content = current.iter().find(|c| c.type_ == CONTENT_FAILURE).unwrap();
    assert_eq!(content.message.as_deref(), Some("second"));
    assert_eq!(
        content.last_transition_time.as_ref().unwrap().0.as_second(),
        20
    );
    let discovery = current
        .iter()
        .find(|c| c.type_ == DISCOVERY_FAILURE)
        .unwrap();
    assert_eq!(
        discovery
            .last_transition_time
            .as_ref()
            .unwrap()
            .0
            .as_second(),
        10
    );
}

fn totals(remaining: &[(&str, usize)], finalizers: &[(&str, usize)]) -> ContentTotals {
    ContentTotals {
        remaining: remaining
            .iter()
            .map(|(r, n)| (GroupVersionResource::new("apps.k8s.io", "", *r), *n))
            .collect(),
        finalizers: finalizers
            .iter()
            .map(|(f, n)| ((*f).to_owned(), *n))
            .collect(),
    }
}

#[test]
fn content_totals_table() {
    let remaining = condition(
        CONTENT_REMAINING,
        "True",
        "SomeResourcesRemain",
        "Some resources are remaining: daemonsets.apps.k8s.io has 5 resource instances, \
         deployments.apps.k8s.io has 5 resource instances"
            .to_owned(),
    );
    let finalizers = condition(
        FINALIZERS_REMAINING,
        "True",
        "SomeFinalizersRemain",
        "Some content in the namespace has finalizers remaining: kubedb in 5 resource \
         instances, service-catalog in 6 resource instances"
            .to_owned(),
    );
    let resources = [("daemonsets", 5), ("deployments", 5)];
    let holders = [("service-catalog", 6), ("kubedb", 5)];
    let cases = [
        ("nothing", totals(&[], &[]), vec![]),
        (
            "just remaining",
            totals(&resources, &[]),
            vec![remaining.clone()],
        ),
        (
            "just finalizers",
            totals(&[], &holders),
            vec![finalizers.clone()],
        ),
        (
            "both",
            totals(&resources, &holders),
            vec![remaining, finalizers],
        ),
    ];
    for (name, totals, expected) in cases {
        assert_eq!(
            failing_conditions(None, &[], Some(&totals)),
            expected,
            "{name}"
        );
    }
}

#[test]
fn delete_errors_become_one_sorted_condition() {
    let errors = ["zeta".to_owned(), "alpha".to_owned()];
    assert_eq!(
        failing_conditions(Some("no discovery"), &errors, None),
        vec![
            condition(
                DISCOVERY_FAILURE,
                "True",
                "DiscoveryFailed",
                "no discovery".to_owned()
            ),
            condition(
                CONTENT_FAILURE,
                "True",
                "ContentDeletionFailed",
                "Failed to delete all resource types, 2 remaining: alpha, zeta".to_owned()
            ),
        ]
    );
}

#[test]
fn pod_estimate_is_the_longest_grace_of_unfinished_pods() {
    let pods: Vec<Pod> = [
        pod("a", 30, "Running", &[]),
        pod("b", 60, "Pending", &[]),
        pod("done", 600, "Succeeded", &[]),
        pod("failed", 900, "Failed", &[]),
    ]
    .into_iter()
    .map(|p| serde_json::from_value(p).unwrap())
    .collect();
    let deleted_at = Time::from_unix(100);
    assert_eq!(
        pod_termination_estimate(&pods, deleted_at, Time::from_unix(100)),
        60
    );
    assert_eq!(
        pod_termination_estimate(&pods, deleted_at, Time::from_unix(159)),
        60
    );
    assert_eq!(
        pod_termination_estimate(&pods, deleted_at, Time::from_unix(160)),
        0
    );
    assert_eq!(pod_termination_estimate(&[], deleted_at, deleted_at), 0);
}

#[test]
fn finalize_body_drops_only_the_kubernetes_finalizer() {
    let namespace: Namespace = serde_json::from_value(json!({
        "metadata": {"name": "n", "resourceVersion": "5"},
        "spec": {"finalizers": ["other", "kubernetes"]},
        "status": {"phase": "Terminating"},
    }))
    .unwrap();
    let body = without_finalizer(&namespace);
    assert_eq!(spec_finalizers(&body), ["other"]);
    assert_eq!(body.metadata.resource_version.as_deref(), Some("5"));
    assert_eq!(body.status, None);
}

#[tokio::test]
async fn an_active_namespace_is_left_alone() {
    let f = standard();
    f.api.create_namespace("n").await;
    f.api
        .create(CONFIGMAPS, Some("n"), configmap("c", &[]))
        .await;
    let revision = f.api.fake.revision();
    f.controller.sync_namespace("n").await.unwrap();
    f.controller.sync_namespace("missing").await.unwrap();
    assert_eq!(f.api.fake.revision(), revision);
}

#[tokio::test]
async fn a_deleted_namespace_is_emptied_and_finalized() {
    let f = standard();
    f.api.create_namespace("n").await;
    f.api.create_namespace("other").await;
    f.api
        .create(CONFIGMAPS, Some("n"), configmap("c", &[]))
        .await;
    f.api
        .create(PODS, Some("n"), pod("p", 0, "Running", &[]))
        .await;
    f.api
        .create(CONFIGMAPS, Some("other"), configmap("keep", &[]))
        .await;
    f.api.delete_namespace("n").await;

    f.controller.sync_namespace("n").await.unwrap();

    assert!(f.api.namespace("n").await.is_none());
    assert!(f.api.names(CONFIGMAPS, "n").await.is_empty());
    assert!(f.api.names(PODS, "n").await.is_empty());
    assert_eq!(f.api.names(CONFIGMAPS, "other").await, ["keep"]);
    assert!(f.api.namespace("other").await.is_some());
}

#[tokio::test]
async fn every_update_carries_what_the_type_does_not_know() {
    let f = standard();
    f.api
        .create(
            NAMESPACES,
            None,
            json!({
                "metadata": {"name": "n", "finalizers": [HOLD]},
                "spec": {"finalizers": ["kubernetes"], "future": 1},
                "status": {"phase": "Active", "future": 2},
                "future": {"a": 3},
            }),
        )
        .await;
    f.api.delete_namespace("n").await;
    f.controller.sync_namespace("n").await.unwrap();

    let updates = f.api.updates.lock().unwrap();
    let subresources: Vec<_> = updates.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(subresources, ["status", "status", "finalize"]);
    for (subresource, body) in &*updates {
        assert_eq!(body["spec"]["future"], 1, "{subresource}");
        assert_eq!(body["future"], json!({"a": 3}), "{subresource}");
        if subresource == "status" {
            assert_eq!(body["status"]["phase"], "Terminating");
            assert_eq!(body["status"]["future"], 2);
        }
    }
}

#[tokio::test]
async fn foreign_spec_finalizers_keep_the_namespace() {
    let f = standard();
    f.api
        .create(
            NAMESPACES,
            None,
            json!({
                "metadata": {"name": "n", "finalizers": [HOLD]},
                "spec": {"finalizers": ["example.com/hold", "kubernetes"]},
            }),
        )
        .await;
    f.api.delete_namespace("n").await;
    f.controller.sync_namespace("n").await.unwrap();
    let namespace = f.api.namespace("n").await.unwrap();
    assert_eq!(spec_finalizers(&namespace), ["example.com/hold"]);
    assert_eq!(
        namespace.status.as_ref().unwrap().phase.as_deref(),
        Some("Terminating")
    );
    assert_eq!(find(&namespace, CONTENT_REMAINING).status, "False");
}

#[tokio::test]
async fn pods_go_first_and_hold_everything_else_back() {
    let f = standard();
    f.api.create_namespace("n").await;
    f.api
        .create(PODS, Some("n"), pod("p", 0, "Running", &["e2e/hold"]))
        .await;
    f.api
        .create(CONFIGMAPS, Some("n"), configmap("c", &[]))
        .await;
    f.api.delete_namespace("n").await;

    let error = f.controller.sync_namespace("n").await.unwrap_err();
    assert!(matches!(
        error,
        SyncError::ResourcesRemaining(FINALIZER_ESTIMATE_SECONDS)
    ));
    assert_eq!(f.api.names(CONFIGMAPS, "n").await, ["c"]);
    let namespace = f.api.namespace("n").await.unwrap();
    assert_eq!(
        namespace.status.as_ref().unwrap().phase.as_deref(),
        Some("Terminating")
    );
    // The pass stopped after the pods, so only the failure conditions say anything.
    assert_eq!(find(&namespace, CONTENT_FAILURE).status, "False");
    assert_eq!(find(&namespace, CONTENT_REMAINING).status, "False");

    let pod_ref = ResourceRef::namespaced(PODS, "n", "p");
    f.api
        .fake
        .patch(
            &pod_ref,
            Patch::merge(r#"{"metadata":{"finalizers":null}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    f.controller.sync_namespace("n").await.unwrap();
    assert!(f.api.names(CONFIGMAPS, "n").await.is_empty());
    assert!(f.api.namespace("n").await.is_none());
}

#[tokio::test]
async fn remaining_content_with_finalizers_is_reported() {
    let f = standard();
    f.api.create_namespace("n").await;
    for name in ["a", "b"] {
        f.api
            .create(CONFIGMAPS, Some("n"), configmap(name, &["example.com/x"]))
            .await;
    }
    f.api.delete_namespace("n").await;

    let error = f.controller.sync_namespace("n").await.unwrap_err();
    assert!(matches!(error, SyncError::ResourcesRemaining(15)));
    let namespace = f.api.namespace("n").await.unwrap();
    let remaining = find(&namespace, CONTENT_REMAINING);
    assert_eq!(remaining.status, "True");
    assert_eq!(
        remaining.message.as_deref(),
        Some("Some resources are remaining: configmaps. has 2 resource instances")
    );
    let finalizers = find(&namespace, FINALIZERS_REMAINING);
    assert_eq!(
        finalizers.message.as_deref(),
        Some(
            "Some content in the namespace has finalizers remaining: example.com/x in 2 \
             resource instances"
        )
    );
    assert_eq!(spec_finalizers(&namespace), ["kubernetes"]);
}

#[tokio::test]
async fn graceful_pods_are_waited_for_until_their_grace_has_passed() {
    let f = standard();
    f.api.create_namespace("n").await;
    // The finalizer stands in for a kubelet that has not finished the pod yet.
    f.api
        .create(PODS, Some("n"), pod("p", 30, "Running", &["kubelet"]))
        .await;
    f.api.delete_namespace("n").await;

    let error = f.controller.sync_namespace("n").await.unwrap_err();
    assert!(matches!(error, SyncError::ResourcesRemaining(30)));

    f.clock.store(1030, Ordering::SeqCst);
    let error = f.controller.sync_namespace("n").await.unwrap_err();
    assert!(matches!(error, SyncError::ResourcesRemaining(15)));
}

#[tokio::test]
async fn resources_without_delete_collection_are_deleted_one_by_one() {
    let list_delete = Verbs::LIST.union(Verbs::DELETE);
    let f = fixture(Discovered {
        resources: vec![
            resource(CONFIGMAPS, list_delete),
            // Not deletable at all: never touched.
            resource(DEPLOYMENTS, Verbs::LIST),
            // Deletable but not listable: emptiness cannot be checked.
            resource(WIDGETS, Verbs::DELETE.union(Verbs::DELETE_COLLECTION)),
        ],
        failures: Vec::new(),
    });
    f.api.create_namespace("n").await;
    f.api
        .create(CONFIGMAPS, Some("n"), configmap("c", &[]))
        .await;
    f.api
        .create(DEPLOYMENTS, Some("n"), json!({"metadata": {"name": "d"}}))
        .await;
    f.api
        .create(WIDGETS, Some("n"), json!({"metadata": {"name": "w"}}))
        .await;
    f.api.delete_namespace("n").await;

    f.controller.sync_namespace("n").await.unwrap();
    assert!(f.api.names(CONFIGMAPS, "n").await.is_empty());
    assert!(f.api.names(WIDGETS, "n").await.is_empty());
    assert_eq!(f.api.names(DEPLOYMENTS, "n").await, ["d"]);
    assert!(f.api.namespace("n").await.is_none());
}

#[tokio::test]
async fn pods_past_their_grace_are_waited_for_without_a_warning() {
    let f = standard();
    f.api.create_namespace("n").await;
    f.api
        .create(PODS, Some("n"), pod("p", 0, "Running", &[]))
        .await;
    f.api.delete_namespace("n").await;
    f.api.lingering.lock().unwrap().push(PODS);

    let key = ObjectKey::new("", "n");
    let error = f.controller.sync(&key).await.unwrap_err();
    assert!(f.controller.is_passing(&error), "{error}");
    assert!(error.to_string().contains("unexpected items still remain"));

    f.api.failing_lists.lock().unwrap().push(PODS);
    let error = f.controller.sync(&key).await.unwrap_err();
    assert!(!f.controller.is_passing(&error), "{error}");

    f.api.failing_lists.lock().unwrap().clear();
    f.api.lingering.lock().unwrap().clear();
    f.controller.sync(&key).await.unwrap();
    assert!(f.api.namespace("n").await.is_none());
}

#[tokio::test]
async fn a_failing_resource_blocks_finalization_and_is_reported() {
    let f = standard();
    f.api.create_namespace("n").await;
    f.api
        .create(CONFIGMAPS, Some("n"), configmap("c", &[]))
        .await;
    f.api.delete_namespace("n").await;
    f.api.failing_lists.lock().unwrap().push(DEPLOYMENTS);

    let error = f.controller.sync_namespace("n").await.unwrap_err();
    assert!(matches!(error, SyncError::Failed(_)), "{error}");
    let namespace = f.api.namespace("n").await.unwrap();
    let failure = find(&namespace, CONTENT_FAILURE);
    assert_eq!(failure.status, "True");
    assert_eq!(failure.reason.as_deref(), Some("ContentDeletionFailed"));
    assert!(
        failure
            .message
            .as_deref()
            .unwrap()
            .starts_with("Failed to delete all resource types, 1 remaining: ")
    );
    // The healthy resources were still emptied.
    assert!(f.api.names(CONFIGMAPS, "n").await.is_empty());

    f.api.failing_lists.lock().unwrap().clear();
    f.controller.sync_namespace("n").await.unwrap();
    assert!(f.api.namespace("n").await.is_none());
}

#[tokio::test]
async fn partial_discovery_blocks_finalization_and_is_reported() {
    let f = fixture(Discovered {
        resources: standard_resources(),
        failures: vec![DiscoveryFailure {
            group_version: "metrics.k8s.io/v1beta1".to_owned(),
            message: "the server is currently unable to handle the request".to_owned(),
            cause: Undiscovered::Remote(None),
        }],
    });
    f.api.create_namespace("n").await;
    f.api
        .create(CONFIGMAPS, Some("n"), configmap("c", &[]))
        .await;
    f.api.delete_namespace("n").await;

    let error = f.controller.sync_namespace("n").await.unwrap_err();
    assert!(matches!(error, SyncError::Failed(_)));
    assert!(f.api.names(CONFIGMAPS, "n").await.is_empty());
    let namespace = f.api.namespace("n").await.unwrap();
    assert_eq!(
        find(&namespace, DISCOVERY_FAILURE).message.as_deref(),
        Some(
            "Discovery failed for some groups, 1 failing: unable to retrieve the complete list \
             of server APIs: metrics.k8s.io/v1beta1: the server is currently unable to handle \
             the request"
        )
    );
}

#[tokio::test]
async fn conflicts_are_retried_on_the_latest_namespace() {
    let f = standard();
    f.api.create_namespace("n").await;
    f.api.delete_namespace("n").await;
    f.api.conflicts.store(2, Ordering::SeqCst);
    f.controller.sync_namespace("n").await.unwrap();
    assert!(f.api.namespace("n").await.is_none());
}

#[tokio::test(start_paused = true)]
async fn run_waits_out_the_grace_then_deletes() {
    let f = standard();
    f.api.create_namespace("n").await;
    f.api
        .create(CONFIGMAPS, Some("n"), configmap("c", &["example.com/x"]))
        .await;
    let api = f.api.clone();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let ctx = f.ctx.clone();
    let feeding = tokio::spawn({
        let stopped = stopped.clone();
        async move { ctx.run(stopped).await }
    });
    let working = tokio::spawn(run_workers(
        f.ctx.informers.clone(),
        f.controller.clone(),
        1,
        stopped,
    ));

    tokio::time::sleep(Duration::from_secs(1)).await;
    api.delete_namespace("n").await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(api.names(CONFIGMAPS, "n").await, ["c"]);
    let phase = |namespace: Namespace| namespace.status.unwrap().phase.unwrap();
    assert_eq!(phase(api.namespace("n").await.unwrap()), "Active");

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(phase(api.namespace("n").await.unwrap()), "Terminating");

    // Content held by a finalizer is looked at again after half the estimate.
    api.fake
        .patch(
            &ResourceRef::namespaced(CONFIGMAPS, "n", "c"),
            Patch::merge(r#"{"metadata":{"finalizers":null}}"#),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert!(api.namespace("n").await.is_none());
    stop.send_replace(true);
    working.await.unwrap();
    feeding.await.unwrap();
}
