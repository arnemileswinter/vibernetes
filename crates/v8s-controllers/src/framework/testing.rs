//! A cluster in a test: the fake API, a clock that follows tokio's paused time, running
//! controllers, and a stand-in for scheduler and kubelet that moves pods through their life.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, Result, WatchOptions,
    WatchStream, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_metrics::{Collect, Format, parse, render};

use super::resource::{EVENTS, PODS, SUBJECT_ACCESS_REVIEWS};
use super::{Clock, Context, Reconciler, run_workers};

/// 2026-01-01T00:00:00Z plus the time tokio has been running; with tokio's time paused it
/// moves exactly when the test's timers do.
pub(crate) struct FakeClock {
    base: Timestamp,
    started: Instant,
}

pub(crate) const START: i64 = 1_767_225_600;

impl FakeClock {
    pub(crate) fn new() -> Self {
        Self {
            base: Timestamp::from_second(START).unwrap(),
            started: Instant::now(),
        }
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        self.base + SignedDuration::try_from(self.started.elapsed()).unwrap()
    }
}

/// The resources whose lists fail with a status, or are not answered while there is none.
type FailingLists = HashMap<GroupVersionResource, Option<Status>>;

/// The name of an object whose patches fail, as [`FailingLists`].
type FailingPatches = Option<(String, Option<Status>)>;

/// How often the controllers asked for something.
#[derive(Default)]
struct Asked {
    lists: AtomicUsize,
    bookmarks: AtomicUsize,
}

/// The fake API with switches that make lists or creates of one resource, patches of one object
/// or all deletes fail or a read of one object panic, and with `scale` subresources a test puts
/// there.
struct Faulty {
    inner: Arc<FakeClient>,
    failing_deletes: Arc<AtomicBool>,
    failing_creates: Arc<Mutex<Option<(GroupVersionResource, Status)>>>,
    failing_lists: watch::Receiver<FailingLists>,
    failing_patches: watch::Receiver<FailingPatches>,
    asked: Arc<Asked>,
    breaking: Arc<Mutex<Option<String>>>,
    scales: Arc<Mutex<Vec<(ResourceRef, Object)>>>,
    access: Arc<Mutex<AccessRule>>,
}

/// Decides a SubjectAccessReview from its spec.
pub(crate) type AccessRule = Box<dyn Fn(&Value) -> bool + Send>;

impl Client for Faulty {
    fn request_bookmarks(&self) {
        self.asked.bookmarks.fetch_add(1, Ordering::Relaxed);
        self.inner.request_bookmarks();
    }

    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
        let breaking = self.breaking.lock().unwrap().clone();
        assert_ne!(
            breaking.as_deref(),
            Some(&*target.name),
            "it breaks who reads it"
        );
        let scales = self.scales.lock().unwrap();
        match scales.iter().find(|(served, _)| served == target) {
            Some((_, scale)) => Box::pin(std::future::ready(Ok(scale.clone()))),
            None => self.inner.get(target),
        }
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        self.asked.lists.fetch_add(1, Ordering::Relaxed);
        let mut failing = self.failing_lists.clone();
        Box::pin(async move {
            let answered = |failing: &FailingLists| !matches!(failing.get(&scope.gvr), Some(None));
            let failure = match failing.wait_for(answered).await {
                Ok(failing) => failing.get(&scope.gvr).cloned().flatten(),
                Err(_) => None,
            };
            match failure {
                Some(status) => Err(status),
                None => self.inner.list(scope, options).await,
            }
        })
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        self.inner.watch(scope, options)
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        if scope.gvr == SUBJECT_ACCESS_REVIEWS {
            let mut review: Value = serde_json::from_slice(&body).unwrap();
            let allowed = (self.access.lock().unwrap())(&review["spec"]);
            review["status"] = json!({"allowed": allowed});
            let object = Object::from_bytes(review.to_string().into()).unwrap();
            return Box::pin(std::future::ready(Ok(object)));
        }
        let failing = self.failing_creates.lock().unwrap().clone();
        match failing {
            Some((gvr, status)) if gvr == scope.gvr => Box::pin(std::future::ready(Err(status))),
            _ => self.inner.create(scope, body, options),
        }
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes>> {
        self.inner.create_subresource(target, body, options)
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        let mut scales = self.scales.lock().unwrap();
        match scales.iter_mut().find(|(served, _)| served == target) {
            Some((_, scale)) => {
                let written = Object::from_bytes(body).map_err(Status::internal_error);
                if let Ok(written) = &written {
                    *scale = written.clone();
                }
                Box::pin(std::future::ready(written))
            }
            None => self.inner.update(target, body, options),
        }
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        let mut failing = self.failing_patches.clone();
        Box::pin(async move {
            let of_target = |failing: &FailingPatches| match failing {
                Some((name, failure)) if target.name == **name => Some(failure.clone()),
                _ => None,
            };
            let answered = |failing: &FailingPatches| of_target(failing) != Some(None);
            let failure = match failing.wait_for(answered).await {
                Ok(failing) => of_target(&failing).flatten(),
                Err(_) => None,
            };
            match failure {
                Some(status) => Err(status),
                None => self.inner.patch(target, patch, options).await,
            }
        })
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>>> {
        if self.failing_deletes.load(Ordering::Relaxed) {
            let failure = Status::internal_error("the store is full");
            return Box::pin(std::future::ready(Err(failure)));
        }
        self.inner.delete(target, options)
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<()>> {
        self.inner.delete_collection(scope, selection, options)
    }
}

pub(crate) struct Harness {
    /// The API without the fault switch.
    pub(crate) client: Arc<FakeClient>,
    failing_deletes: Arc<AtomicBool>,
    failing_creates: Arc<Mutex<Option<(GroupVersionResource, Status)>>>,
    failing_lists: watch::Sender<FailingLists>,
    failing_patches: watch::Sender<FailingPatches>,
    asked: Arc<Asked>,
    breaking: Arc<Mutex<Option<String>>>,
    scales: Arc<Mutex<Vec<(ResourceRef, Object)>>>,
    access: Arc<Mutex<AccessRule>>,
    pub(crate) ctx: Arc<Context>,
    shutdown: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

fn scope(gvr: &GroupVersionResource, namespace: &str) -> ResourceScope {
    if namespace.is_empty() {
        ResourceScope::all(gvr.clone())
    } else {
        ResourceScope::namespaced(gvr.clone(), namespace)
    }
}

impl Harness {
    /// Call inside a `#[tokio::test(start_paused = true)]`.
    pub(crate) fn new() -> Self {
        let client = Arc::new(FakeClient::new());
        let failing_deletes = Arc::new(AtomicBool::new(false));
        let failing_creates = Arc::new(Mutex::new(None));
        let failing_lists = watch::Sender::new(FailingLists::new());
        let failing_patches = watch::Sender::new(None);
        let asked = Arc::new(Asked::default());
        let breaking = Arc::new(Mutex::new(None));
        let scales = Arc::new(Mutex::new(Vec::new()));
        let access: Arc<Mutex<AccessRule>> = Arc::new(Mutex::new(Box::new(|_| false)));
        let faulty = Arc::new(Faulty {
            inner: client.clone(),
            failing_deletes: failing_deletes.clone(),
            failing_creates: failing_creates.clone(),
            failing_lists: failing_lists.subscribe(),
            failing_patches: failing_patches.subscribe(),
            asked: asked.clone(),
            breaking: breaking.clone(),
            scales: scales.clone(),
            access: access.clone(),
        });
        let ctx = Arc::new(Context::new(faulty, Arc::new(FakeClock::new())));
        let (shutdown, stop) = watch::channel(false);
        let mut tasks = JoinSet::new();
        let background = ctx.clone();
        tasks.spawn(async move { background.run(stop).await });
        let harness = Self {
            client,
            failing_deletes,
            failing_creates,
            failing_lists,
            failing_patches,
            asked,
            breaking,
            scales,
            access,
            ctx,
            shutdown,
            tasks,
        };
        harness.sync_api_time();
        harness
    }

    pub(crate) fn start(&mut self, controller: Arc<dyn Reconciler>) {
        self.tasks.spawn(run_workers(
            self.ctx.informers.clone(),
            controller,
            2,
            self.shutdown.subscribe(),
        ));
    }

    /// Runs a task that ends at shutdown, such as a controller with its own loop.
    pub(crate) fn spawn<F>(&mut self, task: impl FnOnce(super::Shutdown) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.tasks.spawn(task(self.shutdown.subscribe()));
    }

    /// Makes the controllers' creates of `gvr` fail with `status`, or work again.
    pub(crate) fn fail_creates(&self, failure: Option<(&GroupVersionResource, Status)>) {
        *self.failing_creates.lock().unwrap() = failure.map(|(gvr, status)| (gvr.clone(), status));
    }

    /// Makes the controllers' lists of `gvr` fail with `status`, or wait while there is none.
    pub(crate) fn fail_lists(&self, gvr: &GroupVersionResource, failure: Option<Status>) {
        self.failing_lists.send_modify(|failing| {
            failing.insert(gvr.clone(), failure);
        });
    }

    /// Answers the controllers' lists of `gvr` again.
    pub(crate) fn answer_lists(&self, gvr: &GroupVersionResource) {
        self.failing_lists.send_modify(|failing| {
            failing.remove(gvr);
        });
    }

    /// Makes the controllers' patches of objects called `name` fail with `status`, or wait
    /// while there is none.
    pub(crate) fn fail_patches(&self, name: &str, failure: Option<Status>) {
        self.failing_patches
            .send_replace(Some((name.to_owned(), failure)));
    }

    /// Answers the controllers' patches again.
    pub(crate) fn answer_patches(&self) {
        self.failing_patches.send_replace(None);
    }

    /// How many lists and how many bookmarks the controllers have asked for.
    pub(crate) fn asked(&self) -> (usize, usize) {
        let Asked { lists, bookmarks } = &*self.asked;
        (
            lists.load(Ordering::Relaxed),
            bookmarks.load(Ordering::Relaxed),
        )
    }

    /// Makes the controllers' deletes fail, or work again.
    pub(crate) fn fail_deletes(&self, fail: bool) {
        self.failing_deletes.store(fail, Ordering::Relaxed);
    }

    /// Makes the controllers panic when they read an object called `name`, or no more.
    pub(crate) fn break_at(&self, name: Option<&str>) {
        *self.breaking.lock().unwrap() = name.map(str::to_owned);
    }

    /// Serves a `scale` subresource for `owner`, as a resource outside the fake API would.
    pub(crate) fn serve_scale(&self, owner: ResourceRef, uid: &str, replicas: i32) {
        let scale = json!({
            "apiVersion": "autoscaling/v1",
            "kind": "Scale",
            "metadata": {"name": &*owner.name, "namespace": owner.namespace.as_deref(), "uid": uid},
            "spec": {"replicas": replicas},
        });
        let scale = Object::from_bytes(Bytes::from(scale.to_string())).unwrap();
        self.scales
            .lock()
            .unwrap()
            .push((owner.subresource("scale"), scale));
    }

    /// Answers SubjectAccessReviews, which are denied unless a rule says otherwise.
    pub(crate) fn allow_access(&self, rule: impl Fn(&Value) -> bool + Send + 'static) {
        *self.access.lock().unwrap() = Box::new(rule);
    }

    /// Serves `scale` as the `scale` subresource of `owner`; an update replaces it.
    pub(crate) fn serve_scale_object(&self, owner: ResourceRef, scale: &Value) {
        let scale = Object::from_bytes(Bytes::from(scale.to_string())).unwrap();
        let mut scales = self.scales.lock().unwrap();
        let target = owner.subresource("scale");
        scales.retain(|(served, _)| *served != target);
        scales.push((target, scale));
    }

    /// The scale served for `owner` as it was last written.
    pub(crate) fn served_scale(&self, owner: ResourceRef) -> Value {
        let target = owner.subresource("scale");
        let scales = self.scales.lock().unwrap();
        let (_, scale) = scales.iter().find(|(served, _)| *served == target).unwrap();
        scale.decode().unwrap()
    }

    pub(crate) fn now(&self) -> Timestamp {
        self.ctx.clock.now()
    }

    fn sync_api_time(&self) {
        self.client
            .set_now(v8s_api::time::Time::from_unix(self.now().as_second()));
    }

    /// Lets controllers and informers run until nothing is left to do right now.
    pub(crate) async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        self.sync_api_time();
    }

    pub(crate) async fn advance(&self, duration: Duration) {
        tokio::time::sleep(duration).await;
        self.settle().await;
    }

    pub(crate) async fn stop(mut self) {
        self.shutdown.send_replace(true);
        while self.tasks.join_next().await.is_some() {}
    }

    pub(crate) async fn create(
        &self,
        gvr: &GroupVersionResource,
        namespace: &str,
        body: &Value,
    ) -> Object {
        self.client
            .create(
                &scope(gvr, namespace),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap()
    }

    pub(crate) async fn try_get(
        &self,
        gvr: &GroupVersionResource,
        namespace: &str,
        name: &str,
    ) -> Option<Object> {
        self.client
            .get(&scope(gvr, namespace).object(name))
            .await
            .ok()
    }

    pub(crate) async fn get<T: DeserializeOwned>(
        &self,
        gvr: &GroupVersionResource,
        namespace: &str,
        name: &str,
    ) -> T {
        self.try_get(gvr, namespace, name)
            .await
            .unwrap_or_else(|| panic!("{gvr} {namespace}/{name} not found"))
            .decode()
            .unwrap()
    }

    pub(crate) async fn list(&self, gvr: &GroupVersionResource, namespace: &str) -> Vec<Object> {
        self.client
            .list(&scope(gvr, namespace), &ListOptions::default())
            .await
            .unwrap()
            .items
    }

    pub(crate) async fn list_as<T: DeserializeOwned>(
        &self,
        gvr: &GroupVersionResource,
        namespace: &str,
    ) -> Vec<T> {
        self.list(gvr, namespace)
            .await
            .iter()
            .map(|object| object.decode().unwrap())
            .collect()
    }

    /// Applies a JSON merge patch.
    pub(crate) async fn patch(
        &self,
        gvr: &GroupVersionResource,
        namespace: &str,
        name: &str,
        patch: &Value,
    ) -> Object {
        self.client
            .patch(
                &scope(gvr, namespace).object(name),
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap()
    }

    pub(crate) async fn delete(&self, gvr: &GroupVersionResource, namespace: &str, name: &str) {
        self.client
            .delete(
                &scope(gvr, namespace).object(name),
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
    }

    /// `(reason, message)` of every recorded event, oldest first.
    pub(crate) async fn events(&self) -> Vec<(String, String)> {
        let mut events: Vec<Value> = self.list_as(&EVENTS, "").await;
        events.sort_by_key(|event| {
            event["metadata"]["resourceVersion"]
                .as_str()
                .and_then(|rv| rv.parse::<u64>().ok())
        });
        events
            .iter()
            .map(|event| {
                (
                    event["reason"].as_str().unwrap_or_default().to_owned(),
                    event["message"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }

    pub(crate) async fn pods(&self, namespace: &str) -> Vec<Object> {
        self.list(&PODS, namespace).await
    }

    /// What scheduler and kubelet do to a new pod: bind it and report it running and ready.
    pub(crate) async fn run_pod(&self, namespace: &str, name: &str) {
        let pod = self.try_get(&PODS, namespace, name).await.unwrap();
        let value: Value = pod.decode().unwrap();
        let mut patch = json!({"status": {
            "phase": "Running",
            "startTime": Time(self.now()),
            "conditions": [
                {"type": "Ready", "status": "True", "lastTransitionTime": Time(self.now())},
            ],
        }});
        if value["spec"]["nodeName"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
        {
            patch["spec"] = json!({"nodeName": "node-1"});
        }
        self.patch(&PODS, namespace, name, &patch).await;
    }

    /// Runs every pod that has no phase yet or is pending. Returns how many.
    pub(crate) async fn run_pending_pods(&self, namespace: &str) -> usize {
        let mut started = 0;
        for pod in self.pods(namespace).await {
            let value: Value = pod.decode().unwrap();
            let phase = value["status"]["phase"].as_str().unwrap_or_default();
            if (phase.is_empty() || phase == "Pending") && !pod.meta.is_deleting() {
                self.run_pod(namespace, &pod.meta.name).await;
                started += 1;
            }
        }
        started
    }

    /// Reports a pod not ready while it keeps running.
    pub(crate) async fn unready_pod(&self, namespace: &str, name: &str) {
        let patch = json!({"status": {"conditions": [
            {"type": "Ready", "status": "False", "lastTransitionTime": Time(self.now())},
        ]}});
        self.patch(&PODS, namespace, name, &patch).await;
    }

    /// Ends a pod with phase `Succeeded` or `Failed`.
    pub(crate) async fn finish_pod(&self, namespace: &str, name: &str, phase: &str) {
        let patch = json!({"status": {
            "phase": phase,
            "conditions": [
                {"type": "Ready", "status": "False", "lastTransitionTime": Time(self.now())},
            ],
        }});
        self.patch(&PODS, namespace, name, &patch).await;
    }

    /// Lets the cluster run, starting pods as they appear, until `done` holds.
    ///
    /// # Panics
    /// When it does not hold after 200 rounds.
    pub(crate) async fn run_until<F, Fut>(&self, namespace: &str, mut done: F)
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = bool>,
    {
        for _ in 0..200 {
            self.settle().await;
            if done().await {
                return;
            }
            self.run_pending_pods(namespace).await;
        }
        panic!("condition not reached");
    }
}

/// The sum of the exposed series called `name` that carry all of `labels`. Tests that share
/// a process share the counters, so compare two readings with `>=`.
pub(crate) fn metric(metrics: &dyn Collect, name: &str, labels: &[(&str, &str)]) -> f64 {
    parse(&render(Format::Text, &[metrics]))
        .map(std::result::Result::unwrap)
        .filter(|sample| {
            sample.name == name
                && labels
                    .iter()
                    .all(|(label, value)| sample.label(label) == Some(*value))
        })
        .fold(0.0, |sum, sample| sum + sample.value)
}

/// A pod template with one container and the given labels.
pub(crate) fn pod_template(labels: &Value) -> Value {
    json!({
        "metadata": {"labels": labels},
        "spec": {"containers": [{"name": "main", "image": "registry.example/app:1"}]},
    })
}
