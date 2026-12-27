//! The pod lifecycle end to end, against the in-memory runtime and API.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::{ContainerStatus, Pod, PodCondition};
use k8s_openapi::jiff::Timestamp;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinSet;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, Result, WatchOptions,
    WatchStream, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;

use super::directory::{PodDirectory, Termination};
use super::generate::pod_dir;
use super::host::PodView;
use super::manager::PodManager;
use super::probe::ProbeManager;
use super::runtime_pod::POD_UID_LABEL;
use super::sync::Syncer;
use super::worker::{CLEARED_AT_ONCE, Shared};
use crate::api::{CONFIGMAPS, EVENTS, NODES, PODS, SECRETS, SERVICES};
use crate::cri::fake::{EXIT_SIGKILL, EXIT_SIGTERM, ExecResult, FakeRuntime};
use crate::cri::{ErrorKind, GrpcRuntime, Runtime, RuntimeError, v1};
use crate::events::EventRecorder;
use crate::network::PodNetwork;
use crate::node::{Alerts, Allocatable, RuntimeHealth};
use crate::slices::Slices;
use crate::systemd::fake::FakeSystemd;
use crate::{Clock, Config};

const RESOURCE_CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaims");

/// The in-memory API plus what it lacks for pods: token requests, and the grace period
/// a deletion takes from the pod when it names none.
pub(crate) struct Api {
    inner: FakeClient,
    clock: Clock,
    token_requests: Mutex<Vec<(String, Value)>>,
    fail_token_requests: AtomicBool,
    withhold_config_maps: AtomicBool,
    /// How often a ConfigMap was asked for while they are withheld.
    withheld_reads: AtomicU32,
    claim_reads: AtomicU32,
    /// The pod to delete as soon as a ResourceClaim is read.
    delete_at_claim_read: Mutex<Option<ResourceRef>>,
    /// Mark the next pod that is read as failed right before.
    fail_at_pod_read: AtomicBool,
    /// So many updates of a pod's status fail from now on; every other gets no answer.
    lost_statuses: AtomicU32,
}

impl Api {
    pub(crate) fn new(clock: Clock) -> Self {
        let inner = FakeClient::new();
        let service = json!({"apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "kubernetes", "namespace": "default"},
            "spec": {"clusterIP": "10.96.0.1", "ports": [{"name": "https", "port": 443}]}});
        let scope = ResourceScope::namespaced(SERVICES, "default");
        let options = WriteOptions::default();
        let created = inner
            .create(&scope, Bytes::from(service.to_string()), &options)
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert!(matches!(created, Poll::Ready(Ok(_))));
        Self {
            inner,
            clock,
            token_requests: Mutex::new(Vec::new()),
            fail_token_requests: AtomicBool::new(false),
            withhold_config_maps: AtomicBool::new(false),
            withheld_reads: AtomicU32::new(0),
            claim_reads: AtomicU32::new(0),
            delete_at_claim_read: Mutex::new(None),
            fail_at_pod_read: AtomicBool::new(false),
            lost_statuses: AtomicU32::new(0),
        }
    }

    /// The service account and body of every token request so far.
    pub(crate) fn token_requests(&self) -> Vec<(String, Value)> {
        self.token_requests.lock().unwrap().clone()
    }

    pub(crate) fn fail_token_requests(&self, fail: bool) {
        self.fail_token_requests.store(fail, Ordering::Relaxed);
    }
}

impl Client for Api {
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
        if target.gvr == CONFIGMAPS && self.withhold_config_maps.load(Ordering::Relaxed) {
            self.withheld_reads.fetch_add(1, Ordering::Relaxed);
            return Box::pin(std::future::pending());
        }
        if target.gvr == PODS && self.fail_at_pod_read.swap(false, Ordering::Relaxed) {
            return Box::pin(async move {
                let mut pod: Value = self.inner.get(target).await?.decode().unwrap();
                pod["status"]["phase"] = json!("Failed");
                pod["status"]["reason"] = json!("Marked");
                let body = Bytes::from(pod.to_string());
                let status = target.clone().subresource("status");
                let options = WriteOptions::default();
                self.inner.update(&status, body, &options).await
            });
        }
        if target.gvr == RESOURCE_CLAIMS {
            self.claim_reads.fetch_add(1, Ordering::Relaxed);
            let pod = self.delete_at_claim_read.lock().unwrap().take();
            return Box::pin(async move {
                if let Some(pod) = pod {
                    self.delete(&pod, &DeleteOptions::default()).await?;
                }
                self.inner.get(target).await
            });
        }
        self.inner.get(target)
    }
    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        self.inner.list(scope, options)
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
        self.inner.create(scope, body, options)
    }
    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes>> {
        if target.subresource.as_deref() != Some("token") {
            return self.inner.create_subresource(target, body, options);
        }
        Box::pin(async move {
            if self.fail_token_requests.load(Ordering::Relaxed) {
                return Err(Status::internal_error("token requests fail"));
            }
            let request: Value = serde_json::from_slice(&body).unwrap();
            let mut requests = self.token_requests.lock().unwrap();
            requests.push((target.name.to_string(), request.clone()));
            let lifetime = request["spec"]["expirationSeconds"].as_i64().unwrap();
            let expires = Timestamp::from_second(self.clock.unix_seconds() + lifetime).unwrap();
            let answer = json!({"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
                "spec": request["spec"],
                "status": {"token": format!("token-{}-{}", target.name, requests.len()),
                    "expirationTimestamp": expires.to_string()}});
            Ok(Bytes::from(answer.to_string()))
        })
    }
    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        let is_status = target.gvr == PODS && target.subresource.as_deref() == Some("status");
        let one_less = |left: u32| left.checked_sub(1);
        let order = Ordering::Relaxed;
        if is_status && let Ok(left) = self.lost_statuses.try_update(order, order, one_less) {
            return Box::pin(async move {
                if left.is_multiple_of(2) {
                    std::future::pending::<()>().await;
                }
                Err(Status::internal_error("the store takes no writes"))
            });
        }
        self.inner.update(target, body, options)
    }
    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        self.inner.patch(target, patch, options)
    }
    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>>> {
        Box::pin(async move {
            if options.grace_period_seconds.is_some() || target.gvr != PODS {
                return self.inner.delete(target, options).await;
            }
            // The grace period of a pod's deletion defaults to the one in its spec.
            let pod = self.inner.get(target).await?;
            let pod: Value = serde_json::from_slice(&pod.bytes).unwrap();
            let grace = pod["spec"]["terminationGracePeriodSeconds"].as_i64();
            let options = DeleteOptions {
                grace_period_seconds: Some(grace.unwrap_or(30)),
                ..options.clone()
            };
            self.inner.delete(target, &options).await
        })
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

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

struct Cluster {
    api: Arc<Api>,
    runtime: Arc<FakeRuntime>,
    systemd: Arc<FakeSystemd>,
    clock: Clock,
    root: PathBuf,
    config: Config,
    apparmor: bool,
    pods: Arc<PodDirectory>,
    alerts: Arc<Alerts>,
    /// What the running agent knows of its runtime.
    health: Arc<RuntimeHealth>,
    /// The swap the node shares among its pods.
    swap_bytes: u64,
    identity: watch::Sender<()>,
    /// The pod network of agents started from now on.
    pod_network: Option<Arc<PodNetwork>>,
    agent: JoinSet<()>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Cluster {
    /// An API and a runtime with the images `busybox:1` and `busybox:2` on the node, and
    /// a running agent.
    fn start() -> Self {
        let clock = Clock::starting_at(1_700_000_000);
        let root = std::env::temp_dir().join(format!(
            "v8s-node-pods-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut config = Config::new("n1", vec!["192.168.1.7".parse().unwrap()]);
        config.root_dir = root.join("state");
        config.pod_logs_dir = root.join("logs");
        config.cgroup_root = root.join("cgroup");
        config.resolv_conf = PathBuf::new();
        config.cluster_dns.set(crate::ClusterDns {
            servers: vec!["10.96.0.10".parse().unwrap()],
            ..crate::ClusterDns::default()
        });
        config.pod_manifest_path = Some(root.join("manifests"));
        let runtime = FakeRuntime::new(clock);
        runtime.add_local_image("busybox:1");
        runtime.add_local_image("busybox:2");
        let mut cluster = Self {
            api: Arc::new(Api::new(clock)),
            runtime,
            systemd: FakeSystemd::new(config.cgroup_root.clone()),
            clock,
            root,
            config,
            apparmor: true,
            pods: Arc::new(PodDirectory::default()),
            alerts: Arc::new(Alerts::default()),
            health: Arc::default(),
            swap_bytes: 0,
            identity: watch::Sender::new(()),
            pod_network: None,
            agent: JoinSet::new(),
        };
        cluster.start_agent();
        cluster
    }

    fn start_agent(&mut self) {
        self.start_agent_with(self.runtime.clone());
    }

    /// Starts an agent that reaches the runtime as `runtime` does.
    fn start_agent_with<R: Runtime>(&mut self, runtime: Arc<R>) {
        let client: Arc<dyn Client> = self.api.clone();
        let config = Arc::new(self.config.clone());
        let (events, write_events) = EventRecorder::new(client.clone(), self.clock, "n1");
        let allocatable = Allocatable {
            cpu_millis: 4000,
            memory_bytes: 4 << 30,
            ephemeral_storage_bytes: 100 << 30,
            pods: 110,
        };
        self.health = Arc::new(RuntimeHealth::with_pod_network(
            None,
            self.config.cluster_dns.clone(),
        ));
        let mut syncer = Syncer::new(
            runtime.clone(),
            client,
            events.clone(),
            config,
            self.clock,
            allocatable,
            4 << 30,
            self.health.clone(),
            None,
            None,
        );
        syncer.shared_swap_bytes = self.swap_bytes;
        syncer.pod_network.clone_from(&self.pod_network);
        syncer.static_pod_check = Some(crate::pod::static_pods::fixture::check);
        syncer.slices = Arc::new(Slices::managed_by(
            self.config.cgroup_root.clone(),
            self.config.root_dir.join("units"),
            self.systemd.clone(),
        ));
        let syncer = Arc::new(syncer);
        let probes = Arc::new(ProbeManager::new(runtime, events, self.clock, None));
        let shared = Arc::new(Shared {
            syncer,
            probes,
            pods: self.pods.clone(),
            alerts: self.alerts.clone(),
            runtime_name: "fake".to_owned(),
            view: Arc::new(PodView::new(PathBuf::from("/var/log/pods"))),
            clearing: tokio::sync::Semaphore::new(CLEARED_AT_ONCE),
        });
        self.agent.spawn(write_events);
        let pods = PodManager::new(shared, "6.12.0".to_owned(), self.apparmor)
            .with_identity(Some(self.identity.subscribe()));
        self.agent.spawn(pods.run());
    }

    /// Starts an agent with a pod network in a cluster that isolates every pod of the
    /// namespace `default`.
    async fn start_isolating_agent(&mut self) -> Arc<PodNetwork> {
        self.stop_agent().await;
        let network = Arc::new(PodNetwork::in_memory("n1", &self.root));
        // The links of the pods that run already are the node's own.
        let leases = self.root.join("ipam/vibernetes");
        std::fs::create_dir_all(&leases).unwrap();
        for sandbox in self.runtime.sandbox_statuses() {
            let ip = sandbox.network.unwrap().ip;
            if !ip.is_empty() {
                std::fs::write(leases.join(ip), format!("{}\r\neth0", sandbox.id)).unwrap();
            }
        }
        self.pod_network = Some(network.clone());
        self.start_agent();
        let (client, runtime) = (self.api.clone(), self.runtime.clone());
        let running = network.clone();
        self.agent
            .spawn(async move { running.run(client, runtime).await });
        network
    }

    async fn isolate_default(&self) {
        let policies =
            GroupVersionResource::from_static("networking.k8s.io", "v1", "networkpolicies");
        let deny = json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "deny", "namespace": "default"}, "spec": {"podSelector": {}}});
        self.create(policies, deny).await;
    }

    /// Stops the agent the way a crash does: nothing is cleaned up.
    async fn stop_agent(&mut self) {
        self.agent.shutdown().await;
    }

    async fn create(&self, resource: GroupVersionResource, body: Value) -> Object {
        let namespace = body["metadata"]["namespace"].as_str().unwrap_or("default");
        self.api
            .create(
                &ResourceScope::namespaced(resource, namespace),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap()
    }

    /// Creates a pod named `name` in `default`, bound to this node.
    async fn create_pod(&self, name: &str, mut spec: Value) -> Pod {
        spec["nodeName"] = json!("n1");
        for list in ["containers", "initContainers"] {
            for container in spec[list].as_array_mut().into_iter().flatten() {
                if container.get("image").is_none() {
                    container["image"] = json!("busybox:1");
                }
            }
        }
        let body = json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "default"}, "spec": spec});
        self.create(PODS, body).await.decode().unwrap()
    }

    async fn pod(&self, name: &str) -> Option<Pod> {
        let target = ResourceScope::namespaced(PODS, "default").object(name);
        match self.api.get(&target).await {
            Ok(object) => Some(object.decode().unwrap()),
            Err(error) if error.is_not_found() => None,
            Err(error) => panic!("{error}"),
        }
    }

    /// Lets (virtual) time pass until the pod satisfies `done`.
    async fn wait_for(&self, name: &str, what: &str, done: impl Fn(&Pod) -> bool) -> Pod {
        let mut last = None;
        for _ in 0..12_000 {
            last = self.pod(name).await;
            if let Some(pod) = last.as_ref().filter(|p| done(p)) {
                return pod.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "pod {name} never reached: {what}\nstatus: {}\ncalls: {:#?}\nevents: {:#?}",
            serde_json::to_string_pretty(&last.and_then(|p| p.status)).unwrap(),
            self.runtime.calls(),
            self.events().await,
        );
    }

    async fn wait_for_phase(&self, name: &str, phase: &str) -> Pod {
        self.wait_for(name, phase, |p| self::phase(p) == phase)
            .await
    }

    async fn wait_until_gone(&self, name: &str) {
        for _ in 0..12_000 {
            if self.pod(name).await.is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "pod {name} was never removed; calls: {:#?}",
            self.runtime.calls()
        );
    }

    async fn wait_for_event(&self, reason: &str, message: &str) {
        for _ in 0..12_000 {
            if self.has_event(reason, message).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "no event {reason}: {message}; events: {:#?}",
            self.events().await
        );
    }

    async fn wait_until(&self, what: &str, done: impl Fn() -> bool) {
        for _ in 0..12_000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("never happened: {what}; calls: {:#?}", self.runtime.calls());
    }

    async fn delete_pod(&self, name: &str, grace: Option<i64>) {
        let target = ResourceScope::namespaced(PODS, "default").object(name);
        let options = DeleteOptions {
            grace_period_seconds: grace,
            ..DeleteOptions::default()
        };
        self.api.delete(&target, &options).await.unwrap();
    }

    async fn patch_pod(&self, name: &str, patch: Value) {
        let target = ResourceScope::namespaced(PODS, "default").object(name);
        self.api
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    /// Changes the status of the pod as another client of the API does.
    async fn change_status(&self, name: &str, change: impl FnOnce(&mut Value)) {
        let target = ResourceScope::namespaced(PODS, "default").object(name);
        let mut pod: Value = self.api.get(&target).await.unwrap().decode().unwrap();
        change(&mut pod["status"]);
        self.api
            .update(
                &target.subresource("status"),
                Bytes::from(pod.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    /// `(reason, message)` of every event written so far.
    async fn events(&self) -> Vec<(String, String)> {
        let list = self
            .api
            .list(&ResourceScope::all(EVENTS), &ListOptions::default())
            .await
            .unwrap();
        list.items
            .iter()
            .map(|o| {
                let event: Value = serde_json::from_slice(&o.bytes).unwrap();
                (
                    event["reason"].as_str().unwrap_or_default().to_owned(),
                    event["message"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }

    async fn has_event(&self, reason: &str, message: &str) -> bool {
        self.events()
            .await
            .iter()
            .any(|(r, m)| r == reason && m.contains(message))
    }

    fn calls_of(&self, method: &str) -> Vec<String> {
        self.runtime
            .calls()
            .into_iter()
            .filter(|c| c.starts_with(method))
            .collect()
    }
}

fn phase(pod: &Pod) -> &str {
    pod.status
        .as_ref()
        .and_then(|s| s.phase.as_deref())
        .unwrap_or_default()
}

fn condition<'a>(pod: &'a Pod, type_: &str) -> Option<&'a PodCondition> {
    pod.status
        .as_ref()?
        .conditions
        .as_ref()?
        .iter()
        .find(|c| c.type_ == type_)
}

fn is_ready(pod: &Pod) -> bool {
    condition(pod, "Ready").is_some_and(|c| c.status == "True")
}

fn container<'a>(pod: &'a Pod, name: &str) -> Option<&'a ContainerStatus> {
    let status = pod.status.as_ref()?;
    status
        .container_statuses
        .iter()
        .chain(&status.init_container_statuses)
        .flatten()
        .find(|c| c.name == name)
}

fn waiting_message<'a>(pod: &'a Pod, name: &str) -> Option<&'a str> {
    let state = container(pod, name)?.state.as_ref()?;
    state.waiting.as_ref()?.message.as_deref()
}

fn waiting_reason<'a>(pod: &'a Pod, name: &str) -> Option<&'a str> {
    container(pod, name)?
        .state
        .as_ref()?
        .waiting
        .as_ref()?
        .reason
        .as_deref()
}

fn exit_code(pod: &Pod, name: &str) -> Option<i32> {
    Some(
        container(pod, name)?
            .state
            .as_ref()?
            .terminated
            .as_ref()?
            .exit_code,
    )
}

fn restarts(pod: &Pod, name: &str) -> i32 {
    container(pod, name).map_or(-1, |c| c.restart_count)
}

#[tokio::test(start_paused = true)]
async fn pod_starts_and_reports_running() {
    let cluster = Cluster::start();
    let created = cluster
        .create_pod(
            "web",
            json!({"containers": [
                {"name": "a", "command": ["serve", "$(MODE)"], "args": ["--port", "$(PORT)"],
                 "env": [{"name": "MODE", "value": "fast"}, {"name": "PORT", "value": "80"}],
                 "ports": [{"containerPort": 80, "hostPort": 8080}]},
                {"name": "b"}]}),
        )
        .await;
    let uid = created.metadata.uid.clone().unwrap();
    let pod = cluster.wait_for("web", "ready", is_ready).await;
    let status = pod.status.as_ref().unwrap();
    assert_eq!(status.phase.as_deref(), Some("Running"));
    assert_eq!(status.pod_ip.as_deref(), Some("10.88.0.1"));
    assert_eq!(status.host_ip.as_deref(), Some("192.168.1.7"));
    assert_eq!(status.qos_class.as_deref(), Some("BestEffort"));
    assert!(status.start_time.is_some());
    for type_ in [
        "PodReadyToStartContainers",
        "Initialized",
        "ContainersReady",
        "PodScheduled",
    ] {
        assert_eq!(condition(&pod, type_).unwrap().status, "True", "{type_}");
    }
    let a = container(&pod, "a").unwrap();
    assert!(a.ready);
    assert_eq!(a.started, Some(true));
    assert_eq!(a.restart_count, 0);
    assert!(a.container_id.as_deref().unwrap().starts_with("fake://"));
    assert!(a.state.as_ref().unwrap().running.is_some());

    let sandbox = &cluster.runtime.sandbox_configs()[0];
    let metadata = sandbox.metadata.as_ref().unwrap();
    assert_eq!(
        (metadata.name.as_str(), metadata.namespace.as_str()),
        ("web", "default")
    );
    assert_eq!(metadata.uid, uid);
    assert_eq!(metadata.attempt, 0);
    assert_eq!(sandbox.hostname, "web");
    assert_eq!(sandbox.labels["io.kubernetes.pod.uid"], uid);
    assert_eq!(
        sandbox.log_directory,
        cluster
            .config
            .pod_logs_dir
            .join(format!("default_web_{uid}"))
            .to_string_lossy()
    );
    let linux = sandbox.linux.as_ref().unwrap();
    assert_eq!(
        linux.cgroup_parent,
        format!(
            "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod{}.slice",
            uid.replace('-', "_")
        )
    );
    assert_eq!(sandbox.port_mappings[0].host_port, 8080);
    let dns = sandbox.dns_config.as_ref().unwrap();
    assert_eq!(dns.servers, ["10.96.0.10"]);
    assert_eq!(dns.searches[0], "default.svc.cluster.local");

    let config = cluster.runtime.container_config("a").unwrap();
    assert_eq!(config.command, ["serve", "fast"]);
    assert_eq!(config.args, ["--port", "80"]);
    assert_eq!(config.log_path, "a/0.log");
    assert_eq!(config.labels["io.kubernetes.container.name"], "a");
    assert_eq!(config.labels["io.kubernetes.pod.name"], "web");
    assert_eq!(
        config.annotations["io.kubernetes.container.restartCount"],
        "0"
    );
    assert_eq!(
        config.image.as_ref().unwrap().user_specified_image,
        "busybox:1"
    );
    let mounted: Vec<&str> = config
        .mounts
        .iter()
        .map(|m| m.container_path.as_str())
        .collect();
    assert_eq!(mounted, ["/etc/hosts", "/dev/termination-log"]);
    let hosts = std::fs::read_to_string(&config.mounts[0].host_path).unwrap();
    assert!(hosts.contains("10.88.0.1\tweb"), "{hosts}");
    assert!(
        cluster
            .config
            .pod_logs_dir
            .join(format!("default_web_{uid}/a"))
            .is_dir()
    );

    for (reason, message) in [
        (
            "Pulled",
            "Container image \"busybox:1\" already present on machine",
        ),
        ("Created", "Container created"),
        ("Started", "Container started"),
    ] {
        assert!(cluster.has_event(reason, message).await, "{reason}");
    }
}

#[tokio::test(start_paused = true)]
async fn crashing_container_restarts_with_growing_back_off() {
    let cluster = Cluster::start();
    cluster.runtime.plan_exits("a", &[1, 1, 1]);
    cluster
        .create_pod("crash", json!({"containers": [{"name": "a"}]}))
        .await;
    let pod = cluster
        .wait_for("crash", "crash loop", |p| {
            waiting_reason(p, "a") == Some("CrashLoopBackOff")
        })
        .await;
    let a = container(&pod, "a").unwrap();
    let waiting = a.state.as_ref().unwrap().waiting.as_ref().unwrap();
    assert!(
        waiting
            .message
            .as_deref()
            .unwrap()
            .starts_with("back-off 10s restarting failed container=a pod=crash_default("),
        "{waiting:?}"
    );
    assert_eq!(
        a.last_state
            .as_ref()
            .unwrap()
            .terminated
            .as_ref()
            .unwrap()
            .exit_code,
        1
    );
    assert_eq!(phase(&pod), "Running");
    assert!(!is_ready(&pod));

    let pod = cluster
        .wait_for("crash", "running for good", |p| {
            restarts(p, "a") == 3 && is_ready(p)
        })
        .await;
    assert_eq!(phase(&pod), "Running");
    // Four instances ran; the dead ones beyond the newest were removed.
    let instances = cluster.runtime.containers_named("a");
    assert!(instances.len() <= 2, "{}", instances.len());
    let created: Vec<i64> = cluster
        .calls_of("StartContainer")
        .iter()
        .map(|_| 0)
        .collect();
    assert_eq!(created.len(), 4);
    assert!(
        cluster
            .has_event(
                "BackOff",
                "Back-off restarting failed container a in pod crash_default("
            )
            .await
    );
    assert_eq!(
        cluster.runtime.container_config("a").unwrap().log_path,
        "a/3.log"
    );
}

#[tokio::test(start_paused = true)]
async fn back_off_doubles_between_restarts() {
    let cluster = Cluster::start();
    cluster.runtime.plan_exits("a", &[1, 1, 1, 1]);
    cluster
        .create_pod("crash", json!({"containers": [{"name": "a"}]}))
        .await;
    let mut starts = Vec::new();
    for count in 0..=4 {
        cluster
            .wait_until("next start", || {
                cluster.calls_of("StartContainer").len() > count
            })
            .await;
        starts.push(cluster.clock.unix_seconds());
    }
    let gaps: Vec<i64> = starts.windows(2).map(|w| w[1] - w[0]).collect();
    // The first restart is immediate, then 10 s, 20 s, 40 s.
    assert!(gaps[0] <= 1, "{gaps:?}");
    for (gap, want) in gaps[1..].iter().zip([10, 20, 40]) {
        assert!((want..=want + 2).contains(gap), "{gaps:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn restart_policies_decide_the_final_phase() {
    // (policy, exits of the container, phase, restarts)
    let cases = [
        ("Never", vec![0], "Succeeded", 0),
        ("Never", vec![3], "Failed", 0),
        ("OnFailure", vec![0], "Succeeded", 0),
        ("OnFailure", vec![2, 0], "Succeeded", 1),
    ];
    for (policy, exits, want, restarted) in cases {
        let cluster = Cluster::start();
        cluster.runtime.plan_exits("a", &exits);
        cluster
            .create_pod(
                "job",
                json!({"restartPolicy": policy, "containers": [{"name": "a"}]}),
            )
            .await;
        let pod = cluster.wait_for_phase("job", want).await;
        assert_eq!(restarts(&pod, "a"), restarted, "{policy} {exits:?}");
        assert_eq!(
            exit_code(&pod, "a"),
            exits.last().copied(),
            "{policy} {exits:?}"
        );
        let ready = condition(&pod, "Ready").unwrap();
        assert_eq!(ready.status, "False");
        let reason = if want == "Succeeded" {
            "PodCompleted"
        } else {
            "PodFailed"
        };
        assert_eq!(ready.reason.as_deref(), Some(reason));
        // The sandbox of a finished pod is stopped; its containers stay for their logs.
        cluster
            .wait_until("sandbox stopped", || {
                cluster.runtime.sandbox_statuses()[0].state
                    == i32::from(v1::PodSandboxState::SandboxNotready)
            })
            .await;
        assert!(!cluster.runtime.containers_named("a").is_empty());
        assert_eq!(cluster.calls_of("StartContainer").len(), exits.len());
    }
}

#[tokio::test(start_paused = true)]
async fn init_containers_run_in_order_before_the_rest() {
    let cluster = Cluster::start();
    cluster.runtime.plan_exits("i1", &[0]);
    cluster.runtime.plan_exits("i2", &[1, 1, 0]);
    cluster
        .create_pod(
            "init",
            json!({"initContainers": [{"name": "i1"}, {"name": "i2"}],
                   "containers": [{"name": "a"}]}),
        )
        .await;
    let pending = cluster
        .wait_for("init", "second init container backing off", |p| {
            waiting_reason(p, "i2") == Some("CrashLoopBackOff")
        })
        .await;
    assert_eq!(exit_code(&pending, "i1"), Some(0));
    assert_eq!(phase(&pending), "Pending");
    assert_eq!(condition(&pending, "Initialized").unwrap().status, "False");
    assert_eq!(waiting_reason(&pending, "a"), Some("PodInitializing"));

    let pod = cluster.wait_for("init", "ready", is_ready).await;
    assert_eq!(condition(&pod, "Initialized").unwrap().status, "True");
    assert_eq!(restarts(&pod, "i2"), 2);
    let order: Vec<String> = cluster
        .calls_of("CreateContainer")
        .iter()
        .map(|c| c.rsplit(' ').next().unwrap().to_owned())
        .collect();
    assert_eq!(order, ["i1", "i2", "i2", "i2", "a"]);
}

#[tokio::test(start_paused = true)]
async fn failed_init_container_fails_a_pod_that_never_restarts() {
    let cluster = Cluster::start();
    cluster.runtime.plan_exits("i1", &[7]);
    cluster
        .create_pod(
            "init",
            json!({"restartPolicy": "Never", "initContainers": [{"name": "i1"}],
                   "containers": [{"name": "a"}]}),
        )
        .await;
    let pod = cluster.wait_for_phase("init", "Failed").await;
    assert_eq!(exit_code(&pod, "i1"), Some(7));
    assert!(cluster.runtime.containers_named("a").is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_pull_that_fails_for_a_known_reason_says_so() {
    let cluster = Cluster::start();
    // The first back-off is over when the pod is looked at again.
    for _ in 0..2 {
        let error = RuntimeError::new(ErrorKind::Other, "SignatureValidationFailed: no key fits");
        cluster.runtime.fail_next("PullImage", error);
    }
    let spec = json!({"containers": [{"name": "a", "image": "registry.test/signed:1"}]});
    cluster.create_pod("signed", spec).await;
    let because = "image pull failed for registry.test/signed:1 because the signature \
                   validation failed: no key fits";
    let reason = "SignatureValidationFailed";
    let pod = cluster
        .wait_for("signed", "refused", |p| {
            waiting_reason(p, "a") == Some(reason)
        })
        .await;
    assert_eq!(waiting_message(&pod, "a"), Some(because));
    let pod = cluster
        .wait_for("signed", "pull back-off", |p| {
            waiting_reason(p, "a") == Some("ImagePullBackOff")
        })
        .await;
    let message = format!("Back-off pulling image \"registry.test/signed:1\": {reason}: {because}");
    assert_eq!(waiting_message(&pod, "a"), Some(message.as_str()));
}

#[tokio::test(start_paused = true)]
async fn image_pull_failures_back_off_and_recover() {
    let cluster = Cluster::start();
    cluster
        .create_pod(
            "img",
            json!({"containers": [{"name": "a", "image": "registry.test/app:1"}]}),
        )
        .await;
    let pod = cluster
        .wait_for("img", "pull error", |p| {
            waiting_reason(p, "a") == Some("ErrImagePull")
        })
        .await;
    assert_eq!(phase(&pod), "Pending");
    let pod = cluster
        .wait_for("img", "pull back-off", |p| {
            waiting_reason(p, "a") == Some("ImagePullBackOff")
        })
        .await;
    let message = waiting_message(&pod, "a").unwrap();
    let expected = "Back-off pulling image \"registry.test/app:1\": ErrImagePull: ";
    assert!(message.starts_with(expected), "{message}");
    assert!(
        cluster
            .has_event("Failed", "Failed to pull image \"registry.test/app:1\"")
            .await
    );
    assert!(
        cluster
            .has_event("BackOff", "Back-off pulling image \"registry.test/app:1\"")
            .await
    );

    cluster
        .runtime
        .add_registry_image("registry.test/app:1", None, "");
    cluster.wait_for("img", "ready", is_ready).await;
    assert!(
        cluster
            .has_event("Pulling", "Pulling image \"registry.test/app:1\"")
            .await
    );
    assert!(
        cluster
            .has_event(
                "Pulled",
                "Successfully pulled image \"registry.test/app:1\""
            )
            .await
    );
}

#[tokio::test(start_paused = true)]
async fn pull_policy_and_pull_secrets() {
    let cluster = Cluster::start();
    cluster
        .create_pod(
            "never",
            json!({"containers": [{"name": "a", "image": "registry.test/absent:1", "imagePullPolicy": "Never"}]}),
        )
        .await;
    let pod = cluster
        .wait_for("never", "never pull", |p| {
            waiting_reason(p, "a") == Some("ErrImageNeverPull")
        })
        .await;
    let message = container(&pod, "a")
        .unwrap()
        .state
        .as_ref()
        .unwrap()
        .waiting
        .as_ref()
        .unwrap()
        .message
        .clone();
    assert_eq!(
        message.as_deref(),
        Some("Container image \"registry.test/absent:1\" is not present with pull policy of Never")
    );
    assert!(cluster.calls_of("PullImage").is_empty());

    // "user:pass"
    let auths = json!({"auths": {"registry.test": {"auth": "dXNlcjpwYXNz"}}}).to_string();
    let encoded = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(auths)
    };
    cluster
        .create(
            SECRETS,
            json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "regcred", "namespace": "default"},
                "type": "kubernetes.io/dockerconfigjson", "data": {".dockerconfigjson": encoded}}),
        )
        .await;
    cluster
        .runtime
        .add_registry_image("registry.test/private:1", None, "");
    cluster
        .create_pod(
            "private",
            json!({"imagePullSecrets": [{"name": "regcred"}, {"name": "missing"}],
                   "containers": [{"name": "b", "image": "registry.test/private:1", "imagePullPolicy": "Always"}]}),
        )
        .await;
    cluster.wait_for("private", "ready", is_ready).await;
    let auth = cluster.runtime.pull_auth().pop().unwrap().unwrap();
    assert_eq!(
        (auth.username.as_str(), auth.password.as_str()),
        ("user", "pass")
    );
    assert!(
        cluster
            .has_event("FailedToRetrieveImagePullSecret", "(missing)")
            .await
    );
}

#[tokio::test(start_paused = true)]
async fn missing_config_blocks_the_container_until_it_appears() {
    let cluster = Cluster::start();
    cluster
        .create_pod(
            "cfg",
            json!({"containers": [{"name": "a", "env": [
                {"name": "COLOR", "valueFrom": {"configMapKeyRef": {"name": "settings", "key": "color"}}},
                {"name": "ME", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}]}]}),
        )
        .await;
    let pod = cluster
        .wait_for("cfg", "config error", |p| {
            waiting_reason(p, "a") == Some("CreateContainerConfigError")
        })
        .await;
    assert_eq!(phase(&pod), "Pending");
    cluster
        .create(
            CONFIGMAPS,
            json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "settings", "namespace": "default"}, "data": {"color": "blue"}}),
        )
        .await;
    cluster.wait_for("cfg", "ready", is_ready).await;
    let config = cluster.runtime.container_config("a").unwrap();
    let env: Vec<(String, String)> = config
        .envs
        .iter()
        .map(|kv| (kv.key.clone(), String::from_utf8(kv.value.clone()).unwrap()))
        .collect();
    assert!(env.contains(&("COLOR".to_owned(), "blue".to_owned())));
    assert!(env.contains(&("ME".to_owned(), "10.88.0.1".to_owned())));
}

#[tokio::test(start_paused = true)]
async fn runtime_errors_show_as_waiting_reasons() {
    let cluster = Cluster::start();
    cluster.runtime.fail_next(
        "CreateContainer",
        RuntimeError::new(ErrorKind::Other, "no space left"),
    );
    cluster
        .create_pod("err", json!({"containers": [{"name": "a"}]}))
        .await;
    let pod = cluster
        .wait_for("err", "create error", |p| {
            waiting_reason(p, "a") == Some("CreateContainerError")
        })
        .await;
    let waiting = container(&pod, "a")
        .unwrap()
        .state
        .as_ref()
        .unwrap()
        .waiting
        .clone()
        .unwrap();
    assert_eq!(waiting.message.as_deref(), Some("no space left"));
    assert!(cluster.has_event("Failed", "Error: no space left").await);
    cluster.wait_for("err", "ready", is_ready).await;

    cluster.runtime.fail_next(
        "RunPodSandbox",
        RuntimeError::new(ErrorKind::Other, "cni down"),
    );
    cluster
        .create_pod("sandbox", json!({"containers": [{"name": "b"}]}))
        .await;
    cluster.wait_for("sandbox", "ready", is_ready).await;
    assert!(
        cluster
            .has_event(
                "FailedCreatePodSandBox",
                "Failed to create pod sandbox: cni down"
            )
            .await
    );
}

#[tokio::test(start_paused = true)]
async fn a_pod_whose_status_the_runtime_does_not_tell_says_so() {
    let cluster = Cluster::start();
    cluster
        .create_pod("web", json!({"containers": [{"name": "a"}]}))
        .await;
    cluster.wait_for("web", "ready", is_ready).await;
    let fail = |kind, message: &str| {
        for _ in 0..3 {
            let error = RuntimeError::new(kind, message);
            cluster.runtime.fail_next("ContainerStatus", error);
        }
    };
    fail(ErrorKind::Unavailable, "no runtime");
    cluster
        .patch_pod("web", json!({"metadata": {"annotations": {"a": "1"}}}))
        .await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(!cluster.has_event("FailedSync", "").await);

    fail(ErrorKind::Other, "shim is stuck");
    cluster
        .patch_pod("web", json!({"metadata": {"annotations": {"a": "2"}}}))
        .await;
    cluster
        .wait_for_event("FailedSync", "error determining status: shim is stuck")
        .await;
}

#[tokio::test(start_paused = true)]
async fn deleted_pod_is_stopped_gracefully_and_removed() {
    let cluster = Cluster::start();
    cluster.runtime.set_exec(|_, _| ExecResult::exit(0));
    let created = cluster
        .create_pod(
            "bye",
            json!({"terminationGracePeriodSeconds": 30, "containers": [
                {"name": "a", "lifecycle": {"preStop": {"exec": {"command": ["drain"]}}}},
                {"name": "stubborn"}]}),
        )
        .await;
    let uid = created.metadata.uid.clone().unwrap();
    cluster.runtime.ignore_sigterm("stubborn");
    cluster.wait_for("bye", "ready", is_ready).await;
    let pod_dir = cluster.config.root_dir.join("pods").join(&uid);
    let log_dir = cluster
        .config
        .pod_logs_dir
        .join(format!("default_bye_{uid}"));
    assert!(pod_dir.is_dir() && log_dir.is_dir());

    cluster.runtime.clear_calls();
    // Something else holds the object, so its last status stays visible.
    cluster
        .patch_pod("bye", json!({"metadata": {"finalizers": ["test/hold"]}}))
        .await;
    cluster.delete_pod("bye", Some(30)).await;
    let stopping = cluster
        .wait_for("bye", "containers terminated", |p| {
            exit_code(p, "a").is_some() && exit_code(p, "stubborn").is_some()
        })
        .await;
    assert_eq!(exit_code(&stopping, "a"), Some(EXIT_SIGTERM));
    assert_eq!(exit_code(&stopping, "stubborn"), Some(EXIT_SIGKILL));
    assert!(stopping.metadata.deletion_timestamp.is_some());
    // A pod that was stopped for good is not about to restart anything.
    assert_eq!(phase(&stopping), "Failed");
    cluster
        .wait_for("bye", "released by the node", |p| {
            p.metadata.finalizers.as_deref() == Some(&["test/hold".to_owned()])
        })
        .await;
    cluster
        .patch_pod("bye", json!({"metadata": {"finalizers": null}}))
        .await;
    cluster.wait_until_gone("bye").await;
    cluster
        .wait_until("sandbox removed", || {
            cluster.runtime.sandbox_statuses().is_empty()
        })
        .await;
    assert!(cluster.runtime.containers_named("a").is_empty());
    cluster
        .wait_until("directories removed", || {
            !pod_dir.exists() && !log_dir.exists()
        })
        .await;

    let calls = cluster.runtime.calls();
    let position = |prefix: &str| calls.iter().position(|c| c.starts_with(prefix)).unwrap();
    assert!(
        position("ExecSync container-2") < position("StopContainer container-2"),
        "{calls:#?}"
    );
    assert!(
        position("StopContainer") < position("StopPodSandbox"),
        "{calls:#?}"
    );
    assert!(
        position("StopPodSandbox") < position("RemovePodSandbox"),
        "{calls:#?}"
    );
    assert!(cluster.has_event("Killing", "Stopping container a").await);
}

#[tokio::test(start_paused = true)]
async fn force_deleted_pod_is_cleaned_up() {
    let cluster = Cluster::start();
    cluster
        .create_pod("gone", json!({"containers": [{"name": "a"}]}))
        .await;
    cluster.wait_for("gone", "ready", is_ready).await;
    cluster.delete_pod("gone", Some(0)).await;
    assert!(cluster.pod("gone").await.is_none());
    cluster
        .wait_until("runtime emptied", || {
            cluster.runtime.sandbox_statuses().is_empty()
                && cluster.runtime.containers_named("a").is_empty()
        })
        .await;
    // Stopped with the short grace of a pod that is gone already.
    assert!(cluster.calls_of("StopContainer")[0].ends_with(" 2"));
}

#[tokio::test(start_paused = true)]
async fn failing_liveness_probe_restarts_the_container() {
    let cluster = Cluster::start();
    let healthy = Arc::new(AtomicBool::new(false));
    let flag = healthy.clone();
    cluster
        .runtime
        .set_exec(move |_, _| ExecResult::exit(i32::from(!flag.load(Ordering::Relaxed))));
    cluster
        .create_pod(
            "live",
            json!({"terminationGracePeriodSeconds": 30, "containers": [{"name": "a", "livenessProbe": {
                "exec": {"command": ["check"]}, "periodSeconds": 5, "failureThreshold": 2,
                "terminationGracePeriodSeconds": 7}}]}),
        )
        .await;
    let pod = cluster
        .wait_for("live", "restarted", |p| restarts(p, "a") == 1)
        .await;
    assert_eq!(phase(&pod), "Running");
    assert!(
        cluster
            .has_event("Unhealthy", "Liveness probe failed:")
            .await
    );
    assert!(
        cluster
            .has_event(
                "Killing",
                "Container a failed liveness probe, will be restarted"
            )
            .await
    );
    // The probe's own grace period applies to this kill.
    assert!(cluster.calls_of("StopContainer")[0].ends_with(" 7"));
    healthy.store(true, Ordering::Relaxed);
    let restarted = restarts(&cluster.pod("live").await.unwrap(), "a");
    tokio::time::sleep(Duration::from_secs(120)).await;
    let pod = cluster.wait_for("live", "ready", is_ready).await;
    assert!(restarts(&pod, "a") <= restarted + 1);
    let settled = restarts(&pod, "a");
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(restarts(&cluster.pod("live").await.unwrap(), "a"), settled);
}

#[tokio::test(start_paused = true)]
async fn readiness_and_startup_probes_gate_the_conditions() {
    let cluster = Cluster::start();
    let state = Arc::new(std::sync::Mutex::new((false, false)));
    let shared = state.clone();
    cluster.runtime.set_exec(move |_, command| {
        let (started, ready) = *shared.lock().unwrap();
        let ok = match command[0].as_str() {
            "started" => started,
            _ => ready,
        };
        ExecResult::exit(i32::from(!ok))
    });
    cluster
        .create_pod(
            "gated",
            json!({"containers": [{"name": "a",
                "startupProbe": {"exec": {"command": ["started"]}, "periodSeconds": 2, "failureThreshold": 100},
                "readinessProbe": {"exec": {"command": ["ready"]}, "periodSeconds": 2, "successThreshold": 2}}]}),
        )
        .await;
    let pod = cluster.wait_for_phase("gated", "Running").await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    let pod_now = cluster.pod("gated").await.unwrap();
    assert_eq!(container(&pod_now, "a").unwrap().started, Some(false));
    assert!(!is_ready(&pod_now));
    assert_eq!(restarts(&pod, "a"), 0);
    // The readiness probe does not run before the container has started.
    assert!(
        cluster
            .calls_of("ExecSync")
            .iter()
            .all(|c| c.ends_with("started"))
    );

    state.lock().unwrap().0 = true;
    let pod = cluster
        .wait_for("gated", "started", |p| {
            container(p, "a").is_some_and(|c| c.started == Some(true))
        })
        .await;
    assert!(!is_ready(&pod));
    let ready = condition(&pod, "Ready").unwrap();
    assert_eq!(ready.reason.as_deref(), Some("ContainersNotReady"));
    assert_eq!(
        ready.message.as_deref(),
        Some("containers with unready status: [a]")
    );

    state.lock().unwrap().1 = true;
    cluster.wait_for("gated", "ready", is_ready).await;
    state.lock().unwrap().1 = false;
    cluster
        .wait_for("gated", "unready again", |p| !is_ready(p))
        .await;
    assert!(
        cluster
            .has_event("Unhealthy", "Readiness probe failed:")
            .await
    );
    assert_eq!(restarts(&cluster.pod("gated").await.unwrap(), "a"), 0);
}

#[tokio::test(start_paused = true)]
async fn commands_of_probes_are_expanded_and_those_of_hooks_are_not() {
    let cluster = Cluster::start();
    cluster
        .runtime
        .set_exec(|_, command| ExecResult::exit(i32::from(command[1] != "8080")));
    cluster
        .create_pod(
            "expanded",
            json!({"containers": [{"name": "a", "env": [{"name": "PORT", "value": "8080"}],
                "readinessProbe": {"exec": {"command": ["check", "$(PORT)"]}}}]}),
        )
        .await;
    cluster.wait_for("expanded", "ready", is_ready).await;

    cluster
        .runtime
        .set_exec(|_, command| ExecResult::exit(i32::from(command[1] != "$(PORT)")));
    cluster
        .create_pod(
            "hooked",
            json!({"containers": [{"name": "a", "env": [{"name": "PORT", "value": "8080"}],
                "lifecycle": {"postStart": {"exec": {"command": ["setup", "$(PORT)"]}}}}]}),
        )
        .await;
    cluster.wait_for("hooked", "ready", is_ready).await;
}

/// In real time: the probe goes over a socket.
#[tokio::test]
async fn a_probe_led_to_another_host_succeeds_with_a_warning() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).await;
            let answer = b"HTTP/1.1 302 Found\r\nLocation: http://elsewhere.invalid/\r\n\r\nmoved";
            let _ = stream.write_all(answer).await;
        }
    });
    let cluster = Cluster::start();
    cluster
        .create_pod(
            "led-away",
            json!({"containers": [{"name": "a", "readinessProbe": {
                "httpGet": {"host": "127.0.0.1", "port": port}, "timeoutSeconds": 30}}]}),
        )
        .await;
    cluster.wait_for("led-away", "ready", is_ready).await;
    cluster
        .wait_for_event(
            "ProbeWarning",
            "Readiness probe warning: Probe terminated redirects, Response body: moved",
        )
        .await;
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn failed_post_start_hook_kills_the_container() {
    let cluster = Cluster::start();
    let attempts = Arc::new(AtomicU32::new(0));
    let counter = attempts.clone();
    cluster.runtime.set_exec(move |_, _| {
        ExecResult::exit(i32::from(counter.fetch_add(1, Ordering::Relaxed) == 0))
    });
    cluster
        .create_pod(
            "hook",
            json!({"containers": [{"name": "a", "lifecycle": {"postStart": {"exec": {"command": ["setup"]}}}}]}),
        )
        .await;
    cluster
        .wait_for("hook", "hook error", |p| {
            waiting_reason(p, "a") == Some("PostStartHookError")
                || container(p, "a").is_some_and(|c| c.last_state.is_some())
        })
        .await;
    assert!(
        cluster
            .has_event("FailedPostStartHook", "PostStartHook failed")
            .await
    );
    let pod = cluster.wait_for("hook", "ready", is_ready).await;
    assert_eq!(restarts(&pod, "a"), 1);
}

#[tokio::test(start_paused = true)]
async fn active_deadline_fails_the_pod() {
    let cluster = Cluster::start();
    cluster
        .create_pod(
            "slow",
            json!({"activeDeadlineSeconds": 30, "containers": [{"name": "a"}]}),
        )
        .await;
    cluster.wait_for("slow", "ready", is_ready).await;
    let started = cluster.clock.unix_seconds();
    let pod = cluster.wait_for_phase("slow", "Failed").await;
    let elapsed = cluster.clock.unix_seconds() - started;
    assert!((25..=40).contains(&elapsed), "{elapsed}");
    let status = pod.status.as_ref().unwrap();
    assert_eq!(status.reason.as_deref(), Some("DeadlineExceeded"));
    assert_eq!(
        status.message.as_deref(),
        Some("Pod was active on the node longer than the specified deadline")
    );
    cluster
        .wait_for("slow", "stopped", |p| exit_code(p, "a").is_some())
        .await;
}

#[tokio::test(start_paused = true)]
async fn pod_that_does_not_fit_is_rejected() {
    let cluster = Cluster::start();
    let big = json!({"requests": {"cpu": "3"}});
    cluster
        .create_pod(
            "first",
            json!({"containers": [{"name": "a", "resources": big}]}),
        )
        .await;
    cluster.wait_for("first", "ready", is_ready).await;
    cluster
        .create_pod(
            "second",
            json!({"containers": [{"name": "b", "resources": big}]}),
        )
        .await;
    let pod = cluster.wait_for_phase("second", "Failed").await;
    let status = pod.status.as_ref().unwrap();
    assert_eq!(status.reason.as_deref(), Some("OutOfcpu"));
    assert_eq!(
        status.message.as_deref(),
        Some(
            "Pod was rejected: Node didn't have enough resource: cpu, requested: 3000, used: 3000, capacity: 4000"
        )
    );
    assert_eq!(cluster.calls_of("RunPodSandbox").len(), 1);
    assert!(
        cluster
            .has_event("OutOfcpu", "Node didn't have enough resource: cpu")
            .await
    );
    assert!(is_ready(&cluster.pod("first").await.unwrap()));
}

#[tokio::test(start_paused = true)]
async fn changed_image_restarts_only_that_container() {
    let cluster = Cluster::start();
    cluster
        .create_pod("upd", json!({"containers": [{"name": "a"}, {"name": "b"}]}))
        .await;
    cluster.wait_for("upd", "ready", is_ready).await;
    cluster
        .patch_pod(
            "upd",
            json!({"spec": {"containers": [{"name": "a", "image": "busybox:2"}, {"name": "b", "image": "busybox:1"}]}}),
        )
        .await;
    let pod = cluster
        .wait_for("upd", "restarted with the new image", |p| {
            restarts(p, "a") == 1 && is_ready(p)
        })
        .await;
    assert_eq!(restarts(&pod, "b"), 0);
    let image = cluster
        .runtime
        .container_config("a")
        .unwrap()
        .image
        .unwrap();
    assert_eq!(image.user_specified_image, "busybox:2");
    assert!(
        cluster
            .has_event(
                "Killing",
                "Container a definition changed, will be restarted"
            )
            .await
    );
    assert_eq!(cluster.calls_of("RunPodSandbox").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn container_exit_is_noticed_and_restarted() {
    let cluster = Cluster::start();
    cluster
        .create_pod("exit", json!({"containers": [{"name": "a"}]}))
        .await;
    cluster.wait_for("exit", "ready", is_ready).await;
    let before = cluster.clock.unix_seconds();
    cluster.runtime.exit_container_with("a", 137, "OOMKilled");
    let pod = cluster
        .wait_for("exit", "restarted", |p| {
            restarts(p, "a") == 1 && is_ready(p)
        })
        .await;
    // The runtime's event woke the worker; no periodic sync had to come by.
    assert!(cluster.clock.unix_seconds() - before <= 2);
    let last = container(&pod, "a")
        .unwrap()
        .last_state
        .as_ref()
        .unwrap()
        .terminated
        .clone()
        .unwrap();
    assert_eq!(last.exit_code, 137);
    assert_eq!(last.reason.as_deref(), Some("OOMKilled"));
}

/// The threads of a real agent have a stack of four times this size.
#[test]
fn the_work_on_pods_leaves_most_of_the_stack_free() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_stack_size(512 << 10)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut cluster = Cluster::start();
        cluster.stop_agent().await;
        cluster
            .runtime
            .add_registry_image("registry/far:1", Some(1000), "");
        // Through the client of a real agent, whose calls take more of the stack than the
        // fake runtime's.
        let socket = cluster.root.join("runtime.sock");
        crate::cri::socket::serve(&socket, cluster.runtime.clone());
        let endpoint = format!("unix://{}", socket.display());
        cluster.start_agent_with(Arc::new(GrpcRuntime::connect(&endpoint).unwrap()));

        let run = json!({"exec": {"command": ["true"]}});
        let spec = json!({
            "terminationGracePeriodSeconds": 1,
            "initContainers": [{"name": "first"}],
            "containers": [{
                "name": "a",
                "image": "registry/far:1",
                "lifecycle": {"postStart": run, "preStop": run},
                "readinessProbe": {"exec": {"command": ["true"]}, "periodSeconds": 1},
                "volumeMounts": [{"name": "scratch", "mountPath": "/scratch"}],
            }],
            "volumes": [{"name": "scratch", "emptyDir": {}}],
        });
        cluster.runtime.plan_exits("first", &[0]);
        cluster.create_pod("small", spec).await;
        cluster.wait_for("small", "ready", is_ready).await;
        for method in ["RunPodSandbox", "PullImage", "ExecSync"] {
            assert!(!cluster.calls_of(method).is_empty(), "{method}");
        }
        cluster.delete_pod("small", None).await;
        cluster.wait_until_gone("small").await;
        assert!(!cluster.calls_of("StopContainer").is_empty());
    });
}

#[tokio::test(start_paused = true)]
async fn missed_runtime_events_are_caught_by_the_comparison() {
    let cluster = Cluster::start();
    cluster
        .create_pod("quiet", json!({"containers": [{"name": "a"}]}))
        .await;
    cluster.wait_for("quiet", "ready", is_ready).await;
    cluster.runtime.close_event_streams();
    cluster.runtime.exit_container("a", 1);
    let before = cluster.clock.unix_seconds();
    cluster
        .wait_for("quiet", "restarted", |p| {
            restarts(p, "a") == 1 && is_ready(p)
        })
        .await;
    assert!(cluster.clock.unix_seconds() - before <= 15);
}

#[tokio::test(start_paused = true)]
async fn sandboxes_that_keep_ending_are_replaced_ever_more_slowly() {
    let cluster = Cluster::start();
    cluster
        .create_pod("box", json!({"containers": [{"name": "a"}]}))
        .await;
    cluster.wait_for("box", "ready", is_ready).await;
    let sandboxes = || cluster.calls_of("RunPodSandbox").len();
    for (replaced, back_off) in [0, 10, 20, 40, 80].into_iter().enumerate() {
        assert_eq!(sandboxes(), replaced + 1);
        let statuses = cluster.runtime.sandbox_statuses();
        let ready = i32::from(v1::PodSandboxState::SandboxReady);
        let running = statuses.iter().find(|s| s.state == ready).unwrap();
        cluster.runtime.stop_pod_sandbox(&running.id).await.unwrap();
        let ended = tokio::time::Instant::now();
        if back_off > 0 {
            cluster
                .wait_for("box", "held back", |p| {
                    waiting_reason(p, "a") == Some("CrashLoopBackOff")
                })
                .await;
        }
        cluster
            .wait_until("a new sandbox", || sandboxes() == replaced + 2)
            .await;
        let took = ended.elapsed().as_secs();
        assert!((back_off..=back_off + 15).contains(&took), "{took} s");
        cluster
            .wait_for("box", "ready again", |p| {
                usize::try_from(restarts(p, "a")) == Ok(replaced + 1) && is_ready(p)
            })
            .await;
    }
    let told = "Back-off re-creating the sandbox of pod box_default(";
    assert!(cluster.has_event("BackOff", told).await);
}

#[tokio::test(start_paused = true)]
async fn dead_sandbox_is_replaced() {
    let cluster = Cluster::start();
    cluster
        .create_pod("box", json!({"containers": [{"name": "a"}]}))
        .await;
    cluster.wait_for("box", "ready", is_ready).await;
    let first = cluster.runtime.sandbox_statuses()[0].id.clone();
    cluster.runtime.stop_pod_sandbox(&first).await.unwrap();
    let pod = cluster
        .wait_for("box", "running in a new sandbox", |p| {
            restarts(p, "a") == 1 && is_ready(p)
        })
        .await;
    assert_ne!(
        pod.status.as_ref().unwrap().pod_ip.as_deref(),
        Some("10.88.0.1")
    );
    let attempts: Vec<u32> = cluster
        .runtime
        .sandbox_configs()
        .iter()
        .map(|c| c.metadata.as_ref().unwrap().attempt)
        .collect();
    assert_eq!(attempts, [0, 1]);
    assert!(
        cluster
            .has_event(
                "SandboxChanged",
                "Pod sandbox changed, it will be killed and re-created."
            )
            .await
    );
}

#[tokio::test(start_paused = true)]
async fn host_network_pod_reports_the_node_address() {
    let cluster = Cluster::start();
    cluster
        .create_pod(
            "host",
            json!({"hostNetwork": true, "containers": [{"name": "a"}]}),
        )
        .await;
    let pod = cluster.wait_for("host", "ready", is_ready).await;
    assert_eq!(
        pod.status.as_ref().unwrap().pod_ip.as_deref(),
        Some("192.168.1.7")
    );
    assert_eq!(cluster.runtime.sandbox_configs()[0].hostname, "");
    let config = cluster.runtime.container_config("a").unwrap();
    let hosts = std::fs::read_to_string(&config.mounts[0].host_path).unwrap();
    assert!(
        hosts.starts_with("# Kubernetes-managed hosts file (host network)."),
        "{hosts}"
    );
}

#[tokio::test(start_paused = true)]
async fn restarted_agent_adopts_running_pods_without_restarting_them() {
    let mut cluster = Cluster::start();
    cluster.runtime.plan_exits("a", &[1]);
    cluster
        .create_pod(
            "keep",
            json!({"containers": [{"name": "a"}, {"name": "b"}]}),
        )
        .await;
    let before = cluster
        .wait_for("keep", "ready after one restart", |p| {
            restarts(p, "a") == 1 && is_ready(p)
        })
        .await;
    cluster.stop_agent().await;
    cluster.runtime.clear_calls();

    cluster.start_agent();
    tokio::time::sleep(Duration::from_secs(180)).await;
    let after = cluster.pod("keep").await.unwrap();
    assert!(is_ready(&after));
    assert_eq!(restarts(&after, "a"), 1);
    assert_eq!(restarts(&after, "b"), 0);
    assert_eq!(
        container(&after, "a").unwrap().container_id,
        container(&before, "a").unwrap().container_id
    );
    assert_eq!(
        after.status.as_ref().unwrap().start_time,
        before.status.as_ref().unwrap().start_time
    );
    for method in [
        "RunPodSandbox",
        "CreateContainer",
        "StartContainer",
        "StopContainer",
        "StopPodSandbox",
        "RemoveContainer",
    ] {
        assert!(
            cluster.calls_of(method).is_empty(),
            "{method}: {:?}",
            cluster.calls_of(method)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn restarted_agent_removes_pods_deleted_meanwhile() {
    let mut cluster = Cluster::start();
    let created = cluster
        .create_pod("orphan", json!({"containers": [{"name": "a"}]}))
        .await;
    cluster
        .create_pod("stays", json!({"containers": [{"name": "b"}]}))
        .await;
    cluster.wait_for("orphan", "ready", is_ready).await;
    cluster.wait_for("stays", "ready", is_ready).await;
    let pod_dir = cluster
        .config
        .root_dir
        .join("pods")
        .join(created.metadata.uid.as_deref().unwrap());
    assert!(pod_dir.is_dir());

    cluster.stop_agent().await;
    cluster.delete_pod("orphan", Some(0)).await;
    cluster.start_agent();
    cluster
        .wait_until("orphan removed", || {
            cluster.runtime.containers_named("a").is_empty()
                && cluster.runtime.sandbox_statuses().len() == 1
                && !pod_dir.exists()
        })
        .await;
    assert_eq!(cluster.runtime.containers_named("b").len(), 1);
    assert!(is_ready(&cluster.pod("stays").await.unwrap()));
}

#[tokio::test]
async fn a_pod_deleted_while_its_container_is_made_leaves_no_container() {
    let mut cluster = Cluster::start();
    cluster.stop_agent().await;
    let socket = cluster.root.join("runtime.sock");
    crate::cri::socket::serve(&socket, cluster.runtime.clone());
    let endpoint = format!("unix://{}", socket.display());
    cluster.start_agent_with(Arc::new(GrpcRuntime::connect(&endpoint).unwrap()));
    cluster
        .runtime
        .create_containers_in(Duration::from_millis(1500));
    cluster
        .create_pod("short", json!({"containers": [{"name": "a"}]}))
        .await;
    let is_made = || !cluster.calls_of("CreateContainer").is_empty();
    cluster.wait_until("a container is made", is_made).await;
    cluster.delete_pod("short", Some(1)).await;
    cluster.wait_until_gone("short").await;
    let is_clean = || {
        cluster.runtime.sandbox_statuses().is_empty()
            && !cluster.calls_of("RemovePodSandbox").is_empty()
    };
    cluster.wait_until("the sandbox is removed", is_clean).await;
    // One that came late would be found by the next comparison with the runtime.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(cluster.runtime.containers_named("a").is_empty());
    assert!(cluster.calls_of("StopContainer").is_empty());
    assert!(cluster.calls_of("StartContainer").is_empty());
}

#[tokio::test]
async fn a_pod_deleted_while_it_is_started_leaves_nothing() {
    type SlowDown<'a> = &'a dyn Fn(&FakeRuntime);

    let slow = Duration::from_millis(1500);
    let slow_sandbox = |runtime: &FakeRuntime| runtime.create_sandboxes_in(slow);
    let slow_start = |runtime: &FakeRuntime| runtime.start_containers_in(slow);
    let cases: [(&str, SlowDown); 2] = [
        ("RunPodSandbox", &slow_sandbox),
        ("StartContainer", &slow_start),
    ];
    for (method, slow_down) in cases {
        let mut cluster = Cluster::start();
        cluster.stop_agent().await;
        let socket = cluster.root.join("runtime.sock");
        crate::cri::socket::serve(&socket, cluster.runtime.clone());
        let endpoint = format!("unix://{}", socket.display());
        cluster.start_agent_with(Arc::new(GrpcRuntime::connect(&endpoint).unwrap()));
        slow_down(&cluster.runtime);
        cluster
            .create_pod("short", json!({"containers": [{"name": "a"}]}))
            .await;
        let has_begun = || !cluster.calls_of(method).is_empty();
        cluster.wait_until("the call has begun", has_begun).await;
        cluster.delete_pod("short", Some(1)).await;
        cluster.wait_until_gone("short").await;
        assert!(
            !cluster.runtime.sandbox_statuses().is_empty()
                || !cluster.calls_of("RemovePodSandbox").is_empty(),
            "the pod is not gone before its sandbox is made"
        );
        let containers = cluster.runtime.containers_named("a");
        assert!(
            containers
                .iter()
                .all(|c| c.started_at != 0 && c.finished_at != 0),
            "nor before its container has run and ended: {containers:?}"
        );
        let is_clean = || {
            cluster.runtime.sandbox_statuses().is_empty()
                && cluster.runtime.containers_named("a").is_empty()
        };
        cluster.wait_until("nothing is left", is_clean).await;
        assert_eq!(cluster.calls_of("RunPodSandbox").len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_container_without_a_sandbox_is_removed_and_never_stopped() {
    let cluster = Cluster::start();
    let spec = json!({"containers": [{"name": "a"}]});
    cluster.create_pod("stays", spec).await;
    cluster.wait_for("stays", "ready", is_ready).await;
    let labels = HashMap::from([(POD_UID_LABEL.to_owned(), "gone".to_owned())]);
    let sandbox_config = v1::PodSandboxConfig {
        labels: labels.clone(),
        ..v1::PodSandboxConfig::default()
    };
    let made = cluster
        .runtime
        .run_pod_sandbox(sandbox_config.clone(), String::new())
        .await
        .unwrap();
    let config = v1::ContainerConfig {
        metadata: Some(v1::ContainerMetadata {
            name: "created".to_owned(),
            attempt: 0,
        }),
        image: Some(v1::ImageSpec {
            image: "busybox:1".to_owned(),
            ..v1::ImageSpec::default()
        }),
        labels,
        ..v1::ContainerConfig::default()
    };
    cluster
        .runtime
        .create_container(&made, config, sandbox_config)
        .await
        .unwrap();
    let (ran, _) = cluster.runtime.add_running("gone-too", "running");
    for sandbox in [made, ran] {
        cluster.runtime.forget_sandbox(&sandbox);
    }
    let is_clean = || {
        let named = |name| cluster.runtime.containers_named(name);
        named("created").is_empty() && named("running").is_empty()
    };
    cluster
        .wait_until("the containers are removed", is_clean)
        .await;
    assert!(cluster.calls_of("StopContainer").is_empty());
    assert!(is_ready(&cluster.pod("stays").await.unwrap()));
}

#[tokio::test(start_paused = true)]
async fn a_pod_between_two_workers_is_no_orphan() {
    let cluster = Cluster::start();
    let created = cluster
        .create_pod("web", json!({"containers": [{"name": "a"}, {"name": "b"}]}))
        .await;
    cluster.wait_for("web", "ready", is_ready).await;
    // The pause before the fifth new worker is longer than the runtime goes unlisted.
    cluster.runtime.panic_next("CreateContainer", 5);
    cluster.runtime.clear_calls();
    cluster.runtime.exit_container("a", 1);
    cluster
        .wait_for("web", "restarted", |p| restarts(p, "a") == 1 && is_ready(p))
        .await;
    assert_eq!(cluster.calls_of("CreateContainer").len(), 6);
    for method in ["StopContainer", "StopPodSandbox", "RemovePodSandbox"] {
        assert_eq!(cluster.calls_of(method), Vec::<String>::new());
    }
    assert_eq!(restarts(&cluster.pod("web").await.unwrap(), "b"), 0);
    assert!(cgroup_dir(&cluster, &created).exists());
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_panics_its_admission_holds_up_no_other_and_is_tried_again() {
    let cluster = Cluster::start();
    cluster.runtime.set_runtime_features(v1::RuntimeFeatures {
        supplemental_groups_policy: true,
        ..Default::default()
    });
    // Only a pod with this policy has the features of the runtime looked up.
    let strict = json!({"securityContext": {"supplementalGroupsPolicy": "Strict"},
        "containers": [{"name": "a"}]});
    cluster.runtime.panic_next("RuntimeFeatures", 3);
    cluster.create_pod("broken", strict).await;
    cluster
        .create_pod("web", json!({"containers": [{"name": "b"}]}))
        .await;
    cluster.wait_for("web", "ready", is_ready).await;
    assert!(!is_ready(&cluster.pod("broken").await.unwrap()));

    // The pauses add up to seven seconds.
    cluster.wait_for("broken", "ready", is_ready).await;
    cluster.delete_pod("broken", None).await;
    cluster.wait_until_gone("broken").await;
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_panics_its_admission_and_is_deleted_meanwhile_is_not_started() {
    let cluster = Cluster::start();
    let strict = json!({"securityContext": {"supplementalGroupsPolicy": "Strict"},
        "containers": [{"name": "a"}]});
    cluster.runtime.panic_next("RuntimeFeatures", u32::MAX);
    cluster.create_pod("broken", strict).await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    cluster.delete_pod("broken", Some(0)).await;
    cluster.wait_until_gone("broken").await;
    cluster.runtime.panic_next("RuntimeFeatures", 0);
    cluster.runtime.set_runtime_features(v1::RuntimeFeatures {
        supplemental_groups_policy: true,
        ..Default::default()
    });
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(cluster.calls_of("RunPodSandbox").is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_waits_for_room_is_no_orphan() {
    let cluster = Cluster::start();
    let cpu = |amount: &str| json!({"requests": {"cpu": amount}});
    cluster.runtime.ignore_sigterm("a");
    cluster
        .create_pod(
            "lesser",
            json!({"terminationGracePeriodSeconds": 60,
                "containers": [{"name": "a", "resources": cpu("3")}]}),
        )
        .await;
    cluster.wait_for_phase("lesser", "Running").await;
    let critical = cluster
        .create_pod(
            "critical",
            json!({"priority": 2_000_000_000,
                "containers": [{"name": "b", "resources": cpu("2")}]}),
        )
        .await;
    // What an agent before this one has left of the pod.
    let uid = critical.metadata.uid.clone().unwrap();
    let dir = cluster.config.root_dir.join("pods").join(&uid);
    std::fs::create_dir_all(&dir).unwrap();
    let slice = cgroup_dir(&cluster, &critical);
    std::fs::create_dir_all(&slice).unwrap();
    let sandbox = v1::PodSandboxConfig {
        metadata: Some(v1::PodSandboxMetadata {
            name: "critical".to_owned(),
            uid: uid.clone(),
            namespace: "default".to_owned(),
            attempt: 0,
        }),
        labels: [(POD_UID_LABEL.to_owned(), uid)].into(),
        ..v1::PodSandboxConfig::default()
    };
    let sandbox = cluster
        .runtime
        .run_pod_sandbox(sandbox, String::new())
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_secs(40)).await;
    assert_ne!(phase(&cluster.pod("critical").await.unwrap()), "Running");
    let stopped = cluster.calls_of("StopPodSandbox");
    assert!(!stopped.iter().any(|call| call.ends_with(&sandbox)));
    assert!(dir.exists());
    assert!(slice.exists());
    cluster.wait_for_phase("critical", "Running").await;
}

#[tokio::test(start_paused = true)]
async fn sidecar_starts_first_and_stops_last() {
    let cluster = Cluster::start();
    cluster.runtime.plan_exits("main", &[0]);
    cluster
        .create_pod(
            "side",
            json!({"restartPolicy": "Never",
                   "initContainers": [{"name": "proxy", "restartPolicy": "Always"}],
                   "containers": [{"name": "main"}]}),
        )
        .await;
    let pod = cluster.wait_for_phase("side", "Succeeded").await;
    assert_eq!(exit_code(&pod, "main"), Some(0));
    assert!(exit_code(&pod, "proxy").is_some());
    let created: Vec<String> = cluster
        .calls_of("CreateContainer")
        .iter()
        .map(|c| c.rsplit(' ').next().unwrap().to_owned())
        .collect();
    assert_eq!(created, ["proxy", "main"]);
}

#[tokio::test(start_paused = true)]
async fn volumes_are_ready_before_the_pod_starts_and_follow_their_source() {
    let cluster = Cluster::start();
    let created = cluster
        .create_pod(
            "vol",
            json!({"volumes": [{"name": "settings", "configMap": {"name": "settings"}},
                               {"name": "scratch", "emptyDir": {}},
                               {"name": "access", "projected": {"sources": [
                                   {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}}]}}],
                   "containers": [{"name": "a", "volumeMounts": [
                       {"name": "settings", "mountPath": "/etc/settings"},
                       {"name": "scratch", "mountPath": "/work"},
                       {"name": "access", "mountPath": "/var/run/secrets/tokens"}]}]}),
        )
        .await;
    let uid = created.metadata.uid.clone().unwrap();
    cluster
        .wait_for_event(
            "FailedMount",
            "MountVolume.SetUp failed for volume \"settings\" : configmap \"settings\" not found",
        )
        .await;
    let pod = cluster.pod("vol").await.unwrap();
    assert_eq!(phase(&pod), "Pending");
    assert_eq!(waiting_reason(&pod, "a"), Some("ContainerCreating"));
    assert!(cluster.calls_of("RunPodSandbox").is_empty());

    cluster
        .create(
            CONFIGMAPS,
            json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "settings", "namespace": "default"}, "data": {"color": "blue"}}),
        )
        .await;
    cluster.wait_for("vol", "ready", is_ready).await;
    let config = cluster.runtime.container_config("a").unwrap();
    let mount = |path: &str| {
        config
            .mounts
            .iter()
            .find(|m| m.container_path == path)
            .unwrap()
            .clone()
    };
    let pod_dir = cluster.config.root_dir.join("pods").join(&uid);
    let settings = mount("/etc/settings");
    assert!(settings.readonly);
    assert_eq!(
        settings.host_path,
        pod_dir
            .join("volumes/kubernetes.io~configmap/settings")
            .to_string_lossy()
    );
    let color = PathBuf::from(&settings.host_path).join("color");
    assert_eq!(std::fs::read_to_string(&color).unwrap(), "blue");
    assert!(!mount("/work").readonly);
    let token = PathBuf::from(mount("/var/run/secrets/tokens").host_path).join("token");
    let first = std::fs::read_to_string(&token).unwrap();
    assert_eq!(cluster.api.token_requests()[0].0, "default");

    let target = ResourceScope::namespaced(CONFIGMAPS, "default").object("settings");
    let patch = Patch::merge(json!({"data": {"color": "green"}}).to_string());
    cluster
        .api
        .patch(&target, patch, &WriteOptions::default())
        .await
        .unwrap();
    cluster
        .wait_until("content follows the config map", || {
            std::fs::read_to_string(&color).is_ok_and(|c| c == "green")
        })
        .await;
    // The token is replaced when four fifths of its ten minutes have passed.
    assert_eq!(std::fs::read_to_string(&token).unwrap(), first);
    cluster
        .wait_until("token replaced", || {
            std::fs::read_to_string(&token).is_ok_and(|t| t != first)
        })
        .await;
    let age = cluster.clock.unix_seconds() - 1_700_000_000;
    assert!((480..=545).contains(&age), "{age}");
    assert_eq!(restarts(&cluster.pod("vol").await.unwrap(), "a"), 0);

    cluster.delete_pod("vol", Some(1)).await;
    cluster.wait_until_gone("vol").await;
    cluster
        .wait_until("volumes removed", || !pod_dir.exists())
        .await;
}

/// The pod runs on with a token that has expired, its events say so, and the API's first
/// answer replaces the token.
#[tokio::test(start_paused = true)]
async fn a_running_pod_outlives_its_token_and_gets_a_new_one() {
    let cluster = Cluster::start();
    cluster
        .create_pod(
            "vol",
            json!({"volumes": [{"name": "access", "projected": {"sources": [
                       {"serviceAccountToken": {"path": "token", "expirationSeconds": 600}}]}}],
                   "containers": [{"name": "a", "volumeMounts": [
                       {"name": "access", "mountPath": "/var/run/secrets/tokens"}]}]}),
        )
        .await;
    cluster.wait_for("vol", "ready", is_ready).await;
    let config = cluster.runtime.container_config("a").unwrap();
    let mount = config
        .mounts
        .iter()
        .find(|m| m.container_path == "/var/run/secrets/tokens")
        .unwrap();
    let token = PathBuf::from(&mount.host_path).join("token");
    let first = std::fs::read_to_string(&token).unwrap();

    cluster.api.fail_token_requests(true);
    tokio::time::sleep(Duration::from_secs(500)).await;
    let failure = "MountVolume.SetUp failed for volume \"access\" : ";
    assert!(!cluster.has_event("FailedMount", failure).await);
    cluster.wait_for_event("FailedMount", failure).await;
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(std::fs::read_to_string(&token).unwrap(), first);
    let pod = cluster.pod("vol").await.unwrap();
    assert!(is_ready(&pod));
    assert_eq!(restarts(&pod, "a"), 0);

    cluster.api.fail_token_requests(false);
    let back = cluster.clock.unix_seconds();
    cluster
        .wait_until("token replaced", || {
            std::fs::read_to_string(&token).is_ok_and(|t| t != first)
        })
        .await;
    let late = cluster.clock.unix_seconds() - back;
    assert!((0..=61).contains(&late), "{late}");
}

#[tokio::test(start_paused = true)]
async fn a_volume_replaced_under_a_running_container_is_told_once_and_restarts_nothing() {
    let cluster = Cluster::start();
    let settings = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "settings", "namespace": "default"}, "data": {"color": "blue"}});
    cluster.create(CONFIGMAPS, settings).await;
    let mounts = json!([{"name": "settings", "mountPath": "/etc/settings"}]);
    let pod = cluster
        .create_pod(
            "web",
            json!({"volumes": [{"name": "settings", "configMap": {"name": "settings"}}],
                   "containers": [{"name": "a", "volumeMounts": mounts}]}),
        )
        .await;
    cluster.wait_for("web", "ready", is_ready).await;
    tokio::time::sleep(Duration::from_secs(180)).await;
    let told = "Volume \"settings\" was removed or unmounted on the node and is set up anew; \
                containers that were running keep the old one";
    assert!(!cluster.has_event("VolumeReplaced", told).await);

    let volumes = pod_dir(&cluster.config.root_dir, &pod.metadata.uid.unwrap())
        .unwrap()
        .join("volumes");
    // Moved and not removed, as a running container holds on to it.
    std::fs::rename(&volumes, volumes.with_file_name("removed")).unwrap();
    cluster.wait_for_event("VolumeReplaced", told).await;
    let file = volumes.join("kubernetes.io~configmap/settings/color");
    assert_eq!(std::fs::read_to_string(file).unwrap(), "blue");
    tokio::time::sleep(Duration::from_secs(180)).await;
    assert_eq!(restarts(&cluster.pod("web").await.unwrap(), "a"), 0);
    let events = cluster.events().await;
    let told = events
        .iter()
        .filter(|(reason, _)| reason == "VolumeReplaced");
    assert_eq!(told.count(), 1);
}

#[tokio::test(start_paused = true)]
async fn running_pods_get_new_tokens_within_seconds_of_a_new_node_identity() {
    let cluster = Cluster::start();
    let mut tokens = Vec::new();
    for name in ["one", "two"] {
        let pod = cluster
            .create_pod(
                name,
                json!({"volumes": [{"name": "access", "projected": {"sources": [
                           {"serviceAccountToken": {"path": "token", "expirationSeconds": 3600}}]}}],
                       "containers": [{"name": "a", "volumeMounts": [
                           {"name": "access", "mountPath": "/var/run/secrets/tokens"}]}]}),
            )
            .await;
        cluster.wait_for(name, "ready", is_ready).await;
        let volumes = pod_dir(&cluster.config.root_dir, &pod.metadata.uid.unwrap())
            .unwrap()
            .join("volumes");
        let file = volumes.join("kubernetes.io~projected/access/token");
        let first = std::fs::read_to_string(&file).unwrap();
        tokens.push((file, first));
    }

    let before = cluster.clock.unix_seconds();
    cluster.identity.send_replace(());
    cluster
        .wait_until("both tokens replaced", || {
            tokens.iter().all(|(file, first)| {
                std::fs::read_to_string(file).is_ok_and(|token| token != *first)
            })
        })
        .await;
    assert!(cluster.clock.unix_seconds() - before <= 5);
    for name in ["one", "two"] {
        assert_eq!(restarts(&cluster.pod(name).await.unwrap(), "a"), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn mount_of_an_unknown_volume_is_a_config_error() {
    let cluster = Cluster::start();
    cluster
        .create_pod(
            "bad",
            json!({"containers": [{"name": "a", "volumeMounts": [{"name": "nope", "mountPath": "/x"}]}]}),
        )
        .await;
    let pod = cluster
        .wait_for("bad", "config error", |p| {
            waiting_reason(p, "a") == Some("CreateContainerConfigError")
        })
        .await;
    let waiting = container(&pod, "a")
        .unwrap()
        .state
        .as_ref()
        .unwrap()
        .waiting
        .clone()
        .unwrap();
    assert_eq!(
        waiting.message.as_deref(),
        Some("cannot find volume \"nope\" to mount into container \"a\"")
    );
}

#[tokio::test(start_paused = true)]
async fn containers_without_a_seccomp_profile_get_the_runtime_default() {
    use v1::security_profile::ProfileType;
    let seccomp = |cluster: &Cluster, name: &str| {
        let config = cluster.runtime.container_config(name).unwrap();
        let context = config.linux.unwrap().security_context.unwrap();
        context.seccomp.unwrap().profile_type
    };
    let mut cluster = Cluster::start();
    cluster
        .create_pod(
            "confined",
            json!({"containers": [{"name": "a"},
                {"name": "b", "securityContext": {"seccompProfile": {"type": "Unconfined"}}}]}),
        )
        .await;
    cluster.wait_for_phase("confined", "Running").await;
    assert_eq!(
        seccomp(&cluster, "a"),
        i32::from(ProfileType::RuntimeDefault)
    );
    assert_eq!(seccomp(&cluster, "b"), i32::from(ProfileType::Unconfined));

    cluster.stop_agent().await;
    cluster.config.seccomp_default = false;
    cluster.start_agent();
    cluster
        .create_pod("free", json!({"containers": [{"name": "c"}]}))
        .await;
    cluster.wait_for_phase("free", "Running").await;
    assert_eq!(seccomp(&cluster, "c"), i32::from(ProfileType::Unconfined));
}

fn resources_of(pod: &Pod, name: &str) -> Value {
    serde_json::to_value(container(pod, name).and_then(|c| c.resources.clone())).unwrap()
}

fn cgroup_dir(cluster: &Cluster, pod: &Pod) -> PathBuf {
    let slice = super::resources::pod_cgroup_path(pod);
    cluster.config.cgroup_root.join(slice)
}

/// The pod's cgroup directory, from now on with `usage` bytes of memory in use.
fn pod_cgroup_dir(cluster: &Cluster, pod: &Pod, usage: u64) -> PathBuf {
    let dir = cgroup_dir(cluster, pod);
    std::fs::write(dir.join("memory.current"), usage.to_string()).unwrap();
    dir
}

fn sized(name: &str, cpu: (&str, &str), memory: (&str, &str)) -> Value {
    json!({"name": name, "image": "busybox:1", "resources": {
        "requests": {"cpu": cpu.0, "memory": memory.0},
        "limits": {"cpu": cpu.1, "memory": memory.1}}})
}

#[tokio::test(start_paused = true)]
async fn nothing_runs_in_a_pod_whose_limits_are_not_set() {
    let cluster = Cluster::start();
    cluster.systemd.refuse(true);
    let limited = json!({"containers": [sized("a", ("100m", "200m"), ("64Mi", "128Mi"))]});
    let created = cluster.create_pod("web", limited).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(cluster.calls_of("RunPodSandbox").is_empty());
    assert!(cluster.calls_of("CreateContainer").is_empty());
    let events = cluster.events().await;
    assert!(
        events
            .iter()
            .any(|(reason, message)| reason == "FailedCreatePodContainer"
                && message.starts_with("unable to ensure pod container exists: ")),
        "{events:?}"
    );

    cluster.systemd.refuse(false);
    cluster.wait_for("web", "ready", is_ready).await;
    let memory_max = cgroup_dir(&cluster, &created).join("memory.max");
    assert_eq!(std::fs::read_to_string(&memory_max).unwrap(), "134217728");

    // Limits that get lost are set again, and nothing new runs before they are.
    cluster.systemd.refuse(true);
    std::fs::write(&memory_max, "max").unwrap();
    cluster.runtime.clear_calls();
    cluster.runtime.exit_container("a", 1);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(cluster.calls_of("CreateContainer").is_empty());
    cluster.systemd.refuse(false);
    cluster
        .wait_for("web", "restarted", |p| restarts(p, "a") == 1 && is_ready(p))
        .await;
    assert_eq!(std::fs::read_to_string(&memory_max).unwrap(), "134217728");
}

#[tokio::test(start_paused = true)]
async fn a_systemd_that_refuses_or_is_silent_leaves_running_pods_alone() {
    let cluster = Cluster::start();
    let one = |name: &str| json!({"containers": [{"name": name}]});
    let old = cluster.create_pod("old", one("a")).await;
    cluster.wait_for("old", "ready", is_ready).await;
    cluster.runtime.clear_calls();
    cluster.systemd.refuse(true);
    let new = cluster.create_pod("new", one("b")).await;
    let failed = |why: &str| {
        let slice = super::resources::pod_cgroup_path(&new);
        let what = "unable to ensure pod container exists: setting the limits of";
        format!("{what} {}: systemd {why}", slice.display())
    };
    cluster
        .wait_for_event("FailedCreatePodContainer", &failed("refused: "))
        .await;
    cluster.systemd.silence(true);
    cluster
        .wait_for_event("FailedCreatePodContainer", &failed("did not answer"))
        .await;
    tokio::time::sleep(Duration::from_secs(400)).await;
    for method in ["RunPodSandbox", "StopContainer", "StopPodSandbox"] {
        assert_eq!(cluster.calls_of(method), Vec::<String>::new());
    }
    assert!(is_ready(&cluster.pod("old").await.unwrap()));
    assert!(cgroup_dir(&cluster, &old).exists());
    cluster.systemd.silence(false);
    cluster.systemd.refuse(false);
    cluster.wait_for("new", "ready", is_ready).await;
}

#[tokio::test(start_paused = true)]
async fn the_swap_of_a_pod_is_bounded_when_it_asks_as_a_whole() {
    let cluster = Cluster::start();
    let sized = || sized("a", ("100m", "200m"), ("64Mi", "128Mi"));
    let whole = json!({"resources": {"requests": {"memory": "64Mi"}}, "containers": [sized()]});
    let whole = cluster.create_pod("whole", whole).await;
    let parts = cluster
        .create_pod("parts", json!({"containers": [sized()]}))
        .await;
    for (name, pod, swap_max) in [("whole", &whole, "0"), ("parts", &parts, "max")] {
        cluster.wait_for(name, "ready", is_ready).await;
        let file = cgroup_dir(&cluster, pod).join("memory.swap.max");
        assert_eq!(std::fs::read_to_string(file).unwrap(), swap_max);
    }
}

#[tokio::test(start_paused = true)]
async fn a_slice_removed_while_its_sandbox_is_made_gets_its_limits_before_a_container() {
    let cluster = Cluster::start();
    let (root, systemd) = (cluster.config.cgroup_root.clone(), cluster.systemd.clone());
    cluster.runtime.on_sandbox(move |config| {
        let parent = &config.linux.as_ref().unwrap().cgroup_parent;
        let slice = root.join(parent.trim_start_matches('/'));
        std::fs::remove_dir_all(&slice).unwrap();
        std::fs::create_dir_all(&slice).unwrap();
        systemd.refuse(true);
    });
    let limited = json!({"containers": [sized("a", ("100m", "200m"), ("64Mi", "128Mi"))]});
    let created = cluster.create_pod("web", limited).await;
    cluster
        .wait_for_event("FailedCreatePodContainer", "setting the limits of")
        .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(cluster.calls_of("RunPodSandbox").len(), 1);
    assert_eq!(cluster.calls_of("CreateContainer"), Vec::<String>::new());

    cluster.systemd.refuse(false);
    cluster.wait_for("web", "ready", is_ready).await;
    let memory_max = cgroup_dir(&cluster, &created).join("memory.max");
    assert_eq!(std::fs::read_to_string(memory_max).unwrap(), "134217728");
    assert_eq!(cluster.calls_of("RunPodSandbox").len(), 1);
}

/// Waits until the slice is there, or is not.
async fn wait_for_slice(dir: &Path, there: bool) {
    for _ in 0..12_000 {
        if dir.exists() == there {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{} is there: {}", dir.display(), !there);
}

#[tokio::test(start_paused = true)]
async fn a_busy_node_still_clears_away_what_no_pod_claims() {
    let cluster = Cluster::start();
    let busy = json!({"containers": [{"name": "a"}]});
    cluster.create_pod("busy", busy).await;
    cluster.wait_for("busy", "ready", is_ready).await;
    let pods = cluster.config.cgroup_root.join("kubepods.slice");
    let orphan = pods.join("kubepods-podgone_1.slice");
    std::fs::create_dir_all(&orphan).unwrap();
    for turn in 0..60 {
        let labels = json!({"metadata": {"labels": {"turn": turn.to_string()}}});
        cluster.patch_pod("busy", labels).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(!orphan.exists());
}

#[tokio::test(start_paused = true)]
async fn slices_go_with_their_pods() {
    let mut cluster = Cluster::start();
    let one = || json!({"containers": [{"name": "a"}]});
    let removed = cluster.create_pod("removed", one()).await;
    let kept = cluster.create_pod("kept", one()).await;
    for name in ["removed", "kept"] {
        cluster.wait_for(name, "ready", is_ready).await;
    }
    let (removed, kept) = (cgroup_dir(&cluster, &removed), cgroup_dir(&cluster, &kept));
    assert!(removed.exists());
    cluster.delete_pod("removed", Some(0)).await;
    cluster.wait_until_gone("removed").await;
    wait_for_slice(&removed, false).await;

    // What was left while no agent ran goes; the slices of pods do not.
    cluster.stop_agent().await;
    let pods = cluster.config.cgroup_root.join("kubepods.slice");
    let burstable = pods.join("kubepods-burstable.slice");
    let orphans = [
        pods.join("kubepods-podgone_1.slice"),
        burstable.join("kubepods-burstable-podgone_2.slice"),
    ];
    for orphan in &orphans {
        std::fs::create_dir_all(orphan).unwrap();
    }
    cluster.start_agent();
    for orphan in &orphans {
        wait_for_slice(orphan, false).await;
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(kept.exists());
    assert!(burstable.exists());
    let stops = cluster.systemd.calls();
    let stops: Vec<_> = stops.iter().filter(|c| c.starts_with("StopUnit")).collect();
    assert_eq!(stops.len(), 3, "{stops:?}");
}

#[tokio::test(start_paused = true)]
async fn slice_and_volumes_of_a_completed_pod_go_before_the_pod() {
    let cluster = Cluster::start();
    let spec = |medium: &str| {
        let mounts = json!([{"name": "v", "mountPath": "/v"}]);
        json!({"restartPolicy": "Never",
            "containers": [{"name": medium.to_lowercase() + "c", "volumeMounts": mounts}],
            "volumes": [{"name": "v", "emptyDir": {"medium": medium}}]})
    };
    let on_disk = cluster.create_pod("disk", spec("")).await;
    let in_memory = cluster.create_pod("memory", spec("Memory")).await;
    let pods = cluster.config.root_dir.join("pods");
    let volumes = |pod: &Pod| {
        pods.join(pod.metadata.uid.as_deref().unwrap())
            .join("volumes")
    };
    for (name, container) in [("disk", "c"), ("memory", "memoryc")] {
        let pod = cluster.wait_for(name, "ready", is_ready).await;
        assert!(volumes(&pod).exists());
        cluster.runtime.exit_container(container, 0);
        cluster.wait_for_phase(name, "Succeeded").await;
    }
    for pod in [on_disk, in_memory] {
        wait_for_slice(&cgroup_dir(&cluster, &pod), false).await;
        assert!(!volumes(&pod).exists());
    }
    assert!(cluster.pod("memory").await.is_some());
}

#[tokio::test(start_paused = true)]
async fn resources_change_in_place() {
    let cluster = Cluster::start();
    let created = cluster
        .create_pod(
            "web",
            json!({"containers": [sized("a", ("100m", "200m"), ("64Mi", "128Mi"))]}),
        )
        .await;
    let pod = cluster.wait_for("web", "ready", is_ready).await;
    let cgroup = pod_cgroup_dir(&cluster, &created, 1000);
    assert_eq!(
        resources_of(&pod, "a"),
        json!({"requests": {"cpu": "100m", "memory": "64Mi"},
            "limits": {"cpu": "200m", "memory": "128Mi"}})
    );
    let status = serde_json::to_value(pod.status.as_ref().unwrap()).unwrap();
    assert_eq!(
        status["allocatedResources"],
        json!({"cpu": "100m", "memory": "64Mi"})
    );
    assert_eq!(
        status["resources"]["limits"],
        json!({"cpu": "200m", "memory": "128Mi"})
    );
    assert_eq!(
        status["containerStatuses"][0]["allocatedResources"],
        json!({"cpu": "100m", "memory": "64Mi"})
    );

    cluster.runtime.clear_calls();
    cluster
        .patch_pod(
            "web",
            json!({"spec": {"containers": [sized("a", ("200m", "400m"), ("64Mi", "256Mi"))]}}),
        )
        .await;
    let pod = cluster
        .wait_for("web", "resized", |p| {
            p.status.as_ref().unwrap().observed_generation == Some(2)
                && condition(p, "PodResizeInProgress").is_none()
                && resources_of(p, "a")["limits"]["cpu"] == "400m"
        })
        .await;
    assert_eq!(
        resources_of(&pod, "a"),
        json!({"requests": {"cpu": "200m", "memory": "64Mi"},
            "limits": {"cpu": "400m", "memory": "256Mi"}})
    );
    let id = container(&pod, "a").unwrap().container_id.clone().unwrap();
    let id = id.trim_start_matches("fake://");
    // Memory first, with the CPU the container still has; then CPU.
    assert_eq!(
        cluster.calls_of("UpdateContainerResources"),
        [
            format!("UpdateContainerResources {id} shares=102 quota=20000 memory=268435456"),
            format!("UpdateContainerResources {id} shares=204 quota=40000 memory=268435456"),
        ]
    );
    assert!(!cluster.calls_of("UpdatePodSandboxResources").is_empty());
    assert!(cluster.calls_of("CreateContainer").is_empty());
    assert_eq!(restarts(&pod, "a"), 0);
    let read = |file: &str| std::fs::read_to_string(cgroup.join(file)).unwrap();
    assert_eq!(read("memory.max"), "268435456");
    assert_eq!(read("cpu.max"), "40000 100000");
    assert_eq!(read("cpu.weight"), "8");
    cluster.systemd.reload();
    assert_eq!(read("memory.max"), "268435456");
    assert_eq!(read("cpu.max"), "40000 100000");
    assert_eq!(read("cpu.weight"), "8");
    let status = serde_json::to_value(pod.status.as_ref().unwrap()).unwrap();
    assert_eq!(
        status["resources"],
        json!({"requests": {"cpu": "200m", "memory": "64Mi"},
            "limits": {"cpu": "400m", "memory": "256Mi"}})
    );
    assert_eq!(
        status["allocatedResources"],
        json!({"cpu": "200m", "memory": "64Mi"})
    );
    cluster
        .wait_for_event(
            "ResizeStarted",
            r#"Pod resize started: {"containers":[{"name":"a","resources":{"limits":{"cpu":"400m","memory":"256Mi"},"requests":{"cpu":"200m","memory":"64Mi"}}}],"generation":2}"#,
        )
        .await;
    cluster
        .wait_for_event("ResizeCompleted", "Pod resize completed: {")
        .await;

    // A limit below what is in use is not set; the resize waits for the usage to drop.
    std::fs::write(cgroup.join("memory.current"), "209715200").unwrap();
    cluster
        .patch_pod(
            "web",
            json!({"spec": {"containers": [sized("a", ("200m", "400m"), ("64Mi", "128Mi"))]}}),
        )
        .await;
    let message = "cannot decrease memory limits: attempting to set pod memory limit (134217728) below current usage (209715200)";
    let pod = cluster
        .wait_for("web", "resize error", |p| {
            condition(p, "PodResizeInProgress")
                .is_some_and(|c| c.reason.as_deref() == Some("Error"))
        })
        .await;
    let in_progress = condition(&pod, "PodResizeInProgress").unwrap();
    assert_eq!(in_progress.message.as_deref(), Some(message));
    assert_eq!(in_progress.observed_generation, Some(3));
    assert_eq!(resources_of(&pod, "a")["limits"]["memory"], "256Mi");
    assert_eq!(read("memory.max"), "268435456");
    cluster.wait_for_event("ResizeError", message).await;
    std::fs::write(cgroup.join("memory.current"), "1000").unwrap();
    let pod = cluster
        .wait_for("web", "shrunk", |p| {
            condition(p, "PodResizeInProgress").is_none()
                && resources_of(p, "a")["limits"]["memory"] == "128Mi"
        })
        .await;
    assert_eq!(read("memory.max"), "134217728");
    assert_eq!(restarts(&pod, "a"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_resize_the_node_cannot_carry_out_is_infeasible_until_the_pod_changes() {
    let mut cluster = Cluster::start();
    cluster.stop_agent().await;
    cluster.swap_bytes = 1 << 30;
    cluster.start_agent();
    let with = |memory| json!({"containers": [sized("a", ("100m", "200m"), (memory, "128Mi"))]});
    let created = cluster.create_pod("web", with("64Mi")).await;
    cluster.wait_for("web", "ready", is_ready).await;
    pod_cgroup_dir(&cluster, &created, 1000);
    cluster.runtime.clear_calls();
    let counted = || crate::metrics::infeasible_resizes("swap_limitation", true, false).get();
    let before = counted();

    cluster
        .patch_pod("web", json!({"spec": with("96Mi")}))
        .await;
    let pod = cluster
        .wait_for("web", "infeasible", |p| {
            condition(p, "PodResizePending")
                .is_some_and(|c| c.reason.as_deref() == Some("Infeasible"))
        })
        .await;
    let pending = condition(&pod, "PodResizePending").unwrap();
    assert_eq!(
        pending.message.as_deref(),
        Some("In-place resize of containers with swap is not supported.")
    );
    assert_eq!(pending.observed_generation, Some(2));
    assert_eq!(resources_of(&pod, "a")["requests"]["memory"], "64Mi");
    cluster
        .wait_for_event("ResizeInfeasible", "Pod resize Infeasible: {\"containers\"")
        .await;
    assert!(cluster.calls_of("UpdateContainerResources").is_empty());
    // The status written since is no other resize.
    assert_eq!(counted(), before + 1);

    cluster
        .patch_pod("web", json!({"spec": with("64Mi")}))
        .await;
    cluster
        .wait_for("web", "as granted", |p| {
            condition(p, "PodResizePending").is_none()
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn resize_without_room_waits_for_it() {
    let mut cluster = Cluster::start();
    let one = |cpu: &str| json!({"name": "a", "image": "busybox:1", "resources": {"requests": {"cpu": cpu}}});
    let created = cluster
        .create_pod("grower", json!({"containers": [one("1")]}))
        .await;
    cluster
        .create_pod("other", json!({"containers": [one("2")]}))
        .await;
    cluster.wait_for("grower", "ready", is_ready).await;
    cluster.wait_for("other", "ready", is_ready).await;
    pod_cgroup_dir(&cluster, &created, 1000);
    cluster.runtime.clear_calls();

    cluster
        .patch_pod("grower", json!({"spec": {"containers": [one("3")]}}))
        .await;
    let message =
        "Node didn't have enough resource: cpu, requested: 3000, used: 2000, capacity: 4000";
    let pending = |p: &Pod| {
        condition(p, "PodResizePending").is_some_and(|c| {
            c.reason.as_deref() == Some("Deferred") && c.observed_generation == Some(2)
        })
    };
    let pod = cluster.wait_for("grower", "deferred", pending).await;
    assert_eq!(
        condition(&pod, "PodResizePending")
            .unwrap()
            .message
            .as_deref(),
        Some(message)
    );
    assert!(condition(&pod, "PodResizeInProgress").is_none());
    assert_eq!(resources_of(&pod, "a"), json!({"requests": {"cpu": "1"}}));
    cluster
        .wait_for_event("ResizeDeferred", "Pod resize OutOfcpu: {\"containers\"")
        .await;
    assert!(cluster.has_event("ResizeDeferred", message).await);

    // The grant, not the request, is what a restarted agent runs the pod with.
    cluster.stop_agent().await;
    cluster.start_agent();
    tokio::time::sleep(Duration::from_secs(30)).await;
    let pod = cluster.wait_for("grower", "still deferred", pending).await;
    assert_eq!(restarts(&pod, "a"), 0);
    assert!(cluster.calls_of("UpdateContainerResources").is_empty());
    assert!(cluster.calls_of("CreateContainer").is_empty());

    // The scheduler says there is room, but there is none: it is to look again.
    let mut conditions = json!(pod.status.unwrap().conditions);
    conditions.as_array_mut().unwrap().push(json!({
        "type": "SchedulerEvaluationCompleted", "status": "True",
        "reason": "DeferredPodResize", "observedGeneration": 2,
    }));
    cluster
        .patch_pod("grower", json!({"status": {"conditions": conditions}}))
        .await;
    cluster
        .wait_for("grower", "still deferred, to be evaluated again", |p| {
            pending(p) && condition(p, "SchedulerEvaluationCompleted").is_none()
        })
        .await;

    cluster.delete_pod("other", Some(0)).await;
    let pod = cluster
        .wait_for("grower", "grown", |p| {
            condition(p, "PodResizePending").is_none()
                && condition(p, "PodResizeInProgress").is_none()
                && resources_of(p, "a")["requests"]["cpu"] == "3"
        })
        .await;
    assert_eq!(restarts(&pod, "a"), 0);
    let updates = cluster.calls_of("UpdateContainerResources");
    assert_eq!(updates.len(), 1);
    assert!(updates[0].ends_with("shares=3072 quota=0 memory=0"));
}

#[tokio::test(start_paused = true)]
async fn resize_policy_restarts_the_container() {
    let cluster = Cluster::start();
    let with_policy = |cpu: &str, memory: &str| {
        let mut a = sized("a", (cpu, cpu), (memory, memory));
        a["resizePolicy"] =
            json!([{"resourceName": "memory", "restartPolicy": "RestartContainer"}]);
        json!({"spec": {"containers": [a, {"name": "b", "image": "busybox:1"}]}})
    };
    let created = cluster
        .create_pod("policy", with_policy("100m", "64Mi")["spec"].clone())
        .await;
    cluster.wait_for("policy", "ready", is_ready).await;
    pod_cgroup_dir(&cluster, &created, 1000);
    cluster.runtime.clear_calls();

    cluster
        .patch_pod("policy", with_policy("100m", "128Mi"))
        .await;
    let pod = cluster
        .wait_for("policy", "restarted with more memory", |p| {
            restarts(p, "a") == 1 && is_ready(p) && condition(p, "PodResizeInProgress").is_none()
        })
        .await;
    assert_eq!(restarts(&pod, "b"), 0);
    assert_eq!(resources_of(&pod, "a")["limits"]["memory"], "128Mi");
    assert!(cluster.calls_of("UpdateContainerResources").is_empty());
    assert!(
        cluster
            .has_event("Killing", "Container a resize requires restart")
            .await
    );
    let config = cluster.runtime.container_config("a").unwrap();
    let limits = config.linux.unwrap().resources.unwrap();
    assert_eq!(limits.memory_limit_in_bytes, 128 << 20);

    cluster
        .patch_pod("policy", with_policy("200m", "128Mi"))
        .await;
    let pod = cluster
        .wait_for("policy", "more cpu without a restart", |p| {
            resources_of(p, "a")["limits"]["cpu"] == "200m"
                && condition(p, "PodResizeInProgress").is_none()
        })
        .await;
    assert_eq!(restarts(&pod, "a"), 1);
    assert_eq!(cluster.calls_of("UpdateContainerResources").len(), 1);
}

#[tokio::test(start_paused = true)]
async fn containers_are_stopped_with_the_signal_they_ask_for() {
    let cluster = Cluster::start();
    cluster
        .create_pod(
            "signalled",
            json!({"os": {"name": "linux"}, "containers": [
                {"name": "a", "lifecycle": {"stopSignal": "SIGRTMIN+3"}},
                {"name": "b"}]}),
        )
        .await;
    let pod = cluster.wait_for("signalled", "ready", is_ready).await;
    let told = |name| container(&pod, name).unwrap().stop_signal.clone();
    assert_eq!(told("a").as_deref(), Some("SIGRTMIN+3"));
    assert_eq!(told("b"), None);
    let asked = |name| cluster.runtime.container_config(name).unwrap().stop_signal;
    assert_eq!(asked("a"), i32::from(v1::Signal::Sigrtminplus3));
    assert_eq!(asked("b"), i32::from(v1::Signal::RuntimeDefault));
}

#[tokio::test(start_paused = true)]
async fn a_pod_with_strict_groups_needs_a_runtime_that_supports_them() {
    let cluster = Cluster::start();
    let spec = json!({"securityContext": {"supplementalGroupsPolicy": "Strict"},
        "containers": [{"name": "a"}]});
    cluster.create_pod("early", spec.clone()).await;
    let pod = cluster.wait_for_phase("early", "Failed").await;
    let status = pod.status.unwrap();
    let reason = "SupplementalGroupsPolicyNotSupported";
    assert_eq!(status.reason.as_deref(), Some(reason));
    assert!(cluster.calls_of("RunPodSandbox").is_empty());

    cluster.runtime.set_runtime_features(v1::RuntimeFeatures {
        supplemental_groups_policy: true,
        ..Default::default()
    });
    cluster.create_pod("late", spec).await;
    cluster.wait_for("late", "ready", is_ready).await;
}

#[tokio::test(start_paused = true)]
async fn a_pod_with_an_apparmor_profile_needs_a_host_that_enforces_it() {
    let mut cluster = Cluster::start();
    cluster.stop_agent().await;
    cluster.apparmor = false;
    cluster.start_agent();
    let spec = json!({"containers": [{"name": "a", "securityContext": {
        "appArmorProfile": {"type": "RuntimeDefault"}}}]});
    cluster.create_pod("confined", spec).await;
    let pod = cluster.wait_for_phase("confined", "Failed").await;
    let status = pod.status.unwrap();
    assert_eq!(status.reason.as_deref(), Some("AppArmor"));
    let message = "Cannot enforce AppArmor: AppArmor is not enabled on the host";
    assert!(status.message.unwrap().ends_with(message));
    assert!(cluster.calls_of("RunPodSandbox").is_empty());
}

#[tokio::test(start_paused = true)]
async fn image_volumes_are_pulled_and_mounted_by_the_runtime() {
    let cluster = Cluster::start();
    cluster.runtime.add_registry_image("data:1", None, "");
    cluster
        .create_pod(
            "vol",
            json!({"containers": [
                    {"name": "a", "volumeMounts": [
                        {"name": "data", "mountPath": "/data", "subPath": "dir"},
                        {"name": "local", "mountPath": "/local"}]},
                    {"name": "b", "volumeMounts": [{"name": "absent", "mountPath": "/absent"}]},
                    {"name": "c"}],
                "volumes": [
                    {"name": "data", "image": {"reference": "data:1"}},
                    {"name": "local", "image": {"reference": "busybox:2", "pullPolicy": "Never"}},
                    {"name": "absent", "image": {"reference": "nowhere:1"}},
                    {"name": "unused", "image": {"reference": "nowhere:2"}}]}),
        )
        .await;
    let pod = cluster
        .wait_for("vol", "a and c running, b waiting for its image", |p| {
            let running = |name| {
                container(p, name)
                    .and_then(|c| c.state.as_ref())
                    .is_some_and(|s| s.running.is_some())
            };
            running("a") && running("c") && waiting_reason(p, "b").is_some()
        })
        .await;
    assert!(matches!(
        waiting_reason(&pod, "b"),
        Some("ErrImagePull" | "ImagePullBackOff")
    ));
    let mounts = cluster.runtime.container_config("a").unwrap().mounts;
    let mount = |path: &str| {
        mounts
            .iter()
            .find(|m| m.container_path == path)
            .unwrap()
            .clone()
    };
    let data = mount("/data");
    let image = data.image.unwrap();
    assert_eq!(image.user_specified_image, "data:1");
    assert!(!image.image.is_empty());
    assert_eq!(data.image_sub_path, "dir");
    assert!(data.readonly && data.host_path.is_empty());
    let local = mount("/local");
    assert_eq!(local.image.unwrap().user_specified_image, "busybox:2");
    assert_eq!(local.image_sub_path, "");
    assert_eq!(cluster.calls_of("PullImage data:1").len(), 1);
    assert!(cluster.calls_of("PullImage nowhere:2").is_empty());
    assert!(
        cluster
            .has_event("Failed", "Failed to pull image \"nowhere:1\"")
            .await
    );
}

#[tokio::test(start_paused = true)]
async fn containers_are_in_the_groups_of_their_volumes() {
    let cluster = Cluster::start();
    let claim = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "data", "namespace": "default"},
        "spec": {"volumeName": "data"}, "status": {"phase": "Bound"}});
    let claim = cluster
        .create(crate::api::PERSISTENT_VOLUME_CLAIMS, claim)
        .await;
    let volume = json!({"apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": "data", "annotations": {"pv.beta.kubernetes.io/gid": "777"}},
        "spec": {"hostPath": {"path": std::env::temp_dir()},
            "claimRef": {"namespace": "default", "name": "data",
                "uid": claim.meta.uid.to_string()}}});
    cluster
        .api
        .create(
            &ResourceScope::all(crate::api::PERSISTENT_VOLUMES),
            Bytes::from(volume.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    cluster
        .create_pod(
            "member",
            json!({"securityContext": {"fsGroup": 7, "supplementalGroups": [8]},
                "containers": [{"name": "a",
                    "volumeMounts": [{"name": "data", "mountPath": "/data"}]}],
                "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "data"}}]}),
        )
        .await;
    cluster.wait_for("member", "ready", is_ready).await;
    let container = cluster.runtime.container_config("a").unwrap();
    let context = container.linux.unwrap().security_context.unwrap();
    assert_eq!(context.supplemental_groups, [7, 8, 777]);
    let sandbox = cluster.runtime.sandbox_configs().remove(0);
    let context = sandbox.linux.unwrap().security_context.unwrap();
    assert_eq!(context.supplemental_groups, [7, 8, 777]);
}

#[tokio::test(start_paused = true)]
async fn mounts_are_read_only_recursively_where_the_runtime_can() {
    let cluster = Cluster::start();
    let spec = |name: &str, mode: &str| {
        json!({"containers": [{"name": name, "volumeMounts": [
                {"name": "data", "mountPath": "/data", "readOnly": true,
                 "recursiveReadOnly": mode}]}],
            "volumes": [{"name": "data", "emptyDir": {}}]})
    };
    let recursive = |name: &str| {
        let mounts = cluster.runtime.container_config(name).unwrap().mounts;
        let data = mounts.iter().find(|m| m.container_path == "/data").unwrap();
        assert!(data.readonly);
        data.recursive_read_only
    };
    cluster
        .create_pod("unable", spec("unable", "IfPossible"))
        .await;
    cluster.wait_for("unable", "ready", is_ready).await;
    assert!(!recursive("unable"));
    cluster
        .create_pod("refused", spec("refused", "Enabled"))
        .await;
    cluster
        .wait_for("refused", "waiting", |p| {
            waiting_reason(p, "refused") == Some("CreateContainerConfigError")
        })
        .await;

    cluster
        .runtime
        .set_runtime_handlers(vec![v1::RuntimeHandler {
            name: String::new(),
            features: Some(v1::RuntimeHandlerFeatures {
                recursive_read_only_mounts: true,
                ..Default::default()
            }),
        }]);
    cluster.create_pod("able", spec("able", "IfPossible")).await;
    let able = cluster.wait_for("able", "ready", is_ready).await;
    assert!(recursive("able"));
    let mounts = container(&able, "able").unwrap().volume_mounts.clone();
    let told = serde_json::to_value(mounts).unwrap();
    assert_eq!(
        told,
        json!([{"name": "data", "mountPath": "/data", "readOnly": true,
            "recursiveReadOnly": "Enabled"}])
    );
}

#[tokio::test(start_paused = true)]
async fn one_exit_can_restart_all_containers() {
    let cluster = Cluster::start();
    cluster.runtime.plan_exits("init", &[0, 0]);
    cluster
        .create_pod(
            "again",
            json!({"restartPolicy": "Never",
                "initContainers": [
                    {"name": "init"},
                    {"name": "sidecar", "restartPolicy": "Always"}],
                "containers": [
                    {"name": "source", "restartPolicy": "Never", "restartPolicyRules": [
                        {"action": "RestartAllContainers",
                            "exitCodes": {"operator": "In", "values": [42]}}]},
                    {"name": "regular"}]}),
        )
        .await;
    let pod = cluster.wait_for("again", "ready", is_ready).await;
    let restarting = condition(&pod, "AllContainersRestarting").unwrap();
    assert_eq!(restarting.status, "False");
    let first_sidecar = container(&pod, "sidecar").unwrap().container_id.clone();
    // What a real runtime leaves behind of each container, and the agent counts by.
    let all = ["init", "sidecar", "source", "regular"];
    let logs = super::generate::pod_log_dir(&cluster.config.pod_logs_dir, &pod);
    for name in all {
        std::fs::create_dir_all(logs.join(name)).unwrap();
        std::fs::write(logs.join(name).join("0.log"), "").unwrap();
    }

    cluster.runtime.exit_container("source", 42);
    let pod = cluster
        .wait_for("again", "all containers running again", |p| {
            is_ready(p) && all.iter().all(|name| restarts(p, name) == 1)
        })
        .await;
    assert_ne!(
        container(&pod, "sidecar").unwrap().container_id,
        first_sidecar
    );
    assert_eq!(
        condition(&pod, "AllContainersRestarting").unwrap().status,
        "False"
    );
    // One sandbox throughout; every container was created twice.
    assert_eq!(cluster.calls_of("RunPodSandbox").len(), 1);
    assert_eq!(cluster.calls_of("CreateContainer").len(), 8);
    assert!(cluster.calls_of("RemoveContainer").len() >= 4);

    // An exit the rule does not cover ends the container, and with it nothing else.
    cluster.runtime.exit_container("source", 1);
    let pod = cluster
        .wait_for("again", "source failed", |p| {
            exit_code(p, "source") == Some(1)
        })
        .await;
    assert_eq!(restarts(&pod, "regular"), 1);
    assert_eq!(cluster.calls_of("CreateContainer").len(), 8);
}

#[tokio::test(start_paused = true)]
async fn pod_ordered_to_terminate_fails_with_the_reason_given() {
    let cluster = Cluster::start();
    let created = cluster
        .create_pod(
            "hog",
            json!({"terminationGracePeriodSeconds": 30, "containers": [{"name": "a"}]}),
        )
        .await;
    let uid = created.metadata.uid.clone().unwrap();
    cluster.runtime.ignore_sigterm("a");
    cluster.wait_for("hog", "ready", is_ready).await;
    assert_eq!(cluster.pods.active().len(), 1);
    cluster.runtime.clear_calls();

    let message = "The node was low on resource: memory. ";
    assert!(cluster.pods.terminate(
        &uid,
        Termination {
            reason: "Evicted".to_owned(),
            message: message.to_owned(),
            grace_seconds: 1,
            disruption: Some(message.to_owned()),
        },
    ));
    assert!(cluster.pods.active().is_empty());
    let failed = cluster
        .wait_for("hog", "failed", |p| phase(p) == "Failed")
        .await;
    let status = failed.status.unwrap();
    assert_eq!(status.reason.as_deref(), Some("Evicted"));
    assert_eq!(status.message.as_deref(), Some(message));
    let disruption = status
        .conditions
        .iter()
        .flatten()
        .find(|c| c.type_ == "DisruptionTarget")
        .expect("disruption condition");
    assert_eq!(disruption.status, "True");
    assert_eq!(disruption.reason.as_deref(), Some("TerminationByKubelet"));
    assert_eq!(disruption.message.as_deref(), Some(message));
    assert!(disruption.last_transition_time.is_some());
    // The eviction's grace replaces the pod's thirty seconds; two is the least there is.
    let stops: Vec<String> = cluster
        .runtime
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("StopContainer"))
        .collect();
    assert_eq!(stops.len(), 1);
    assert!(stops[0].ends_with(" 2"), "{stops:?}");
    // The pod object stays for whoever owns it to see why it failed.
    assert!(cluster.pod("hog").await.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_is_stopping_can_be_given_less_time() {
    let cluster = Cluster::start();
    let order = |grace_seconds: i64| Termination {
        reason: "Evicted".to_owned(),
        message: "low".to_owned(),
        grace_seconds,
        disruption: None,
    };
    let stops = || -> Vec<String> {
        let calls = cluster.calls_of("StopContainer");
        let graces = calls.iter().map(|c| c.rsplit(' ').next().unwrap());
        graces.map(str::to_owned).collect()
    };
    let spec =
        |name: &str| json!({"terminationGracePeriodSeconds": 300, "containers": [{"name": name}]});
    for name in ["deleted", "evicted"] {
        cluster.create_pod(name, spec(name)).await;
        cluster.runtime.ignore_sigterm(name);
        cluster.wait_for(name, "ready", is_ready).await;
    }
    let uid_of = async |name: &str| cluster.pod(name).await.unwrap().metadata.uid.unwrap();
    let (deleted, evicted) = (uid_of("deleted").await, uid_of("evicted").await);

    let began = tokio::time::Instant::now();
    cluster.delete_pod("deleted", None).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(stops(), ["300"]);
    assert!(cluster.pods.terminate(&deleted, order(3)));
    cluster.wait_until_gone("deleted").await;
    assert_eq!(stops(), ["300", "3"]);
    assert!(began.elapsed() < Duration::from_secs(60));

    // An order that leaves the time the pod has already does not start over, and one with
    // less than the deletion gives is not undone by it.
    cluster.runtime.clear_calls();
    assert!(cluster.pods.terminate(&evicted, order(200)));
    tokio::time::sleep(Duration::from_secs(5)).await;
    cluster.delete_pod("evicted", Some(250)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(stops(), ["200"]);
    assert!(!cluster.pods.terminate(&evicted, order(200)));
    assert!(cluster.pods.terminate(&evicted, order(4)));
    cluster.wait_until_gone("evicted").await;
    assert_eq!(stops(), ["200", "4"]);
}

#[tokio::test(start_paused = true)]
async fn a_sandbox_that_is_finished_after_the_pod_ended_is_stopped() {
    let cluster = Cluster::start();
    cluster.runtime.plan_exits("a", &[0]);
    let spec = json!({"restartPolicy": "Never", "containers": [{"name": "a"}]});
    cluster.create_pod("job", spec).await;
    cluster.wait_for_phase("job", "Succeeded").await;
    let are_stopped = || {
        let not_ready = i32::from(v1::PodSandboxState::SandboxNotready);
        let sandboxes = cluster.runtime.sandbox_statuses();
        sandboxes.iter().all(|sandbox| sandbox.state == not_ready)
    };
    cluster.wait_until("sandbox stopped", are_stopped).await;

    let config = cluster.runtime.sandbox_configs().remove(0);
    cluster
        .runtime
        .run_pod_sandbox(config, String::new())
        .await
        .unwrap();
    assert!(!are_stopped());
    cluster
        .wait_until("late sandbox stopped", are_stopped)
        .await;
    let pod = cluster.pod("job").await.unwrap();
    assert_eq!(phase(&pod), "Succeeded");
}

#[tokio::test(start_paused = true)]
async fn a_pod_stops_also_while_its_sync_waits_for_the_api() {
    let cluster = Cluster::start();
    let settings = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "settings", "namespace": "default"}});
    cluster.create(CONFIGMAPS, settings).await;
    let mounts = json!([{"name": "settings", "mountPath": "/settings"}]);
    let spec = json!({"terminationGracePeriodSeconds": 2,
        "containers": [{"name": "a", "volumeMounts": mounts}],
        "volumes": [{"name": "settings", "configMap": {"name": "settings"}}]});
    let created = cluster.create_pod("running", spec.clone()).await;
    cluster.wait_for("running", "ready", is_ready).await;

    let withhold = &cluster.api.withhold_config_maps;
    withhold.store(true, Ordering::Relaxed);
    cluster.create_pod("starting", spec).await;
    // The running pod is looked at again meanwhile.
    tokio::time::sleep(Duration::from_secs(90)).await;
    let asked = cluster.api.withheld_reads.load(Ordering::Relaxed);
    assert!(asked >= 2, "both pods wait for the ConfigMap: {asked}");
    let began = tokio::time::Instant::now();
    let order = Termination {
        reason: "Evicted".to_owned(),
        message: "low".to_owned(),
        grace_seconds: 1,
        disruption: None,
    };
    let uid = created.metadata.uid.unwrap();
    assert!(cluster.pods.terminate(&uid, order));
    cluster.wait_for_phase("running", "Failed").await;
    cluster.delete_pod("starting", None).await;
    cluster.wait_until_gone("starting").await;
    assert!(began.elapsed() < Duration::from_secs(20));
}

/// A pod named `p` that uses these claims, which are allocated to it. No agent has seen it.
async fn pod_with_claims(cluster: &mut Cluster, claims: impl Iterator<Item = String> + Clone) {
    cluster.stop_agent().await;
    let entries: Vec<Value> = claims
        .clone()
        .enumerate()
        .map(|(index, claim)| json!({"name": format!("c{index}"), "resourceClaimName": claim}))
        .collect();
    let spec = json!({"containers": [{"name": "c"}], "resourceClaims": entries,
        "terminationGracePeriodSeconds": 1});
    let pod = cluster.create_pod("p", spec).await;
    let names: std::collections::BTreeSet<String> = claims.collect();
    for name in names {
        let claim = json!({"apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": name, "namespace": "default"}, "spec": {},
            "status": {"allocation": {"devices": {}},
                "reservedFor": [{"resource": "pods", "name": "p", "uid": pod.metadata.uid}]}});
        cluster.create(RESOURCE_CLAIMS, claim).await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_claim_named_many_times_is_read_once() {
    let mut cluster = Cluster::start();
    let claims = std::iter::repeat_n("claim".to_owned(), 200);
    pod_with_claims(&mut cluster, claims).await;
    cluster.start_agent();
    cluster.wait_for_phase("p", "Running").await;
    assert_eq!(cluster.api.claim_reads.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn the_preparation_of_claims_ends_when_the_pod_is_deleted() {
    let mut cluster = Cluster::start();
    let claims = (0..200).map(|index| format!("claim-{index}"));
    pod_with_claims(&mut cluster, claims).await;
    let pod = ResourceScope::namespaced(PODS, "default").object("p");
    *cluster.api.delete_at_claim_read.lock().unwrap() = Some(pod);
    cluster.start_agent();
    cluster.wait_until_gone("p").await;
    let reads = cluster.api.claim_reads.load(Ordering::Relaxed);
    assert!((1..100).contains(&reads), "{reads} claims were read");
}

#[tokio::test(start_paused = true)]
async fn a_pod_the_runtime_does_not_stop_in_time_is_told_once() {
    let cluster = Cluster::start();
    let containers = json!({"containers": [{"name": "a"}]});
    let created = cluster.create_pod("hog", containers).await;
    cluster.wait_for("hog", "ready", is_ready).await;
    for _ in 0..4 {
        for call in ["StopContainer", "StopPodSandbox"] {
            let error = RuntimeError::new(ErrorKind::Other, "stuck");
            cluster.runtime.fail_next(call, error);
        }
    }
    let began = cluster.clock.unix_seconds();
    assert!(cluster.pods.terminate(
        &created.metadata.uid.unwrap(),
        Termination {
            reason: "Evicted".to_owned(),
            message: "low".to_owned(),
            grace_seconds: 10,
            disruption: None,
        },
    ));
    let told = "Container runtime did not kill the pod within specified grace period.";
    cluster.wait_for_event("ExceededGracePeriod", told).await;
    assert!(cluster.clock.unix_seconds() - began >= 15);
    cluster.wait_for_phase("hog", "Failed").await;
    cluster
        .wait_for("hog", "stopped", |p| exit_code(p, "a").is_some())
        .await;
    let events = cluster.events().await;
    let told = events.iter().filter(|(r, _)| r == "ExceededGracePeriod");
    assert_eq!(told.count(), 1);
}

#[tokio::test(start_paused = true)]
async fn pods_are_turned_away_while_the_node_is_under_pressure() {
    use crate::eviction::Pressure;

    let cluster = Cluster::start();
    cluster.alerts.set_pressures(&[Pressure::Memory]);
    cluster
        .create_pod("free-rider", json!({"containers": [{"name": "a"}]}))
        .await;
    cluster
        .create_pod(
            "paying",
            json!({"containers": [{"name": "a",
                "resources": {"requests": {"memory": "10Mi"}}}]}),
        )
        .await;
    let rejected = cluster
        .wait_for("free-rider", "failed", |p| phase(p) == "Failed")
        .await;
    let status = rejected.status.unwrap();
    assert_eq!(status.reason.as_deref(), Some("Evicted"));
    assert_eq!(
        status.message.as_deref(),
        Some("Pod was rejected: The node had condition: [MemoryPressure]. ")
    );
    cluster.wait_for("paying", "ready", is_ready).await;

    cluster
        .alerts
        .set_pressures(&[Pressure::Memory, Pressure::Disk]);
    cluster
        .create_pod(
            "late",
            json!({"containers": [{"name": "a",
                "resources": {"requests": {"memory": "10Mi"}}}]}),
        )
        .await;
    let rejected = cluster
        .wait_for("late", "failed", |p| phase(p) == "Failed")
        .await;
    assert_eq!(
        rejected.status.unwrap().message.as_deref(),
        Some("Pod was rejected: The node had condition: [MemoryPressure DiskPressure]. ")
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_stops_critical_pods_last_and_turns_new_ones_away() {
    let cluster = Cluster::start();
    for (name, priority) in [("app", 0), ("dns", 2_000_001_000_i64)] {
        cluster
            .create_pod(
                name,
                json!({"priority": priority, "terminationGracePeriodSeconds": 60,
                    "containers": [{"name": name}]}),
            )
            .await;
        cluster.runtime.ignore_sigterm(name);
        cluster.wait_for(name, "ready", is_ready).await;
    }
    cluster
        .create_pod(
            "quick",
            json!({"terminationGracePeriodSeconds": 5, "containers": [{"name": "quick"}]}),
        )
        .await;
    cluster.runtime.ignore_sigterm("quick");
    cluster.wait_for("quick", "ready", is_ready).await;
    cluster.runtime.clear_calls();

    let shutdown = crate::shutdown::NodeShutdown::new(
        cluster.pods.clone(),
        cluster.alerts.clone(),
        &cluster.config,
    );
    let started = tokio::time::Instant::now();
    shutdown.terminate_pods().await;
    assert!(started.elapsed() <= Duration::from_secs(31));
    // Every pod is reported before the machine goes.
    for name in ["app", "quick", "dns"] {
        assert_eq!(phase(&cluster.pod(name).await.unwrap()), "Failed", "{name}");
    }

    // Twenty of the thirty seconds belong to the pods that are not critical.
    let stops: Vec<String> = cluster
        .runtime
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("StopContainer"))
        .map(|c| c.rsplit(' ').next().unwrap().to_owned())
        .collect();
    assert_eq!(stops.len(), 3);
    let mut first = stops[..2].to_vec();
    first.sort();
    assert_eq!(first, ["20", "5"]);
    assert_eq!(stops[2], "10");

    for name in ["app", "quick", "dns"] {
        let failed = cluster
            .wait_for(name, "failed", |p| phase(p) == "Failed")
            .await;
        let status = failed.status.unwrap();
        assert_eq!(status.reason.as_deref(), Some("Terminated"));
        assert_eq!(
            status.message.as_deref(),
            Some("Pod was terminated in response to imminent node shutdown.")
        );
        assert!(
            status
                .conditions
                .iter()
                .flatten()
                .any(|c| c.type_ == "DisruptionTarget"
                    && c.reason.as_deref() == Some("TerminationByKubelet"))
        );
    }

    cluster
        .create_pod("late", json!({"containers": [{"name": "a"}]}))
        .await;
    let rejected = cluster
        .wait_for("late", "failed", |p| phase(p) == "Failed")
        .await;
    assert_eq!(
        rejected.status.unwrap().reason.as_deref(),
        Some("NodeShutdown")
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_tells_the_api_until_it_listens_and_the_time_is_up() {
    for (lost, seconds) in [(0, 0..=1), (2, 3..=5), (u32::MAX, 35..=36)] {
        let cluster = Cluster::start();
        for (name, priority) in [("app", 0), ("dns", 2_000_001_000_i64)] {
            let spec = json!({"priority": priority, "containers": [{"name": name}]});
            cluster.create_pod(name, spec).await;
            cluster.wait_for(name, "ready", is_ready).await;
        }
        cluster.runtime.clear_calls();
        cluster.api.lost_statuses.store(lost, Ordering::Relaxed);
        let shutdown = crate::shutdown::NodeShutdown::new(
            cluster.pods.clone(),
            cluster.alerts.clone(),
            &cluster.config,
        );
        let began = tokio::time::Instant::now();
        let ((), stopped) = tokio::join!(shutdown.terminate_pods(), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            cluster.calls_of("StopContainer").len()
        });
        // The critical pod waits for the end of the other, not for the API.
        assert_eq!(stopped, 2, "{lost}");
        let took = began.elapsed().as_secs();
        assert!(seconds.contains(&took), "{lost}: {took} s");
        for name in ["app", "dns"] {
            let told = phase(&cluster.pod(name).await.unwrap()) == "Failed";
            assert_eq!(told, lost != u32::MAX, "{lost}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_waits_for_the_networks_of_pods_last_and_no_longer_than_it_may() {
    let cluster = Cluster::start();
    let names: Vec<String> = (0..20).map(|n| format!("app-{n}")).collect();
    for name in names.iter().map(String::as_str).chain(["dns"]) {
        let priority = if name == "dns" { 2_000_001_000_i64 } else { 0 };
        let spec = json!({"priority": priority, "containers": [{"name": name}]});
        cluster.create_pod(name, spec).await;
        cluster.wait_for(name, "ready", is_ready).await;
    }
    cluster.runtime.clear_calls();
    // Four at a time, the 21 networks take 60 s.
    cluster.runtime.stop_sandboxes_in(Duration::from_secs(10));
    let shutdown = crate::shutdown::NodeShutdown::new(
        cluster.pods.clone(),
        cluster.alerts.clone(),
        &cluster.config,
    );
    let began = tokio::time::Instant::now();
    tokio::join!(shutdown.terminate_pods(), async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(cluster.calls_of("StopContainer").len(), 21);
        assert_eq!(cluster.calls_of("StopPodSandbox").len(), CLEARED_AT_ONCE);
        for name in names.iter().map(String::as_str).chain(["dns"]) {
            assert_eq!(phase(&cluster.pod(name).await.unwrap()), "Failed", "{name}");
        }
    });
    assert!((35..=36).contains(&began.elapsed().as_secs()));
    assert!(cluster.calls_of("StopPodSandbox").len() < 21);
}

#[tokio::test(start_paused = true)]
async fn no_pod_is_reported_at_a_shutdown_while_a_container_or_a_volume_is_in_use() {
    let cluster = Cluster::start();
    let mut records = Vec::new();
    for n in 0..12 {
        let name = format!("app-{n}");
        let spec = json!({"containers": [{"name": name}]});
        let pod = cluster.create_pod(&name, spec).await;
        cluster.wait_for(&name, "ready", is_ready).await;
        let uid = pod.metadata.uid.unwrap();
        let pod_dir = cluster.config.root_dir.join("pods").join(&uid);
        records.push((name, uid, pod_dir.join("volumes/kubernetes.io~csi/v")));
    }
    // What the agent cannot read keeps it from giving the volume back.
    for (_, _, volume) in &records {
        std::fs::create_dir_all(volume).unwrap();
        std::fs::write(volume.join("vol_data.json"), "{").unwrap();
    }
    for _ in 0..18 {
        let error = RuntimeError::new(ErrorKind::Other, "stuck");
        cluster.runtime.fail_next("StopContainer", error);
    }
    cluster.runtime.clear_calls();
    cluster.runtime.stop_sandboxes_in(Duration::from_secs(10));
    let shutdown = crate::shutdown::NodeShutdown::new(
        cluster.pods.clone(),
        cluster.alerts.clone(),
        &cluster.config,
    );
    tokio::join!(shutdown.terminate_pods(), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        for (name, _, _) in &records {
            assert_eq!(phase(&cluster.pod(name).await.unwrap()), "Running");
        }
        // The runtime obeys after two seconds; the volumes stay in use.
        tokio::time::sleep(Duration::from_secs(5)).await;
        for (name, uid, volume) in &records {
            let exited = i32::from(v1::ContainerState::ContainerExited);
            let containers = cluster.runtime.containers_named(name);
            assert!(containers.iter().all(|c| c.state == exited), "{name}");
            assert_eq!(phase(&cluster.pod(name).await.unwrap()), "Running");
            assert!(cluster.pods.stopping(uid).is_some());
            std::fs::remove_file(volume.join("vol_data.json")).unwrap();
        }
        assert!(cluster.calls_of("StopPodSandbox").is_empty());
        // None waits for the network of another.
        tokio::time::sleep(Duration::from_secs(2)).await;
        for (name, uid, _) in &records {
            assert_eq!(phase(&cluster.pod(name).await.unwrap()), "Failed");
            assert!(cluster.pods.stopping(uid).is_none());
        }
        assert_eq!(cluster.calls_of("StopPodSandbox").len(), CLEARED_AT_ONCE);
    });
}

#[tokio::test(start_paused = true)]
async fn the_next_start_clears_up_what_a_shutdown_had_no_time_for() {
    for booted in [false, true] {
        let mut cluster = Cluster::start();
        cluster.isolate_default().await;
        let network = cluster.start_isolating_agent().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut before = Vec::new();
        for n in 0..6 {
            let name = format!("app-{n}");
            let spec = json!({"containers": [{"name": name}]});
            cluster.create_pod(&name, spec).await;
            let pod = cluster.wait_for(&name, "ready", is_ready).await;
            assert!(network.is_under_policies(&address(&pod)).await);
            before.push((name, pod));
        }
        cluster.runtime.clear_calls();
        cluster.runtime.stop_sandboxes_in(Duration::from_secs(60));
        crate::shutdown::NodeShutdown::new(
            cluster.pods.clone(),
            cluster.alerts.clone(),
            &cluster.config,
        )
        .terminate_pods()
        .await;
        assert_eq!(cluster.calls_of("StopPodSandbox").len(), CLEARED_AT_ONCE);
        cluster.stop_agent().await;
        let sandboxes = cluster.runtime.sandbox_statuses();
        assert_eq!(sandboxes.len(), before.len());
        for sandbox in &sandboxes {
            assert!(!sandbox.network.as_ref().unwrap().ip.is_empty());
            if booted {
                cluster.runtime.lose_sandbox(&sandbox.id);
            }
        }

        cluster.runtime.stop_sandboxes_in(Duration::ZERO);
        cluster.runtime.clear_calls();
        cluster.alerts = Arc::default();
        cluster.pods = Arc::default();
        let network = cluster.start_isolating_agent().await;
        tokio::time::sleep(Duration::from_secs(180)).await;
        for sandbox in &sandboxes {
            let stopped = format!("StopPodSandbox {}", sandbox.id);
            assert!(cluster.calls_of("StopPodSandbox").contains(&stopped));
        }
        for (name, pod) in &before {
            assert!(!network.is_under_policies(&address(pod)).await, "{name}");
            let now = cluster.pod(name).await.unwrap();
            assert_eq!(now.metadata.uid, pod.metadata.uid);
            assert_eq!(phase(&now), "Failed", "{name}");
        }
        for method in ["RunPodSandbox", "CreateContainer", "StartContainer"] {
            assert!(cluster.calls_of(method).is_empty(), "{method}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn sandbox_without_the_user_namespace_of_its_pod_is_replaced() {
    let mut cluster = Cluster::start();
    cluster
        .runtime
        .set_runtime_handlers(vec![v1::RuntimeHandler {
            name: String::new(),
            features: Some(v1::RuntimeHandlerFeatures {
                user_namespaces: true,
                ..Default::default()
            }),
        }]);
    let pod = cluster
        .create_pod(
            "mapped",
            json!({"hostUsers": false, "containers": [{"name": "a"}]}),
        )
        .await;
    cluster.wait_for("mapped", "ready", is_ready).await;
    let in_namespace = |config: &v1::PodSandboxConfig| {
        config
            .linux
            .as_ref()
            .and_then(|linux| linux.security_context.as_ref())
            .and_then(|context| context.namespace_options.as_ref())
            .is_some_and(|options| options.userns_options.is_some())
    };
    assert!(cluster.runtime.sandbox_configs().iter().all(in_namespace));
    assert_eq!(cluster.calls_of("RunPodSandbox").len(), 1);

    // As an agent that knew no user namespaces left it: a sandbox and no record.
    cluster.stop_agent().await;
    let uid = pod.metadata.uid.as_deref().unwrap();
    std::fs::remove_file(
        cluster
            .config
            .root_dir
            .join("pods")
            .join(uid)
            .join("userns"),
    )
    .unwrap();
    cluster.start_agent();
    cluster
        .wait_until("the sandbox is replaced", || {
            cluster.calls_of("RunPodSandbox").len() == 2
        })
        .await;
    cluster.wait_for("mapped", "ready again", is_ready).await;
    assert!(!cluster.calls_of("StopPodSandbox").is_empty());
    assert!(cluster.runtime.sandbox_configs().iter().all(in_namespace));
}

#[tokio::test(start_paused = true)]
async fn critical_pod_waits_for_the_pods_stopped_for_it() {
    let cluster = Cluster::start();
    let cpu = |amount: &str| json!({"requests": {"cpu": amount}});
    cluster
        .create_pod(
            "lesser",
            json!({"terminationGracePeriodSeconds": 5,
                "containers": [{"name": "a", "resources": cpu("3")}]}),
        )
        .await;
    cluster.wait_for_phase("lesser", "Running").await;
    cluster
        .create_pod(
            "critical",
            json!({"priority": 2_000_000_000,
                "containers": [{"name": "a", "resources": cpu("2")}]}),
        )
        .await;

    let stopped = cluster.wait_for_phase("lesser", "Failed").await;
    let status = stopped.status.unwrap();
    assert_eq!(status.reason.as_deref(), Some("Preempting"));
    assert!(
        status
            .conditions
            .iter()
            .flatten()
            .any(|c| c.type_ == "DisruptionTarget")
    );
    let admitted = cluster.wait_for_phase("critical", "Running").await;
    assert_ne!(admitted.status.unwrap().reason.as_deref(), Some("OutOfcpu"));
    assert!(
        cluster
            .has_event("Preempting", "Preempted in order to admit critical pod")
            .await
    );
    // The critical pod got nothing in the runtime before the other was stopped.
    let calls = cluster.runtime.calls();
    let stop = calls
        .iter()
        .position(|call| call.starts_with("StopPodSandbox"))
        .unwrap();
    let second_sandbox = calls
        .iter()
        .enumerate()
        .filter(|(_, call)| call.starts_with("RunPodSandbox"))
        .nth(1)
        .unwrap()
        .0;
    assert!(stop < second_sandbox, "{calls:?}");
}

#[tokio::test(start_paused = true)]
async fn critical_pod_without_room_to_make_is_turned_away() {
    let cluster = Cluster::start();
    let cpu = |amount: &str| json!({"requests": {"cpu": amount}});
    cluster
        .create_pod(
            "peer",
            json!({"priority": 2_000_000_000,
                "containers": [{"name": "a", "resources": cpu("3")}]}),
        )
        .await;
    cluster.wait_for_phase("peer", "Running").await;
    cluster
        .create_pod(
            "critical",
            json!({"priority": 2_000_000_000,
                "containers": [{"name": "a", "resources": cpu("2")}]}),
        )
        .await;
    let rejected = cluster.wait_for_phase("critical", "Failed").await;
    assert_eq!(rejected.status.unwrap().reason.as_deref(), Some("OutOfcpu"));
    assert_eq!(phase(&cluster.pod("peer").await.unwrap()), "Running");
}

#[tokio::test(start_paused = true)]
async fn room_made_for_a_critical_pod_is_kept_for_it() {
    let cluster = Cluster::start();
    let cpu = |amount: &str| json!({"requests": {"cpu": amount}});
    cluster
        .create_pod(
            "lesser",
            json!({"containers": [{"name": "a", "resources": cpu("2")}]}),
        )
        .await;
    cluster.wait_for_phase("lesser", "Running").await;
    cluster
        .create_pod(
            "critical",
            json!({"priority": 2_000_000_000,
                "containers": [{"name": "a", "resources": cpu("3")}]}),
        )
        .await;
    // It would fit next to the pod that is being stopped, into the room of the one
    // that waits.
    cluster
        .create_pod(
            "late",
            json!({"containers": [{"name": "a", "resources": cpu("1500m")}]}),
        )
        .await;
    let rejected = cluster.wait_for_phase("late", "Failed").await;
    assert_eq!(rejected.status.unwrap().reason.as_deref(), Some("OutOfcpu"));
    cluster.wait_for_phase("critical", "Running").await;
    let stopped = cluster.pod("lesser").await.unwrap();
    assert_eq!(
        stopped.status.unwrap().reason.as_deref(),
        Some("Preempting")
    );
}

#[tokio::test(start_paused = true)]
async fn static_pod_runs_from_its_manifest_and_is_mirrored() {
    const MIRROR: &str = "kubernetes.io/config.mirror";
    let cluster = Cluster::start();
    let manifests = cluster.root.join("manifests");
    std::fs::create_dir_all(&manifests).unwrap();
    let manifest = |image: &str| {
        json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "static", "labels": {"tier": "node"}},
            "spec": {"containers": [{"name": "main", "image": image}]}})
        .to_string()
    };
    let hash = |pod: &Pod| pod.metadata.annotations.as_ref().unwrap()[MIRROR].clone();
    std::fs::write(manifests.join("static.json"), manifest("busybox:1")).unwrap();

    // The mirror pod waits for the node object; it belongs to it.
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(cluster.pod("static-n1").await.is_none());
    let node = json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}});
    let node = cluster
        .api
        .create(
            &ResourceScope::all(NODES),
            Bytes::from(node.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let first = cluster.wait_for_phase("static-n1", "Running").await;
    assert_eq!(first.metadata.labels.as_ref().unwrap()["tier"], "node");
    assert_eq!(
        first.spec.as_ref().unwrap().node_name.as_deref(),
        Some("n1")
    );
    let owner = &first.metadata.owner_references.as_ref().unwrap()[0];
    assert_eq!((owner.kind.as_str(), owner.name.as_str()), ("Node", "n1"));
    assert_eq!(owner.uid, &*node.meta.uid);
    assert_ne!(first.metadata.uid.as_deref(), Some(hash(&first).as_str()));

    // A deleted mirror pod comes back; the pod itself is not touched.
    cluster.delete_pod("static-n1", Some(0)).await;
    let again = cluster
        .wait_for("static-n1", "mirrored again", |p| {
            p.metadata.uid != first.metadata.uid && phase(p) == "Running"
        })
        .await;
    assert_eq!(hash(&again), hash(&first));
    assert_eq!(restarts(&again, "main"), 0);

    // Another file with a pod of the same name is ignored.
    std::fs::write(manifests.join("twin.json"), manifest("busybox:1")).unwrap();
    cluster
        .wait_for_event("FailedValidation", "from file due to duplicate pod name")
        .await;
    std::fs::remove_file(manifests.join("twin.json")).unwrap();

    // A changed manifest is another pod: the old one stops, the new one is mirrored.
    std::fs::write(manifests.join("static.json"), manifest("busybox:2")).unwrap();
    let changed = cluster
        .wait_for("static-n1", "the changed pod", |p| {
            p.metadata.annotations.as_ref().unwrap()[MIRROR] != hash(&first)
                && phase(p) == "Running"
        })
        .await;
    assert_eq!(
        changed.spec.as_ref().unwrap().containers[0]
            .image
            .as_deref(),
        Some("busybox:2")
    );

    // An API pod of the node runs next to it as before.
    cluster
        .create_pod("plain", json!({"containers": [{"name": "a"}]}))
        .await;
    cluster.wait_for_phase("plain", "Running").await;

    std::fs::remove_file(manifests.join("static.json")).unwrap();
    cluster.wait_until_gone("static-n1").await;
    assert_eq!(phase(&cluster.pod("plain").await.unwrap()), "Running");
}

#[tokio::test(start_paused = true)]
async fn a_static_pod_in_the_hosts_network_does_not_wait_for_the_clusters_dns() {
    let cluster = Cluster::start();
    cluster.config.cluster_dns.await_settings();
    let node = json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}});
    cluster
        .api
        .create(
            &ResourceScope::all(NODES),
            Bytes::from(node.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let manifests = cluster.root.join("manifests");
    std::fs::create_dir_all(&manifests).unwrap();
    for (name, host_network) in [("address", true), ("other", false)] {
        let manifest = json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name},
            "spec": {"hostNetwork": host_network, "dnsPolicy": "ClusterFirst",
                "containers": [{"name": "main", "image": "busybox:1"}]}});
        let file = manifests.join(format!("{name}.json"));
        std::fs::write(file, manifest.to_string()).unwrap();
    }
    cluster.wait_for_phase("address-n1", "Running").await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(phase(&cluster.pod("other-n1").await.unwrap()), "Pending");

    cluster.config.cluster_dns.set(crate::ClusterDns::default());
    cluster.wait_for_phase("other-n1", "Running").await;
}

#[tokio::test(start_paused = true)]
async fn image_pulled_with_a_secret_is_open_only_to_pods_that_hold_it() {
    let cluster = Cluster::start();
    // "user:pass"
    let auths = json!({"auths": {"registry.test": {"auth": "dXNlcjpwYXNz"}}}).to_string();
    let encoded = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(auths)
    };
    cluster
        .create(
            SECRETS,
            json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "regcred", "namespace": "default"},
                "type": "kubernetes.io/dockerconfigjson", "data": {".dockerconfigjson": encoded}}),
        )
        .await;
    cluster
        .runtime
        .add_registry_image("registry.test/private:1", None, "");
    let pulls = || cluster.calls_of("PullImage registry.test/private:1").len();
    let spec = |secret: bool, policy: &str| {
        let mut spec = json!({"containers": [{"name": "a", "image": "registry.test/private:1",
            "imagePullPolicy": policy}]});
        if secret {
            spec["imagePullSecrets"] = json!([{"name": "regcred"}]);
        }
        spec
    };

    cluster
        .create_pod("holder", spec(true, "IfNotPresent"))
        .await;
    cluster.wait_for("holder", "ready", is_ready).await;
    assert_eq!(pulls(), 1);
    cluster.create_pod("same", spec(true, "IfNotPresent")).await;
    cluster.wait_for("same", "ready", is_ready).await;
    assert_eq!(
        pulls(),
        1,
        "the secret that pulled the image lets its pods in"
    );

    cluster.create_pod("never", spec(false, "Never")).await;
    cluster
        .wait_for("never", "refused", |p| {
            waiting_reason(p, "a") == Some("ErrImageNeverPull")
        })
        .await;
    assert_eq!(pulls(), 1);

    // Without the secret the pod has to pull for itself; the registry lets it, and
    // from then on the image is open to every pod of the node.
    cluster
        .create_pod("stranger", spec(false, "IfNotPresent"))
        .await;
    cluster.wait_for("stranger", "ready", is_ready).await;
    assert_eq!(pulls(), 2);
    assert_eq!(cluster.runtime.pull_auth().pop().unwrap(), None);
    cluster.create_pod("later", spec(false, "Never")).await;
    cluster.wait_for("later", "ready", is_ready).await;
    assert_eq!(pulls(), 2);
}

#[tokio::test(start_paused = true)]
async fn an_agent_whose_runtime_lists_no_pods_knows_it_is_unfit() {
    let cluster = Cluster::start();
    cluster.health.observe(&cluster.runtime.status().await);
    let minutes = |minutes: u64| tokio::time::sleep(Duration::from_secs(60 * minutes));
    minutes(10).await;
    assert_eq!(cluster.health.not_ready(), None);
    for method in ["ListPodSandbox", "ListContainers"] {
        for _ in 0..150 {
            let gone = RuntimeError::new(ErrorKind::Unavailable, "no list");
            cluster.runtime.fail_next(method, gone);
        }
        minutes(2).await;
        assert_eq!(cluster.health.not_ready(), None);
        minutes(2).await;
        let why = cluster.health.not_ready().unwrap();
        assert!(
            why.starts_with("PLEG is not healthy") && why.contains("no list"),
            "{why}"
        );
        // Every failure is used up after a while, and one success is enough.
        minutes(30).await;
        assert_eq!(cluster.health.not_ready(), None);
    }
}

/// Does to a pod what the node lifecycle controller does to those of a node that is down.
fn mark_not_ready(status: &mut Value) {
    let conditions = status["conditions"].as_array_mut().unwrap();
    let ready = conditions.iter_mut().find(|c| c["type"] == "Ready");
    let ready = ready.unwrap();
    ready["status"] = json!("False");
    ready["lastTransitionTime"] = json!("2030-01-01T00:00:00Z");
}

#[tokio::test(start_paused = true)]
async fn a_status_someone_else_changed_is_put_right_and_what_is_theirs_stays() {
    let cluster = Cluster::start();
    let spec = json!({"containers": [{"name": "main"}]});
    cluster.create_pod("web", spec).await;
    let before = cluster.wait_for("web", "ready", is_ready).await;
    let calls = |cluster: &Cluster| {
        let calls = cluster.runtime.calls();
        calls.iter().filter(|c| c.starts_with("start")).count()
    };
    let started = calls(&cluster);

    cluster
        .change_status("web", |status| {
            mark_not_ready(status);
            let conditions = status["conditions"].as_array_mut().unwrap();
            conditions.push(json!({"type": "example.com/audited", "status": "False",
                "reason": "Pending"}));
            conditions.push(json!({"type": "DisruptionTarget", "status": "True",
                "reason": "PreemptionByScheduler"}));
            status["nominatedNodeName"] = json!("n2");
        })
        .await;
    assert!(!is_ready(&cluster.pod("web").await.unwrap()));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = cluster.pod("web").await.unwrap();
    assert_eq!(
        condition(&after, "Ready"),
        condition(&before, "Ready"),
        "with the time since when it is ready"
    );
    let audited = condition(&after, "example.com/audited").unwrap();
    assert_eq!(audited.reason.as_deref(), Some("Pending"));
    let disrupted = condition(&after, "DisruptionTarget").unwrap();
    assert_eq!(disrupted.reason.as_deref(), Some("PreemptionByScheduler"));
    let status = after.status.as_ref().unwrap();
    assert_eq!(status.nominated_node_name.as_deref(), Some("n2"));
    assert_eq!(calls(&cluster), started);

    // With nothing to put right nothing is written.
    tokio::time::sleep(Duration::from_secs(600)).await;
    let later = cluster.pod("web").await.unwrap();
    assert_eq!(
        later.metadata.resource_version,
        after.metadata.resource_version
    );
}

#[tokio::test(start_paused = true)]
async fn the_agent_does_not_race_with_a_writer_that_insists() {
    let cluster = Cluster::start();
    let spec = json!({"containers": [{"name": "main"}]});
    cluster.create_pod("web", spec).await;
    cluster.wait_for("web", "ready", is_ready).await;
    let mut marked = 0;
    for _ in 0..1200 {
        if is_ready(&cluster.pod("web").await.unwrap()) {
            cluster.change_status("web", mark_not_ready).await;
            marked += 1;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!((3..=8).contains(&marked), "{marked} times in a minute");
    // Once the other one is content, the pod is ready again.
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(is_ready(&cluster.pod("web").await.unwrap()));
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_is_marked_as_failed_during_a_pass_ends() {
    let cluster = Cluster::start();
    let spec = json!({"terminationGracePeriodSeconds": 1,
        "containers": [{"name": "main"}, {"name": "other"}]});
    cluster.create_pod("web", spec).await;
    cluster.wait_for("web", "ready", is_ready).await;

    // The pass that reports this exit began before the mark.
    let mark = &cluster.api.fail_at_pod_read;
    mark.store(true, Ordering::Relaxed);
    cluster.runtime.exit_container("other", 1);
    let marked = || !mark.load(Ordering::Relaxed);
    cluster.wait_until("the mark", marked).await;
    for _ in 0..600 {
        let pod = cluster.pod("web").await.unwrap();
        assert_eq!(phase(&pod), "Failed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let pod = cluster.pod("web").await.unwrap();
    assert_eq!(pod.status.unwrap().reason.as_deref(), Some("Marked"));
    let running = v1::ContainerState::ContainerRunning as i32;
    for name in ["main", "other"] {
        let containers = cluster.runtime.containers_named(name);
        assert!(containers.iter().all(|c| c.state != running), "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_status_of_a_mirror_pod_is_put_right() {
    let cluster = Cluster::start();
    let manifests = cluster.root.join("manifests");
    std::fs::create_dir_all(&manifests).unwrap();
    let manifest = json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "static"},
        "spec": {"containers": [{"name": "main", "image": "busybox:1"}]}});
    std::fs::write(manifests.join("static.json"), manifest.to_string()).unwrap();
    let node = json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": "n1"}});
    cluster
        .api
        .create(
            &ResourceScope::all(NODES),
            Bytes::from(node.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    cluster.wait_for("static-n1", "ready", is_ready).await;
    let mut marked = 0;
    for _ in 0..1200 {
        if is_ready(&cluster.pod("static-n1").await.unwrap()) {
            cluster.change_status("static-n1", mark_not_ready).await;
            marked += 1;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!((3..=8).contains(&marked), "{marked} times in a minute");
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(is_ready(&cluster.pod("static-n1").await.unwrap()));
}

fn address(pod: &Pod) -> String {
    let status = pod.status.as_ref().unwrap();
    status.pod_ip.clone().unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_pod_is_under_its_policies_until_its_sandbox_has_stopped() {
    let mut cluster = Cluster::start();
    cluster.isolate_default().await;
    cluster.start_isolating_agent().await;
    let spec = json!({"containers": [{"name": "c"}], "terminationGracePeriodSeconds": 1});
    cluster.create_pod("web", spec).await;
    let ip = address(&cluster.wait_for_phase("web", "Running").await);

    // The next agent finds the sandbox running.
    let network = cluster.start_isolating_agent().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(network.is_under_policies(&ip).await);

    let stops = || {
        let calls = cluster.runtime.calls();
        let stops = calls
            .iter()
            .filter(|call| call.starts_with("StopPodSandbox"));
        stops.count()
    };
    let failures = 5;
    for _ in 0..failures {
        let error = RuntimeError::new(ErrorKind::Other, "the sandbox does not stop".to_owned());
        cluster.runtime.fail_next("StopPodSandbox", error);
    }
    cluster.delete_pod("web", Some(1)).await;
    cluster
        .wait_until("a stop that fails", || stops() > 0)
        .await;
    assert!(network.is_under_policies(&ip).await);
    assert!(stops() <= failures, "the sandbox may have stopped");
    cluster.wait_until_gone("web").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!network.is_under_policies(&ip).await);
}

#[tokio::test(start_paused = true)]
async fn nothing_starts_in_a_sandbox_that_was_never_put_under_its_policies() {
    let mut cluster = Cluster::start();
    cluster.isolate_default().await;
    let network = cluster.start_isolating_agent().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let error = RuntimeError::new(ErrorKind::Other, "no answer".to_owned());
    cluster.runtime.fail_next("PodSandboxStatus", error);
    let spec = json!({"containers": [{"name": "c"}]});
    cluster.create_pod("web", spec).await;
    let pod = cluster.wait_for_phase("web", "Running").await;
    let made = cluster.runtime.calls();
    let made = made.iter().filter(|call| call.starts_with("RunPodSandbox"));
    assert_eq!(made.count(), 1, "the sandbox is used");
    assert!(network.is_under_policies(&address(&pod)).await);
}

fn addresses(pod: &Pod) -> usize {
    let status = pod.status.as_ref();
    status.map_or(0, |s| s.pod_ips.iter().flatten().count())
}

#[tokio::test(start_paused = true)]
async fn a_pod_without_a_sandbox_gives_up_its_address_before_its_volumes_are_there() {
    let mut cluster = Cluster::start();
    let settings = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "settings", "namespace": "default"}});
    cluster.create(CONFIGMAPS, settings).await;
    let mounts = json!([{"name": "settings", "mountPath": "/settings"}]);
    let spec = json!({"containers": [{"name": "a", "volumeMounts": mounts}],
        "volumes": [{"name": "settings", "configMap": {"name": "settings"}}]});
    cluster.create_pod("web", spec.clone()).await;
    let pod = cluster.wait_for("web", "ready", is_ready).await;
    assert_eq!(addresses(&pod), 1);

    cluster.stop_agent().await;
    for sandbox in cluster.runtime.sandbox_statuses() {
        cluster.runtime.stop_pod_sandbox(&sandbox.id).await.unwrap();
    }
    cluster.runtime.clear_calls();
    let withhold = &cluster.api.withhold_config_maps;
    withhold.store(true, Ordering::Relaxed);
    let new = cluster.create_pod("new", spec).await;
    cluster.start_agent();
    let pod = cluster
        .wait_for("web", "no address", |pod| addresses(pod) == 0)
        .await;
    assert!(!is_ready(&pod));
    tokio::time::sleep(Duration::from_secs(60)).await;
    let asked = cluster.api.withheld_reads.load(Ordering::Relaxed);
    assert!(asked >= 2, "both pods wait for the ConfigMap: {asked}");
    assert_eq!(cluster.calls_of("RunPodSandbox"), Vec::<String>::new());
    let written = |pod: &Pod| pod.metadata.resource_version.clone();
    let pods = [&pod, &new].map(written);
    let now = [
        cluster.pod("web").await.unwrap(),
        cluster.pod("new").await.unwrap(),
    ];
    assert_eq!(now.each_ref().map(written), pods, "nothing more to tell");
}

#[tokio::test(start_paused = true)]
async fn the_address_of_a_new_sandbox_is_told_before_a_container_starts() {
    let cluster = Cluster::start();
    let hook = json!({"postStart": {"sleep": {"seconds": 600}}});
    let spec = json!({"containers": [{"name": "a", "lifecycle": hook}]});
    cluster.create_pod("slow", spec).await;
    let pod = cluster
        .wait_for("slow", "an address", |pod| addresses(pod) == 1)
        .await;
    assert!(!is_ready(&pod));
    assert_eq!(phase(&pod), "Pending");

    // The first write gets no answer, the second is refused. The hook holds the second back.
    cluster.runtime.clear_calls();
    cluster.api.lost_statuses.store(2, Ordering::Relaxed);
    let hook = json!({"postStart": {"sleep": {"seconds": 5}}});
    let spec = json!({"containers": [{"name": "b", "lifecycle": hook}]});
    cluster.create_pod("web", spec).await;
    let made = || !cluster.calls_of("RunPodSandbox").is_empty();
    cluster.wait_until("a sandbox", made).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(cluster.calls_of("StartContainer"), Vec::<String>::new());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(cluster.calls_of("StartContainer").len(), 1);
    assert_eq!(addresses(&cluster.pod("web").await.unwrap()), 0);
    let pod = cluster.wait_for("web", "ready", is_ready).await;
    assert_eq!(addresses(&pod), 1);
}
