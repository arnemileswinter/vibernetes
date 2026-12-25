//! The DRA side against drivers that run in the test: gRPC servers on unix sockets that
//! record every call.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_core::Stream;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use serde_json::{Value, json};
use tonic::codegen::Service;
use tonic::{Request, Response, Status};
use v8s_api::client::WriteOptions;
use v8s_api::client::fake::FakeClient;

use super::proto::health::v1::dra_resource_health_server::{
    DraResourceHealth, DraResourceHealthServer,
};
use super::proto::health::v1alpha1::dra_resource_health_server::{
    DraResourceHealth as AlphaHealth, DraResourceHealthServer as AlphaHealthServer,
};
use super::proto::v1::dra_plugin_server::{DraPlugin, DraPluginServer};
use super::proto::v1beta1::dra_plugin_server::{
    DraPlugin as BetaPlugin, DraPluginServer as BetaPluginServer,
};
use super::proto::{health as health_proto, v1, v1beta1};
use super::*;
use crate::api::NODES;
use crate::volume::csi::pluginregistration::registration_server::{
    Registration, RegistrationServer,
};
use crate::volume::csi::{Csi, pluginregistration};

const DRIVER: &str = "dra.example.com";
const NODE: &str = "node-1";
const NAMESPACE: &str = "ns";
const POD_UID: &str = "pod-uid";
const CLAIM: &str = "claim";

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

type Answer<T> = Result<Response<T>, Status>;
type PrepareAnswer =
    dyn Fn(&[v1::Claim]) -> Result<v1::NodePrepareResourcesResponse, Status> + Send;
type UnprepareAnswer =
    dyn Fn(&[v1::Claim]) -> Result<v1::NodeUnprepareResourcesResponse, Status> + Send;

struct HealthStream(mpsc::Receiver<health_proto::v1::NodeWatchResourcesResponse>);

impl Stream for HealthStream {
    type Item = Result<health_proto::v1::NodeWatchResourcesResponse, Status>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(context).map(|report| report.map(Ok))
    }
}

struct AlphaHealthStream(HealthStream);

impl Stream for AlphaHealthStream {
    type Item = Result<health_proto::v1alpha1::NodeWatchResourcesResponse, Status>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.0)
            .poll_next(context)
            .map(|report| report.map(|report| report.map(|report| recode(&report))))
    }
}

/// The same message in another version of its API.
fn recode<A: Message, B: Message + Default>(message: &A) -> B {
    B::decode(message.encode_to_vec().as_slice()).unwrap()
}

fn device(claim_uid: &str) -> v1::Device {
    v1::Device {
        request_names: Vec::new(),
        pool_name: "pool".to_owned(),
        device_name: format!("dev-{claim_uid}"),
        cdi_device_ids: vec![format!("vendor.com/class=dev-{claim_uid}")],
        share_id: None,
    }
}

fn prepared_with(
    devices: impl Fn(&v1::Claim) -> Vec<v1::Device>,
    claims: &[v1::Claim],
) -> v1::NodePrepareResourcesResponse {
    v1::NodePrepareResourcesResponse {
        claims: claims
            .iter()
            .map(|claim| {
                let response = v1::NodePrepareResourceResponse {
                    devices: devices(claim),
                    error: String::new(),
                };
                (claim.uid.clone(), response)
            })
            .collect(),
    }
}

struct FakePlugin {
    name: String,
    versions: Vec<String>,
    prepare_calls: Mutex<Vec<Vec<String>>>,
    unprepare_calls: Mutex<Vec<Vec<String>>>,
    beta_calls: AtomicU32,
    prepare_answer: Mutex<Box<PrepareAnswer>>,
    unprepare_answer: Mutex<Box<UnprepareAnswer>>,
    health_reports: Mutex<Option<mpsc::Receiver<health_proto::v1::NodeWatchResourcesResponse>>>,
    registration: Mutex<Option<pluginregistration::RegistrationStatus>>,
}

impl FakePlugin {
    fn new(name: &str, versions: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_owned(),
            versions: versions.iter().map(|v| (*v).to_owned()).collect(),
            prepare_calls: Mutex::default(),
            unprepare_calls: Mutex::default(),
            beta_calls: AtomicU32::new(0),
            prepare_answer: Mutex::new(Box::new(|claims| {
                Ok(prepared_with(|claim| vec![device(&claim.uid)], claims))
            })),
            unprepare_answer: Mutex::new(Box::new(|claims| {
                Ok(v1::NodeUnprepareResourcesResponse {
                    claims: claims
                        .iter()
                        .map(|claim| {
                            (
                                claim.uid.clone(),
                                v1::NodeUnprepareResourceResponse::default(),
                            )
                        })
                        .collect(),
                })
            })),
            health_reports: Mutex::new(None),
            registration: Mutex::new(None),
        })
    }

    fn answer_prepare(
        &self,
        answer: impl Fn(&[v1::Claim]) -> Result<v1::NodePrepareResourcesResponse, Status>
        + Send
        + 'static,
    ) {
        *self.prepare_answer.lock().unwrap() = Box::new(answer);
    }

    fn answer_unprepare(
        &self,
        answer: impl Fn(&[v1::Claim]) -> Result<v1::NodeUnprepareResourcesResponse, Status>
        + Send
        + 'static,
    ) {
        *self.unprepare_answer.lock().unwrap() = Box::new(answer);
    }

    /// Where to send the health reports of the next stream the agent opens.
    fn health(&self) -> mpsc::Sender<health_proto::v1::NodeWatchResourcesResponse> {
        let (sender, receiver) = mpsc::channel(8);
        *self.health_reports.lock().unwrap() = Some(receiver);
        sender
    }

    fn prepare_calls(&self) -> Vec<Vec<String>> {
        self.prepare_calls.lock().unwrap().clone()
    }

    fn unprepare_calls(&self) -> Vec<Vec<String>> {
        self.unprepare_calls.lock().unwrap().clone()
    }

    fn registration(&self) -> Option<pluginregistration::RegistrationStatus> {
        self.registration.lock().unwrap().clone()
    }

    fn open_health_stream(&self) -> Result<HealthStream, Status> {
        self.health_reports
            .lock()
            .unwrap()
            .take()
            .map(HealthStream)
            .ok_or_else(|| Status::unavailable("no reports yet"))
    }
}

fn uids(claims: &[v1::Claim]) -> Vec<String> {
    claims.iter().map(|claim| claim.uid.clone()).collect()
}

#[tonic::async_trait]
impl DraPlugin for FakePlugin {
    async fn node_prepare_resources(
        &self,
        request: Request<v1::NodePrepareResourcesRequest>,
    ) -> Answer<v1::NodePrepareResourcesResponse> {
        let claims = request.into_inner().claims;
        self.prepare_calls.lock().unwrap().push(uids(&claims));
        (self.prepare_answer.lock().unwrap())(&claims).map(Response::new)
    }

    async fn node_unprepare_resources(
        &self,
        request: Request<v1::NodeUnprepareResourcesRequest>,
    ) -> Answer<v1::NodeUnprepareResourcesResponse> {
        let claims = request.into_inner().claims;
        self.unprepare_calls.lock().unwrap().push(uids(&claims));
        (self.unprepare_answer.lock().unwrap())(&claims).map(Response::new)
    }
}

#[tonic::async_trait]
impl BetaPlugin for FakePlugin {
    async fn node_prepare_resources(
        &self,
        request: Request<v1beta1::NodePrepareResourcesRequest>,
    ) -> Answer<v1beta1::NodePrepareResourcesResponse> {
        self.beta_calls.fetch_add(1, Ordering::Relaxed);
        let request = Request::new(recode(&request.into_inner()));
        let response = DraPlugin::node_prepare_resources(self, request).await?;
        Ok(Response::new(recode(&response.into_inner())))
    }

    async fn node_unprepare_resources(
        &self,
        request: Request<v1beta1::NodeUnprepareResourcesRequest>,
    ) -> Answer<v1beta1::NodeUnprepareResourcesResponse> {
        self.beta_calls.fetch_add(1, Ordering::Relaxed);
        let request = Request::new(recode(&request.into_inner()));
        let response = DraPlugin::node_unprepare_resources(self, request).await?;
        Ok(Response::new(recode(&response.into_inner())))
    }
}

#[tonic::async_trait]
impl DraResourceHealth for FakePlugin {
    type NodeWatchResourcesStream = HealthStream;

    async fn node_watch_resources(
        &self,
        _: Request<health_proto::v1::NodeWatchResourcesRequest>,
    ) -> Answer<HealthStream> {
        self.open_health_stream().map(Response::new)
    }
}

#[tonic::async_trait]
impl AlphaHealth for FakePlugin {
    type NodeWatchResourcesStream = AlphaHealthStream;

    async fn node_watch_resources(
        &self,
        _: Request<health_proto::v1alpha1::NodeWatchResourcesRequest>,
    ) -> Answer<AlphaHealthStream> {
        self.beta_calls.fetch_add(1, Ordering::Relaxed);
        self.open_health_stream()
            .map(AlphaHealthStream)
            .map(Response::new)
    }
}

#[tonic::async_trait]
impl Registration for FakePlugin {
    async fn get_info(
        &self,
        _: Request<pluginregistration::InfoRequest>,
    ) -> Answer<pluginregistration::PluginInfo> {
        Ok(Response::new(pluginregistration::PluginInfo {
            r#type: "DRAPlugin".to_owned(),
            name: self.name.clone(),
            endpoint: String::new(),
            supported_versions: self.versions.clone(),
        }))
    }

    async fn notify_registration_status(
        &self,
        request: Request<pluginregistration::RegistrationStatus>,
    ) -> Answer<pluginregistration::RegistrationStatusResponse> {
        *self.registration.lock().unwrap() = Some(request.into_inner());
        Ok(Response::new(
            pluginregistration::RegistrationStatusResponse {},
        ))
    }
}

/// Serves the registration service and the services the plugin announces on `socket`.
fn serve(socket: &Path, plugin: Arc<FakePlugin>) -> tokio::task::JoinHandle<()> {
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let announced = |service: &str| plugin.versions.iter().any(|v| v == service);
    let served = (
        announced("v1.DRAPlugin"),
        announced("v1beta1.DRAPlugin"),
        announced("v1.DRAResourceHealth"),
        announced("v1alpha1.DRAResourceHealth"),
    );
    let services = (
        DraPluginServer::from_arc(plugin.clone()),
        BetaPluginServer::from_arc(plugin.clone()),
        DraResourceHealthServer::from_arc(plugin.clone()),
        AlphaHealthServer::from_arc(plugin.clone()),
        RegistrationServer::from_arc(plugin),
    );
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let services = services.clone();
            let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
                let (mut v1, mut beta, mut health, mut alpha, mut registration) = services.clone();
                async move {
                    let path = request.uri().path().to_owned();
                    let is = |service: &str| path.starts_with(&format!("/{service}/"));
                    if served.0 && is("k8s.io.kubelet.pkg.apis.dra.v1.DRAPlugin") {
                        v1.call(request).await
                    } else if served.1 && is("k8s.io.kubelet.pkg.apis.dra.v1beta1.DRAPlugin") {
                        beta.call(request).await
                    } else if served.2 && is("v1.DRAResourceHealth") {
                        health.call(request).await
                    } else if served.3 && is("v1alpha1.DRAResourceHealth") {
                        alpha.call(request).await
                    } else {
                        // Answers every other service with "unimplemented".
                        registration.call(request).await
                    }
                }
            });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    })
}

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    for _ in 0..200 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never happened: {what}");
}

struct Node {
    api: Arc<FakeClient>,
    root: PathBuf,
    dra: Arc<Dra>,
    servers: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Node {
    fn drop(&mut self) {
        for server in &self.servers {
            server.abort();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Node {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "v8s-dra-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let api = Arc::new(FakeClient::new());
        let dra = Dra::new(api.clone(), Clock::starting_at(1_700_000_000), &root, NODE);
        Self {
            api,
            root,
            dra,
            servers: Vec::new(),
        }
    }

    /// An agent started again on the same directory, with the drivers still running.
    async fn restart(&mut self, plugins: &[&Arc<FakePlugin>]) {
        self.dra = Dra::new(
            self.api.clone(),
            Clock::starting_at(1_700_000_000),
            &self.root,
            NODE,
        );
        for plugin in plugins {
            let socket = self
                .root
                .join("plugins")
                .join(format!("{}.sock", plugin.name));
            self.dra
                .register(&plugin.name, &socket, &plugin.versions)
                .await
                .unwrap();
        }
    }

    /// A registered driver that speaks these services.
    async fn plugin_with(&mut self, name: &str, versions: &[&str]) -> Arc<FakePlugin> {
        let plugin = FakePlugin::new(name, versions);
        let socket = self.root.join("plugins").join(format!("{name}.sock"));
        self.servers.push(serve(&socket, plugin.clone()));
        self.dra
            .register(name, &socket, &plugin.versions)
            .await
            .unwrap();
        plugin
    }

    async fn plugin(&mut self) -> Arc<FakePlugin> {
        self.plugin_with(DRIVER, &["v1.DRAPlugin"]).await
    }

    async fn create(&self, resource: GroupVersionResource, namespace: Option<&str>, body: Value) {
        let scope = match namespace {
            Some(namespace) => ResourceScope::namespaced(resource, namespace),
            None => ResourceScope::all(resource),
        };
        self.api
            .create(
                &scope,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    /// A claim allocated with one device of each driver and reserved for these pods.
    /// The API gives it a uid of its own, which is returned.
    async fn claim(&self, name: &str, drivers: &[&str], reserved_for: &[&str]) -> String {
        let results: Vec<Value> = drivers
            .iter()
            .map(|driver| json!({"driver": driver, "pool": "pool", "device": "dev", "request": "req"}))
            .collect();
        self.claim_with(
            name,
            json!({"devices": {"results": results}}),
            reserved_for,
            None,
        )
        .await
    }

    async fn claim_with(
        &self,
        name: &str,
        allocation: Value,
        reserved_for: &[&str],
        owner: Option<&str>,
    ) -> String {
        let reserved: Vec<Value> = reserved_for
            .iter()
            .map(|uid| json!({"resource": "pods", "name": "pod", "uid": uid}))
            .collect();
        let owners: Vec<Value> = owner
            .iter()
            .map(|uid| json!({"apiVersion": "v1", "kind": "Pod", "name": "pod", "uid": uid, "controller": true}))
            .collect();
        self.create(
            RESOURCE_CLAIMS,
            Some(NAMESPACE),
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceClaim",
                "metadata": {"name": name, "namespace": NAMESPACE, "ownerReferences": owners},
                "status": {"allocation": allocation, "reservedFor": reserved},
            }),
        )
        .await;
        let target = ResourceRef::namespaced(RESOURCE_CLAIMS, NAMESPACE, name);
        self.api.get(&target).await.unwrap().meta.uid.to_string()
    }

    fn info(&self, name: &str) -> Option<ClaimInfo> {
        self.dra.cache().get(NAMESPACE, name).cloned()
    }

    fn checkpointed(&self) -> Vec<String> {
        let bytes = std::fs::read(self.root.join(checkpoint::FILE)).unwrap();
        let mut names: Vec<String> = checkpoint::decode(&bytes)
            .unwrap()
            .into_iter()
            .map(|claim| claim.claim_name)
            .collect();
        names.sort();
        names
    }

    async fn slice(&self, name: &str, driver: &str, node: &str) {
        self.create(
            RESOURCE_SLICES,
            None,
            json!({
                "apiVersion": "resource.k8s.io/v1",
                "kind": "ResourceSlice",
                "metadata": {"name": name},
                "spec": {"driver": driver, "nodeName": node, "pool": {"name": node}},
            }),
        )
        .await;
    }

    async fn slices(&self) -> Vec<String> {
        let scope = ResourceScope::all(RESOURCE_SLICES);
        let list = self
            .api
            .list(&scope, &ListOptions::default())
            .await
            .unwrap();
        list.items
            .iter()
            .map(|slice| slice.meta.name.to_string())
            .collect()
    }
}

/// A pod whose only container uses every one of its claims.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the callers build both in place"
)]
fn pod_with(uid: &str, claims: Value, status: Value) -> Pod {
    let names: Vec<Value> = claims
        .as_array()
        .unwrap()
        .iter()
        .map(|claim| json!({"name": claim["name"]}))
        .collect();
    serde_json::from_value(json!({
        "metadata": {"name": "pod", "namespace": NAMESPACE, "uid": uid},
        "spec": {
            "resourceClaims": claims,
            "containers": [{"name": "main", "resources": {"claims": names}}],
        },
        "status": status,
    }))
    .unwrap()
}

/// A pod that uses the claim `claim`.
fn pod(uid: &str) -> Pod {
    pod_with(
        uid,
        json!([{"name": "gpu", "resourceClaimName": CLAIM}]),
        json!({}),
    )
}

fn container<'a>(pod: &'a Pod, name: &str) -> &'a Container {
    let spec = pod.spec.as_ref().unwrap();
    spec.containers.iter().find(|c| c.name == name).unwrap()
}

async fn prepare_error(node: &Node, pod: &Pod) -> String {
    node.dra.prepare(pod).await.unwrap_err().to_string()
}

#[tokio::test]
async fn a_pod_without_claims_needs_nothing() {
    let node = Node::new();
    let plain: Pod = serde_json::from_value(json!({
        "metadata": {"name": "pod", "namespace": NAMESPACE, "uid": POD_UID},
        "spec": {"containers": [{"name": "main"}]},
    }))
    .unwrap();
    node.dra.prepare(&plain).await.unwrap();
    node.dra.unprepare(&plain).await.unwrap();
    assert!(
        node.dra
            .container_devices(&plain, container(&plain, "main"))
            .unwrap()
            .is_empty()
    );
    assert!(!node.root.join(checkpoint::FILE).exists());
}

#[tokio::test]
async fn a_claim_that_is_missing_unallocated_or_not_the_pods_is_not_prepared() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    let missing = prepare_error(&node, &pod(POD_UID)).await;
    assert!(
        missing.starts_with("prepare dynamic resources: fetch ResourceClaim claim"),
        "{missing}"
    );

    node.claim(CLAIM, &[DRIVER], &[]).await;
    let foreign = prepare_error(&node, &pod(POD_UID)).await;
    assert!(
        foreign.contains("is not allowed to use ResourceClaim claim"),
        "{foreign}"
    );

    node.create(
        RESOURCE_CLAIMS,
        Some(NAMESPACE),
        json!({
            "metadata": {"name": "pending", "namespace": NAMESPACE},
            "status": {"reservedFor": [{"resource": "pods", "name": "pod", "uid": POD_UID}]},
        }),
    )
    .await;
    let pending = pod_with(
        POD_UID,
        json!([{"name": "gpu", "resourceClaimName": "pending"}]),
        json!({}),
    );
    let unallocated = prepare_error(&node, &pending).await;
    assert!(
        unallocated.ends_with("ResourceClaim pending: not allocated"),
        "{unallocated}"
    );

    assert!(plugin.prepare_calls().is_empty());
    assert!(node.info(CLAIM).is_none());
}

#[tokio::test]
async fn a_generated_claim_must_be_the_one_made_for_the_pod() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    let template = json!([{"name": "gpu", "resourceClaimTemplateName": "template"}]);
    let not_yet = pod_with(POD_UID, template.clone(), json!({}));
    let error = prepare_error(&node, &not_yet).await;
    assert!(error.ends_with("ResourceClaim not created yet"), "{error}");

    let status =
        json!({"resourceClaimStatuses": [{"name": "gpu", "resourceClaimName": "pod-gpu-x"}]});
    let generated = pod_with(POD_UID, template.clone(), status);
    let allocation = json!({"devices": {"results": [{"driver": DRIVER}]}});
    node.claim_with(
        "pod-gpu-x",
        allocation.clone(),
        &[POD_UID],
        Some("another-pod"),
    )
    .await;
    let error = prepare_error(&node, &generated).await;
    assert!(
        error.contains("was not created for Pod ns/pod (Pod is not owner)"),
        "{error}"
    );
    assert!(plugin.prepare_calls().is_empty());

    let status =
        json!({"resourceClaimStatuses": [{"name": "gpu", "resourceClaimName": "pod-gpu-y"}]});
    let generated = pod_with(POD_UID, template.clone(), status);
    let claim_uid = node
        .claim_with("pod-gpu-y", allocation, &[POD_UID], Some(POD_UID))
        .await;
    node.dra.prepare(&generated).await.unwrap();
    assert_eq!(plugin.prepare_calls(), [[claim_uid]]);

    // The status may say that an entry needs no claim.
    let unneeded = pod_with(
        "other-pod",
        template,
        json!({"resourceClaimStatuses": [{"name": "gpu"}]}),
    );
    node.dra.prepare(&unneeded).await.unwrap();
    assert_eq!(plugin.prepare_calls().len(), 1);

    let neither = pod_with(POD_UID, json!([{"name": "gpu"}]), json!({}));
    let error = prepare_error(&node, &neither).await;
    assert!(
        error.contains("none of the supported fields are set"),
        "{error}"
    );
}

#[tokio::test]
async fn a_driver_that_is_not_registered_fails_the_preparation() {
    let node = Node::new();
    node.claim(CLAIM, &["unknown-driver"], &[POD_UID]).await;
    assert_eq!(
        prepare_error(&node, &pod(POD_UID)).await,
        "prepare dynamic resources: DRA driver unknown-driver is not registered"
    );
    assert!(node.info(CLAIM).is_none());
}

#[tokio::test]
async fn a_claim_is_prepared_once_and_its_devices_are_kept() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    plugin.answer_prepare(|claims| {
        let share = |claim: &v1::Claim| {
            vec![v1::Device {
                request_names: vec!["req".to_owned()],
                share_id: Some("share-uid".to_owned()),
                ..device(&claim.uid)
            }]
        };
        Ok(prepared_with(share, claims))
    });
    let claim_uid = node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    assert_eq!(plugin.prepare_calls(), [[claim_uid.clone()]]);

    let info = node.info(CLAIM).unwrap();
    assert!(info.prepared && !info.unpreparing && info.has_pod(POD_UID));
    assert_eq!(info.state.claim_uid, claim_uid);
    assert_eq!(
        info.state.driver_state[DRIVER].devices,
        [Device {
            pool_name: "pool".to_owned(),
            device_name: format!("dev-{claim_uid}"),
            share_id: Some("share-uid".to_owned()),
            request_names: vec!["req".to_owned()],
            cdi_device_ids: vec![format!("vendor.com/class=dev-{claim_uid}")],
        }]
    );
    assert_eq!(node.checkpointed(), [CLAIM]);

    // Prepared claims are neither fetched nor prepared again.
    let target = ResourceRef::namespaced(RESOURCE_CLAIMS, NAMESPACE, CLAIM);
    node.api
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap();
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    assert_eq!(plugin.prepare_calls().len(), 1);
}

#[tokio::test]
async fn a_claim_no_container_uses_is_prepared_all_the_same() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    let unused: Pod = serde_json::from_value(json!({
        "metadata": {"name": "pod", "namespace": NAMESPACE, "uid": POD_UID},
        "spec": {
            "resourceClaims": [{"name": "gpu", "resourceClaimName": CLAIM}],
            "containers": [{"name": "main"}],
        },
    }))
    .unwrap();
    node.dra.prepare(&unused).await.unwrap();
    assert_eq!(plugin.prepare_calls().len(), 1);
    assert!(node.info(CLAIM).unwrap().prepared);
    assert!(
        node.dra
            .container_devices(&unused, container(&unused, "main"))
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn what_the_driver_answers_decides_the_preparation() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;

    plugin.answer_prepare(|_| Ok(v1::NodePrepareResourcesResponse::default()));
    let skipped = prepare_error(&node, &pod(POD_UID)).await;
    assert!(
        skipped.ends_with("NodePrepareResources skipped 1 ResourceClaims"),
        "{skipped}"
    );

    plugin.answer_prepare(|claims| {
        let mut response = prepared_with(|_| Vec::new(), claims);
        for answer in response.claims.values_mut() {
            answer.error = "no such device".to_owned();
        }
        Ok(response)
    });
    let refused = prepare_error(&node, &pod(POD_UID)).await;
    assert!(
        refused.ends_with("NodePrepareResources failed for ResourceClaim claim: no such device"),
        "{refused}"
    );

    plugin.answer_prepare(|_| {
        let claims = [v1::Claim {
            uid: "someone-elses".to_owned(),
            ..v1::Claim::default()
        }];
        Ok(prepared_with(|_| Vec::new(), &claims))
    });
    let unknown = prepare_error(&node, &pod(POD_UID)).await;
    assert!(
        unknown
            .ends_with("NodePrepareResources returned result for unknown claim UID someone-elses"),
        "{unknown}"
    );

    plugin.answer_prepare(|_| Err(Status::internal("driver broke")));
    let failed = prepare_error(&node, &pod(POD_UID)).await;
    assert!(
        failed.ends_with("NodePrepareResources: driver broke"),
        "{failed}"
    );

    // The pod holds the claim from the first try on, unprepared.
    let info = node.info(CLAIM).unwrap();
    assert!(!info.prepared && info.has_pod(POD_UID));
    assert_eq!(node.checkpointed(), [CLAIM]);

    // An answer without devices prepares the claim.
    plugin.answer_prepare(|claims| Ok(prepared_with(|_| Vec::new(), claims)));
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    let info = node.info(CLAIM).unwrap();
    assert!(info.prepared && info.state.driver_state[DRIVER].devices.is_empty());
    assert_eq!(plugin.prepare_calls().len(), 5);
}

#[tokio::test]
async fn preparing_again_after_a_restart_does_not_duplicate_devices() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    let claim_uid = node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    let before = node.info(CLAIM).unwrap();

    node.restart(&[&plugin]).await;
    let restored = node.info(CLAIM).unwrap();
    assert!(!restored.prepared);
    assert_eq!(restored.state, before.state);
    // Containers of a pod that keeps running get their devices before any new call.
    let running = pod(POD_UID);
    assert_eq!(
        node.dra
            .container_devices(&running, container(&running, "main"))
            .unwrap(),
        [format!("vendor.com/class=dev-{claim_uid}")]
    );

    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    assert_eq!(plugin.prepare_calls().len(), 2);
    let after = node.info(CLAIM).unwrap();
    assert!(after.prepared);
    assert_eq!(after.state, before.state);
    assert_eq!(after.state.driver_state[DRIVER].devices.len(), 1);
}

#[tokio::test]
async fn a_second_pod_shares_a_prepared_claim_and_only_new_claims_are_prepared() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    let first_uid = node.claim(CLAIM, &[DRIVER], &[POD_UID, "pod-2"]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();

    let second_uid = node.claim("second", &[DRIVER], &["pod-2"]).await;
    let both = pod_with(
        "pod-2",
        json!([
            {"name": "gpu", "resourceClaimName": CLAIM},
            {"name": "more", "resourceClaimName": "second"},
        ]),
        json!({}),
    );
    node.dra.prepare(&both).await.unwrap();
    assert_eq!(
        plugin.prepare_calls(),
        [[first_uid.clone()], [second_uid.clone()]]
    );
    let shared = node.info(CLAIM).unwrap();
    assert!(shared.has_pod(POD_UID) && shared.has_pod("pod-2"));
    assert_eq!(node.checkpointed(), [CLAIM, "second"]);

    // The claim stays prepared for as long as one of its pods is there.
    node.dra.unprepare(&pod(POD_UID)).await.unwrap();
    assert!(plugin.unprepare_calls().is_empty());
    let shared = node.info(CLAIM).unwrap();
    assert!(!shared.has_pod(POD_UID) && shared.has_pod("pod-2") && shared.prepared);

    node.dra.unprepare(&both).await.unwrap();
    let mut unprepared = plugin.unprepare_calls().concat();
    unprepared.sort();
    let mut expected = [first_uid, second_uid];
    expected.sort();
    assert_eq!(unprepared, expected);
    assert!(node.info(CLAIM).is_none() && node.info("second").is_none());
    assert!(node.checkpointed().is_empty());
}

#[tokio::test]
async fn a_claim_of_the_same_name_with_another_uid_waits_for_the_old_one() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();

    let target = ResourceRef::namespaced(RESOURCE_CLAIMS, NAMESPACE, CLAIM);
    node.api
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap();
    node.claim(CLAIM, &[DRIVER], &["pod-2"]).await;
    let error = prepare_error(&node, &pod("pod-2")).await;
    assert!(
        error.contains("old ResourceClaim with same name claim and different UID"),
        "{error}"
    );
    assert_eq!(plugin.prepare_calls().len(), 1);

    node.dra.unprepare(&pod(POD_UID)).await.unwrap();
    node.dra.prepare(&pod("pod-2")).await.unwrap();
    assert_eq!(plugin.prepare_calls().len(), 2);
}

#[tokio::test]
async fn a_claim_that_is_being_unprepared_is_not_prepared_for_another_pod() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    node.claim(CLAIM, &[DRIVER], &[POD_UID, "pod-2"]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();

    plugin.answer_unprepare(|_| Err(Status::unavailable("busy")));
    let error = node
        .dra
        .unprepare(&pod(POD_UID))
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "unprepare dynamic resources: NodeUnprepareResources: busy"
    );
    assert!(node.info(CLAIM).unwrap().unpreparing);

    let error = prepare_error(&node, &pod("pod-2")).await;
    assert!(
        error.ends_with("ResourceClaim claim is being unprepared"),
        "{error}"
    );
    assert_eq!(plugin.prepare_calls().len(), 1);
}

#[tokio::test]
async fn what_the_driver_answers_decides_the_unpreparation() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    let claim_uid = node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    let unprepare_error = async |node: &Node| {
        node.dra
            .unprepare(&pod(POD_UID))
            .await
            .unwrap_err()
            .to_string()
    };

    // A pod that never prepared the claim does not touch it.
    node.dra.unprepare(&pod("stranger")).await.unwrap();
    assert!(plugin.unprepare_calls().is_empty());

    plugin.answer_unprepare(|_| Ok(v1::NodeUnprepareResourcesResponse::default()));
    let skipped = unprepare_error(&node).await;
    assert!(
        skipped.ends_with("NodeUnprepareResources skipped 1 ResourceClaims"),
        "{skipped}"
    );

    plugin.answer_unprepare(|claims| {
        let failed = v1::NodeUnprepareResourceResponse {
            error: "still in use".to_owned(),
        };
        Ok(v1::NodeUnprepareResourcesResponse {
            claims: claims
                .iter()
                .map(|c| (c.uid.clone(), failed.clone()))
                .collect(),
        })
    });
    let refused = unprepare_error(&node).await;
    assert!(
        refused.ends_with("NodeUnprepareResources failed for ResourceClaim claim: still in use"),
        "{refused}"
    );
    assert!(node.info(CLAIM).is_some());
    assert_eq!(node.checkpointed(), [CLAIM]);

    // It works from the cache alone: the pod's status may be gone, and so may the claim.
    let target = ResourceRef::namespaced(RESOURCE_CLAIMS, NAMESPACE, CLAIM);
    node.api
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap();
    plugin.answer_unprepare(|claims| {
        let done = v1::NodeUnprepareResourceResponse::default();
        Ok(v1::NodeUnprepareResourcesResponse {
            claims: claims
                .iter()
                .map(|c| (c.uid.clone(), done.clone()))
                .collect(),
        })
    });
    let bare: Pod = serde_json::from_value(json!({
        "metadata": {"name": "pod", "namespace": NAMESPACE, "uid": POD_UID},
    }))
    .unwrap();
    node.dra.unprepare(&bare).await.unwrap();
    assert_eq!(plugin.unprepare_calls().len(), 3);
    assert_eq!(plugin.unprepare_calls()[2], [claim_uid]);
    assert!(node.info(CLAIM).is_none());
    assert!(node.checkpointed().is_empty());
    node.dra.unprepare(&bare).await.unwrap();
    assert_eq!(plugin.unprepare_calls().len(), 3);
}

#[tokio::test]
async fn a_claim_whose_driver_is_gone_stays_until_the_driver_is_back() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();

    let socket = node.root.join("plugins").join(format!("{DRIVER}.sock"));
    node.dra.deregister(DRIVER, &socket);
    let error = node
        .dra
        .unprepare(&pod(POD_UID))
        .await
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "unprepare dynamic resources: DRA driver dra.example.com is not registered"
    );
    assert_eq!(node.checkpointed(), [CLAIM]);

    node.dra
        .register(DRIVER, &socket, &plugin.versions)
        .await
        .unwrap();
    node.dra.unprepare(&pod(POD_UID)).await.unwrap();
    assert_eq!(plugin.unprepare_calls().len(), 1);
}

#[tokio::test]
async fn drivers_are_spared_the_node_operations_their_devices_opt_out_of() {
    let cases: [(&[&str], usize, usize); 4] = [
        (&[], 1, 1),
        (&["All"], 0, 0),
        (&["NodePrepareResources"], 0, 1),
        (&["NodeUnprepareResources"], 1, 0),
    ];
    for (skip, prepares, unprepares) in cases {
        let mut node = Node::new();
        let plugin = node.plugin().await;
        let allocation =
            json!({"devices": {"results": [{"driver": DRIVER, "skipNodeOperations": skip}]}});
        node.claim_with(CLAIM, allocation, &[POD_UID], None).await;
        node.dra.prepare(&pod(POD_UID)).await.unwrap();
        assert!(node.info(CLAIM).unwrap().prepared, "{skip:?}");
        assert_eq!(node.checkpointed(), [CLAIM]);
        node.dra.unprepare(&pod(POD_UID)).await.unwrap();
        assert!(node.info(CLAIM).is_none(), "{skip:?}");
        assert_eq!(plugin.prepare_calls().len(), prepares, "{skip:?}");
        assert_eq!(plugin.unprepare_calls().len(), unprepares, "{skip:?}");
    }

    // A driver that is spared everything need not even be registered.
    let node = Node::new();
    let allocation = json!({"devices": {"results": [{"driver": "absent.example.com", "skipNodeOperations": ["All"]}]}});
    node.claim_with(CLAIM, allocation, &[POD_UID], None).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    node.dra.unprepare(&pod(POD_UID)).await.unwrap();
}

#[tokio::test]
async fn a_claim_of_two_drivers_is_prepared_by_both() {
    let mut node = Node::new();
    let first = node.plugin().await;
    let second = node
        .plugin_with("other.example.com", &["v1.DRAPlugin"])
        .await;
    let claim_uid = node
        .claim(CLAIM, &[DRIVER, "other.example.com"], &[POD_UID])
        .await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    assert_eq!(first.prepare_calls(), [[claim_uid.clone()]]);
    assert_eq!(second.prepare_calls(), [[claim_uid.clone()]]);
    let running = pod(POD_UID);
    assert_eq!(
        node.dra
            .container_devices(&running, container(&running, "main"))
            .unwrap()
            .len(),
        2
    );
    node.dra.unprepare(&running).await.unwrap();
    assert_eq!(first.unprepare_calls(), [[claim_uid.clone()]]);
    assert_eq!(second.unprepare_calls(), [[claim_uid]]);
}

#[tokio::test]
async fn an_older_plugin_is_called_through_its_own_service() {
    let mut node = Node::new();
    let plugin = node.plugin_with(DRIVER, &["v1beta1.DRAPlugin"]).await;
    let claim_uid = node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    node.dra.unprepare(&pod(POD_UID)).await.unwrap();
    assert_eq!(plugin.beta_calls.load(Ordering::Relaxed), 2);
    assert_eq!(plugin.prepare_calls(), [[claim_uid.clone()]]);
    assert_eq!(plugin.unprepare_calls(), [[claim_uid]]);
}

#[tokio::test]
async fn containers_get_the_devices_of_the_requests_they_name() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    plugin.answer_prepare(|claims| {
        let per_request = |claim: &v1::Claim| {
            ["req-1", "req-2", ""]
                .iter()
                .map(|request| v1::Device {
                    request_names: Some((*request).to_owned())
                        .filter(|r| !r.is_empty())
                        .into_iter()
                        .collect(),
                    cdi_device_ids: vec![format!("vendor.com/class={}-{request}", claim.name)],
                    ..device(&claim.uid)
                })
                .collect()
        };
        Ok(prepared_with(per_request, claims))
    });
    node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.claim("extended", &[DRIVER], &[POD_UID]).await;
    let pod: Pod = serde_json::from_value(json!({
        "metadata": {"name": "pod", "namespace": NAMESPACE, "uid": POD_UID},
        "spec": {
            "resourceClaims": [{"name": "gpu", "resourceClaimName": CLAIM}],
            "containers": [
                {"name": "all", "resources": {"claims": [{"name": "gpu"}]}},
                {"name": "one", "resources": {"claims": [{"name": "gpu", "request": "req-1"}]}},
                {"name": "two", "resources": {"claims": [
                    {"name": "gpu", "request": "req-1"},
                    {"name": "gpu", "request": "req-2"},
                ]}},
                {"name": "none"},
                {"name": "unknown", "resources": {"claims": [{"name": "other"}]}},
                {"name": "extended", "resources": {"requests": {
                    "example.com/gpu": "1",
                    "example.com/zero": "0",
                    "cpu": "1",
                }}},
            ],
        },
        "status": {"extendedResourceClaimStatus": {
            "resourceClaimName": "extended",
            "requestMappings": [
                {"containerName": "extended", "resourceName": "example.com/gpu", "requestName": "req-1"},
                {"containerName": "extended", "resourceName": "example.com/zero", "requestName": "req-2"},
                {"containerName": "all", "resourceName": "example.com/gpu", "requestName": "req-2"},
            ],
        }},
    }))
    .unwrap();
    let devices = |name: &str| node.dra.container_devices(&pod, container(&pod, name));

    let missing = devices("all").unwrap_err().to_string();
    assert!(
        missing.contains("unable to get claim info for ResourceClaim claim"),
        "{missing}"
    );

    node.dra.prepare(&pod).await.unwrap();
    assert_eq!(plugin.prepare_calls().len(), 1);
    assert_eq!(plugin.prepare_calls()[0].len(), 2);
    let cdi = |names: &[&str]| -> Vec<String> {
        names
            .iter()
            .map(|name| format!("vendor.com/class={name}"))
            .collect()
    };
    assert_eq!(
        devices("all").unwrap(),
        cdi(&["claim-req-1", "claim-req-2", "claim-"])
    );
    assert_eq!(devices("one").unwrap(), cdi(&["claim-req-1", "claim-"]));
    assert_eq!(
        devices("two").unwrap(),
        cdi(&["claim-req-1", "claim-", "claim-req-2", "claim-"])
    );
    assert!(devices("none").unwrap().is_empty());
    assert!(devices("unknown").unwrap().is_empty());
    assert_eq!(
        devices("extended").unwrap(),
        cdi(&["extended-req-1", "extended-"])
    );

    node.dra.unprepare(&pod).await.unwrap();
    assert!(node.info(CLAIM).is_none() && node.info("extended").is_none());
}

fn health_report(devices: &[(&str, i32, &str)]) -> health_proto::v1::NodeWatchResourcesResponse {
    health_proto::v1::NodeWatchResourcesResponse {
        devices: devices
            .iter()
            .map(|(name, health, message)| health_proto::v1::DeviceHealth {
                device: Some(health_proto::v1::DeviceIdentifier {
                    pool_name: "pool".to_owned(),
                    device_name: (*name).to_owned(),
                }),
                health: *health,
                last_updated_time: 0,
                health_check_timeout_seconds: 0,
                message: (*message).to_owned(),
            })
            .collect(),
    }
}

fn status_of(node: &Node, pod: &Pod) -> Value {
    let mut status: PodStatus = serde_json::from_value(json!({
        "containerStatuses": [
            {"name": "main", "image": "", "imageID": "", "ready": true, "restartCount": 0},
            {"name": "plain", "image": "", "imageID": "", "ready": true, "restartCount": 0},
        ],
    }))
    .unwrap();
    node.dra.update_status(pod, &mut status);
    let statuses = serde_json::to_value(&status).unwrap()["containerStatuses"].take();
    assert!(statuses[1].get("allocatedResourcesStatus").is_none());
    statuses[0]["allocatedResourcesStatus"].clone()
}

async fn health_shows_in_the_status(versions: &[&str]) -> Arc<FakePlugin> {
    let mut node = Node::new();
    let (pokes, mut poked) = mpsc::channel(8);
    node.dra.poke_pods_through(pokes);
    let plugin = FakePlugin::new(DRIVER, versions);
    let reports = plugin.health();
    let socket = node.root.join("plugins").join("health.sock");
    node.servers.push(serve(&socket, plugin.clone()));
    node.dra
        .register(DRIVER, &socket, &plugin.versions)
        .await
        .unwrap();

    plugin.answer_prepare(|claims| {
        let two = |_: &v1::Claim| {
            vec![
                v1::Device {
                    request_names: vec!["req-1".to_owned()],
                    device_name: "dev-1".to_owned(),
                    cdi_device_ids: vec!["vendor.com/class=dev-1".to_owned()],
                    ..device("")
                },
                v1::Device {
                    request_names: vec!["req-2".to_owned()],
                    device_name: "dev-2".to_owned(),
                    cdi_device_ids: Vec::new(),
                    ..device("")
                },
            ]
        };
        Ok(prepared_with(two, claims))
    });
    node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    let pod: Pod = serde_json::from_value(json!({
        "metadata": {"name": "pod", "namespace": NAMESPACE, "uid": POD_UID},
        "spec": {
            "resourceClaims": [{"name": "gpu", "resourceClaimName": CLAIM}],
            "containers": [
                {"name": "main", "resources": {"claims": [
                    {"name": "gpu"},
                    {"name": "gpu", "request": "req-2/sub"},
                ]}},
                {"name": "plain"},
            ],
        },
    }))
    .unwrap();
    assert_eq!(status_of(&node, &pod), Value::Null);
    node.dra.prepare(&pod).await.unwrap();
    let second = "dra.example.com/pool/dev-2";
    assert_eq!(
        status_of(&node, &pod),
        json!([
            {"name": "claim:gpu", "resources": [
                {"resourceID": second, "health": "Unknown"},
                {"resourceID": "vendor.com/class=dev-1", "health": "Unknown"},
            ]},
            {"name": "claim:gpu/req-2/sub", "resources": [
                {"resourceID": second, "health": "Unknown"},
            ]},
        ])
    );

    reports
        .send(health_report(&[
            ("dev-1", 1, ""),
            ("dev-2", 2, "overheated"),
            ("dev-9", 1, ""),
        ]))
        .await
        .unwrap();
    assert_eq!(poked.recv().await.unwrap(), POD_UID);
    assert_eq!(
        status_of(&node, &pod),
        json!([
            {"name": "claim:gpu", "resources": [
                {"resourceID": second, "health": "Unhealthy", "message": "overheated"},
                {"resourceID": "vendor.com/class=dev-1", "health": "Healthy"},
            ]},
            {"name": "claim:gpu/req-2/sub", "resources": [
                {"resourceID": second, "health": "Unhealthy", "message": "overheated"},
            ]},
        ])
    );

    // The same report again changes nothing and disturbs no pod.
    reports
        .send(health_report(&[
            ("dev-1", 1, ""),
            ("dev-2", 2, "overheated"),
            ("dev-9", 1, ""),
        ]))
        .await
        .unwrap();
    reports
        .send(health_report(&[
            ("dev-1", 2, ""),
            ("dev-2", 2, "overheated"),
        ]))
        .await
        .unwrap();
    assert_eq!(poked.recv().await.unwrap(), POD_UID);
    assert!(poked.try_recv().is_err());
    assert_eq!(
        status_of(&node, &pod)[0]["resources"][1]["health"],
        "Unhealthy"
    );

    // Without its stream a driver's devices are of unknown health again.
    drop(reports);
    eventually(
        "the health of the driver's devices is forgotten",
        async || status_of(&node, &pod)[0]["resources"][1]["health"] == "Unknown",
    )
    .await;
    plugin
}

#[tokio::test]
async fn device_health_shows_in_the_pod_status() {
    let plugin = health_shows_in_the_status(&["v1.DRAPlugin", "v1.DRAResourceHealth"]).await;
    assert_eq!(plugin.beta_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn device_health_is_read_from_the_older_service_too() {
    let plugin = health_shows_in_the_status(&["v1.DRAPlugin", "v1alpha1.DRAResourceHealth"]).await;
    assert!(plugin.beta_calls.load(Ordering::Relaxed) >= 1);
}

#[tokio::test]
async fn the_claims_of_pods_that_left_the_api_are_unprepared() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    let gone_uid = node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();

    node.create(
        PODS,
        Some(NAMESPACE),
        json!({"metadata": {"name": "stays", "namespace": NAMESPACE}, "spec": {"nodeName": NODE}}),
    )
    .await;
    let target = ResourceRef::namespaced(PODS, NAMESPACE, "stays");
    let stays_uid = node.api.get(&target).await.unwrap().meta.uid.to_string();
    node.claim("kept", &[DRIVER], &[&stays_uid]).await;
    let stays = pod_with(
        &stays_uid,
        json!([{"name": "gpu", "resourceClaimName": "kept"}]),
        json!({}),
    );
    node.dra.prepare(&stays).await.unwrap();

    node.restart(&[&plugin]).await;
    node.dra.unprepare_gone_pods().await;
    assert_eq!(plugin.unprepare_calls(), [[gone_uid]]);
    assert!(node.info(CLAIM).is_none());
    assert!(node.info("kept").unwrap().has_pod(&stays_uid));
    assert_eq!(node.checkpointed(), ["kept"]);
}

#[tokio::test]
async fn a_starting_agent_deletes_the_slices_of_its_node() {
    let node = Node::new();
    node.slice("mine-1", DRIVER, NODE).await;
    node.slice("mine-2", "other.example.com", NODE).await;
    node.slice("theirs", DRIVER, "node-2").await;
    let dra = node.dra.clone();
    let upkeep = tokio::spawn(async move { dra.run().await });
    eventually("the node's slices are gone", async || {
        node.slices().await == ["theirs"]
    })
    .await;
    upkeep.abort();
    assert!(node.dra.wipes().is_empty());
}

#[tokio::test]
async fn a_driver_without_an_answering_plugin_loses_its_slices_after_a_while() {
    let mut node = Node::new();
    let plugin = node.plugin().await;
    node.slice("mine", DRIVER, NODE).await;
    node.slice("other-driver", "other.example.com", NODE).await;
    node.slice("other-node", DRIVER, "node-2").await;
    let due_now = |node: &Node| {
        for wipe in node.dra.wipes().values_mut() {
            wipe.due = Instant::now();
        }
    };

    // An answering plugin: nothing is pending, nothing is deleted.
    node.dra.look_after_plugins().await;
    assert!(node.dra.plugins.usable(DRIVER));
    assert!(node.dra.wipes().is_empty());
    assert_eq!(node.slices().await.len(), 3);

    // The plugin stops answering: the wipe is scheduled, and called off when it is back.
    let socket = node.root.join("plugins").join(format!("{DRIVER}.sock"));
    node.servers.pop().unwrap().abort();
    std::fs::remove_file(&socket).unwrap();
    node.dra.look_after_plugins().await;
    assert!(!node.dra.plugins.usable(DRIVER));
    let due = node.dra.wipes()[DRIVER].due;
    assert!(due > Instant::now() + WIPING_DELAY - Duration::from_secs(5));
    assert_eq!(node.slices().await.len(), 3);

    node.servers.push(serve(&socket, plugin.clone()));
    node.dra.look_after_plugins().await;
    assert!(node.dra.wipes().is_empty());

    // It stays away: when the delay has passed, the driver's slices on this node go.
    node.servers.pop().unwrap().abort();
    std::fs::remove_file(&socket).unwrap();
    node.dra.look_after_plugins().await;
    due_now(&node);
    node.dra.look_after_plugins().await;
    let mut left = node.slices().await;
    left.sort();
    assert_eq!(left, ["other-driver", "other-node"]);
    assert!(node.dra.wipes().is_empty());

    // A deregistered driver is treated the same.
    node.slice("mine", DRIVER, NODE).await;
    node.dra.deregister(DRIVER, &socket);
    assert!(node.dra.wipes().contains_key(DRIVER));
    due_now(&node);
    node.dra.look_after_plugins().await;
    assert_eq!(node.slices().await.len(), 2);
}

#[tokio::test]
async fn a_rolling_update_of_a_driver_keeps_it_usable() {
    let mut node = Node::new();
    let old = node.plugin().await;
    let new = FakePlugin::new(DRIVER, &["v1.DRAPlugin"]);
    let new_socket = node.root.join("plugins").join("new.sock");
    node.servers.push(serve(&new_socket, new.clone()));
    node.dra
        .register(DRIVER, &new_socket, &new.versions)
        .await
        .unwrap();

    node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    assert_eq!(
        (old.prepare_calls().len(), new.prepare_calls().len()),
        (0, 1)
    );

    // The new one dies before the old one is gone: the old one serves again.
    node.servers.pop().unwrap().abort();
    std::fs::remove_file(&new_socket).unwrap();
    node.dra.look_after_plugins().await;
    assert!(node.dra.plugins.usable(DRIVER));
    assert!(node.dra.wipes().is_empty());
    node.dra.unprepare(&pod(POD_UID)).await.unwrap();
    assert_eq!(
        (old.unprepare_calls().len(), new.unprepare_calls().len()),
        (1, 0)
    );
}

#[tokio::test]
async fn plugins_register_through_the_registration_directory() {
    let mut node = Node::new();
    node.create(
        NODES,
        None,
        json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": NODE}}),
    )
    .await;
    let csi = Arc::new(Csi::new(
        node.api.clone(),
        Clock::starting_at(1_700_000_000),
        node.root.clone(),
        NODE,
        None,
        Arc::default(),
    ));
    let registry = node.root.join("plugins_registry");
    let good = FakePlugin::new(DRIVER, &["v1beta1.DRAPlugin", "v1.DRAPlugin"]);
    let too_new = FakePlugin::new("new.example.com", &["v2.DRAPlugin"]);
    let badly_named = FakePlugin::new("bad/name", &["v1.DRAPlugin"]);
    node.servers
        .push(serve(&registry.join("good-reg.sock"), good.clone()));
    node.servers
        .push(serve(&registry.join("too-new-reg.sock"), too_new.clone()));
    node.servers
        .push(serve(&registry.join("bad-reg.sock"), badly_named.clone()));
    let dra = node.dra.clone();
    let registrar = tokio::spawn(async move { csi.run(&[&dra]).await });

    eventually("every plugin hears of its registration", async || {
        good.registration().is_some()
            && too_new.registration().is_some()
            && badly_named.registration().is_some()
    })
    .await;
    assert_eq!(
        good.registration().unwrap(),
        pluginregistration::RegistrationStatus {
            plugin_registered: true,
            error: String::new(),
        }
    );
    let refused = too_new.registration().unwrap();
    assert!(!refused.plugin_registered);
    assert!(
        refused
            .error
            .contains("none of services supported by the plugin"),
        "{}",
        refused.error
    );
    let refused = badly_named.registration().unwrap();
    assert!(!refused.plugin_registered);
    assert!(
        refused.error.contains("invalid DRA driver name"),
        "{}",
        refused.error
    );

    // The plugin serves where it registered, and is called in the version it lists first.
    let registered = node.dra.plugins.get(DRIVER).unwrap();
    assert_eq!(registered.endpoint, registry.join("good-reg.sock"));
    node.claim(CLAIM, &[DRIVER], &[POD_UID]).await;
    node.dra.prepare(&pod(POD_UID)).await.unwrap();
    assert_eq!(good.beta_calls.load(Ordering::Relaxed), 1);
    assert!(node.dra.plugins.get("new.example.com").is_err());

    // The socket disappears, and the driver with it.
    std::fs::remove_file(registry.join("good-reg.sock")).unwrap();
    eventually("the driver is deregistered", async || {
        node.dra.plugins.get(DRIVER).is_err()
    })
    .await;
    assert!(node.dra.wipes().contains_key(DRIVER));
    registrar.abort();
}
