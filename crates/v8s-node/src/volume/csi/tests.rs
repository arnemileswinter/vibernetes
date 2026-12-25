//! The CSI side against a driver that runs in the test: a gRPC server on a unix socket
//! in the plugin registry that records every call.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicU32, Ordering};

use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tonic::codegen::Service;
use tonic::{Request, Response};

use super::pluginregistration::registration_server::{Registration, RegistrationServer};
use super::v1::node_server::{Node as NodeService, NodeServer};
use super::v1::node_service_capability::rpc::Type as Rpc;
use super::v1::volume_capability::AccessType;
use super::v1::volume_capability::access_mode::Mode;
use super::*;
use crate::api::{CSI_NODES, PERSISTENT_VOLUME_CLAIMS, PODS};
use crate::node::Allocatable;
use crate::pod::tests::Api;
use crate::volume::VolumeManager;
use v8s_api::client::Patch;

const DRIVER: &str = "csi.example.com";
const NODE: &str = "node-1";

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

/// Stands in for SHA-256: tests need distinct, repeatable names, not real digests.
fn digest(data: &[u8]) -> [u8; 32] {
    let mut state = 0xcbf2_9ce4_8422_2325_u64;
    let mut out = [0; 32];
    for (index, byte) in data.iter().chain(&[0; 32]).enumerate() {
        state = (state ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        out[index % 32] ^= state.to_le_bytes()[index % 8];
    }
    out
}

fn hex(data: &str) -> String {
    digest(data.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Debug, Clone, PartialEq)]
enum Call {
    Stage(v1::NodeStageVolumeRequest),
    Unstage(v1::NodeUnstageVolumeRequest),
    Publish(v1::NodePublishVolumeRequest),
    Unpublish(v1::NodeUnpublishVolumeRequest),
    Expand(v1::NodeExpandVolumeRequest),
}

impl Call {
    fn name(&self) -> &'static str {
        match self {
            Self::Stage(_) => "stage",
            Self::Unstage(_) => "unstage",
            Self::Publish(_) => "publish",
            Self::Unpublish(_) => "unpublish",
            Self::Expand(_) => "expand",
        }
    }
}

struct FakeDriver {
    plugin_type: &'static str,
    name: &'static str,
    versions: Vec<String>,
    capabilities: Vec<Rpc>,
    calls: Mutex<Vec<Call>>,
    /// The call of this name fails with this code, until taken back.
    failing: Mutex<Option<(&'static str, Code)>>,
    registration: Mutex<Option<pluginregistration::RegistrationStatus>>,
}

impl FakeDriver {
    fn new(capabilities: &[Rpc]) -> Arc<Self> {
        Arc::new(Self {
            plugin_type: "CSIPlugin",
            name: DRIVER,
            versions: vec!["1.0.0".to_owned()],
            capabilities: capabilities.to_vec(),
            calls: Mutex::new(Vec::new()),
            failing: Mutex::new(None),
            registration: Mutex::new(None),
        })
    }

    fn record(&self, call: Call) -> Result<(), tonic::Status> {
        if let Some((name, code)) = *self.failing.lock().unwrap()
            && name == call.name()
        {
            return Err(tonic::Status::new(code, "the driver was told to fail"));
        }
        self.calls.lock().unwrap().push(call);
        Ok(())
    }

    fn fail(&self, failing: Option<(&'static str, Code)>) {
        *self.failing.lock().unwrap() = failing;
    }

    /// The calls since the last look.
    fn take_calls(&self) -> Vec<Call> {
        std::mem::take(&mut self.calls.lock().unwrap())
    }

    fn take_names(&self) -> Vec<&'static str> {
        self.take_calls().iter().map(Call::name).collect()
    }

    fn registered(&self) -> Option<pluginregistration::RegistrationStatus> {
        self.registration.lock().unwrap().clone()
    }
}

type Answer<T> = Result<Response<T>, tonic::Status>;

#[tonic::async_trait]
impl NodeService for FakeDriver {
    async fn node_stage_volume(
        &self,
        request: Request<v1::NodeStageVolumeRequest>,
    ) -> Answer<v1::NodeStageVolumeResponse> {
        self.record(Call::Stage(request.into_inner()))?;
        Ok(Response::new(v1::NodeStageVolumeResponse {}))
    }

    async fn node_unstage_volume(
        &self,
        request: Request<v1::NodeUnstageVolumeRequest>,
    ) -> Answer<v1::NodeUnstageVolumeResponse> {
        self.record(Call::Unstage(request.into_inner()))?;
        Ok(Response::new(v1::NodeUnstageVolumeResponse {}))
    }

    /// Leaves a directory where a mount would be, and a file where a device would be.
    async fn node_publish_volume(
        &self,
        request: Request<v1::NodePublishVolumeRequest>,
    ) -> Answer<v1::NodePublishVolumeResponse> {
        let request = request.into_inner();
        self.record(Call::Publish(request.clone()))?;
        let block = matches!(
            request.volume_capability.and_then(|c| c.access_type),
            Some(AccessType::Block(_))
        );
        if block {
            std::fs::write(&request.target_path, b"").unwrap();
        } else {
            std::fs::create_dir_all(&request.target_path).unwrap();
        }
        Ok(Response::new(v1::NodePublishVolumeResponse {}))
    }

    async fn node_unpublish_volume(
        &self,
        request: Request<v1::NodeUnpublishVolumeRequest>,
    ) -> Answer<v1::NodeUnpublishVolumeResponse> {
        let request = request.into_inner();
        self.record(Call::Unpublish(request.clone()))?;
        let target = Path::new(&request.target_path);
        if target.is_dir() {
            std::fs::remove_dir_all(target).unwrap();
        } else if target.exists() {
            std::fs::remove_file(target).unwrap();
        }
        Ok(Response::new(v1::NodeUnpublishVolumeResponse {}))
    }

    async fn node_get_volume_stats(
        &self,
        request: Request<v1::NodeGetVolumeStatsRequest>,
    ) -> Answer<v1::NodeGetVolumeStatsResponse> {
        let request = request.into_inner();
        if !self.capabilities.contains(&Rpc::GetVolumeStats) {
            return Err(tonic::Status::unimplemented("no volume stats"));
        }
        if !Path::new(&request.volume_path).exists() {
            return Err(tonic::Status::not_found("nothing is published there"));
        }
        let usage = |unit: v1::volume_usage::Unit, available, total, used| v1::VolumeUsage {
            available,
            total,
            used,
            unit: unit.into(),
        };
        Ok(Response::new(v1::NodeGetVolumeStatsResponse {
            usage: vec![
                usage(v1::volume_usage::Unit::Bytes, 70, 100, 30),
                usage(v1::volume_usage::Unit::Inodes, 9, 10, 1),
            ],
        }))
    }

    async fn node_get_volume_health(
        &self,
        _: Request<v1::NodeGetVolumeHealthRequest>,
    ) -> Answer<v1::NodeGetVolumeHealthResponse> {
        Err(tonic::Status::unimplemented("no volume health"))
    }

    async fn node_get_storage_health(
        &self,
        _: Request<v1::NodeGetStorageHealthRequest>,
    ) -> Answer<v1::NodeGetStorageHealthResponse> {
        Err(tonic::Status::unimplemented("no storage health"))
    }

    async fn node_expand_volume(
        &self,
        request: Request<v1::NodeExpandVolumeRequest>,
    ) -> Answer<v1::NodeExpandVolumeResponse> {
        let request = request.into_inner();
        let capacity_bytes = request.capacity_range.map_or(0, |r| r.required_bytes);
        self.record(Call::Expand(request))?;
        Ok(Response::new(v1::NodeExpandVolumeResponse {
            capacity_bytes,
        }))
    }

    async fn node_get_capabilities(
        &self,
        _: Request<v1::NodeGetCapabilitiesRequest>,
    ) -> Answer<v1::NodeGetCapabilitiesResponse> {
        let capabilities = self
            .capabilities
            .iter()
            .map(|rpc| v1::NodeServiceCapability {
                r#type: Some(v1::node_service_capability::Type::Rpc(
                    v1::node_service_capability::Rpc {
                        r#type: i32::from(*rpc),
                    },
                )),
            })
            .collect();
        Ok(Response::new(v1::NodeGetCapabilitiesResponse {
            capabilities,
        }))
    }

    async fn node_get_info(
        &self,
        _: Request<v1::NodeGetInfoRequest>,
    ) -> Answer<v1::NodeGetInfoResponse> {
        Ok(Response::new(v1::NodeGetInfoResponse {
            node_id: "driver-node-id".to_owned(),
            max_volumes_per_node: 16,
            accessible_topology: Some(v1::Topology {
                segments: HashMap::from([(
                    "topology.csi.example.com/zone".to_owned(),
                    "z1".to_owned(),
                )]),
            }),
        }))
    }
}

#[tonic::async_trait]
impl Registration for FakeDriver {
    async fn get_info(
        &self,
        _: Request<pluginregistration::InfoRequest>,
    ) -> Answer<pluginregistration::PluginInfo> {
        Ok(Response::new(pluginregistration::PluginInfo {
            r#type: self.plugin_type.to_owned(),
            name: self.name.to_owned(),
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

/// Serves the driver's node and registration services on `socket`.
fn serve(socket: &Path, driver: Arc<FakeDriver>) {
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let node = NodeServer::from_arc(driver.clone());
    let registration = RegistrationServer::from_arc(driver);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (node, registration) = (node.clone(), registration.clone());
            let service = hyper::service::service_fn(move |request: hyper::Request<Incoming>| {
                let (mut node, mut registration) = (node.clone(), registration.clone());
                async move {
                    if request.uri().path().starts_with("/pluginregistration.") {
                        registration.call(request).await
                    } else {
                        node.call(request).await
                    }
                }
            });
            tokio::spawn(async move {
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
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
    api: Arc<Api>,
    root: PathBuf,
    csi: Arc<Csi>,
    in_use: Arc<VolumesInUse>,
    registrar: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(registrar) = &self.registrar {
            registrar.abort();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Node {
    async fn new() -> Self {
        let clock = Clock::starting_at(1_700_000_000);
        let root = std::env::temp_dir().join(format!(
            "v8s-csi-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let api = Arc::new(Api::new(clock));
        let node = Self {
            csi: Arc::new(Csi::new(
                api.clone(),
                clock,
                root.clone(),
                NODE,
                Some(digest),
                Arc::default(),
            )),
            api,
            root,
            in_use: Arc::default(),
            registrar: None,
        };
        node.create(
            NODES,
            None,
            json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": NODE}}),
        )
        .await;
        node
    }

    /// An agent started again on the same directory.
    fn restart(&mut self) {
        if let Some(registrar) = self.registrar.take() {
            registrar.abort();
        }
        self.in_use = Arc::default();
        self.csi = Arc::new(Csi::new(
            self.api.clone(),
            Clock::starting_at(1_700_000_000),
            self.root.clone(),
            NODE,
            Some(digest),
            self.in_use.clone(),
        ));
    }

    /// A node with a registered driver of these capabilities.
    async fn with_driver(capabilities: &[Rpc]) -> (Self, Arc<FakeDriver>) {
        let mut node = Self::new().await;
        node.restart();
        let driver = FakeDriver::new(capabilities);
        serve(&node.socket("driver.sock"), driver.clone());
        node.register().await;
        (node, driver)
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.root.join("plugins_registry").join(name)
    }

    async fn register(&mut self) {
        let csi = self.csi.clone();
        self.registrar = Some(tokio::spawn(async move { csi.run(&[]).await }));
        let csi = self.csi.clone();
        eventually("the driver registers", async || {
            csi.drivers.client(DRIVER).is_ok()
        })
        .await;
    }

    async fn create(
        &self,
        resource: v8s_api::ident::GroupVersionResource,
        namespace: Option<&str>,
        body: Value,
    ) {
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

    async fn get(&self, target: &ResourceRef) -> Value {
        self.api.get(target).await.unwrap().decode().unwrap()
    }

    async fn csi_driver(&self, spec: Value) {
        self.create(
            CSI_DRIVERS,
            None,
            json!({"apiVersion": "storage.k8s.io/v1", "kind": "CSIDriver",
                "metadata": {"name": DRIVER}, "spec": spec}),
        )
        .await;
    }

    async fn pod(&self, name: &str, security: Value) -> Pod {
        let body = json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "namespace": "default"},
            "spec": {"nodeName": NODE, "serviceAccountName": "builder",
                "securityContext": security,
                "containers": [{"name": "a", "image": "busybox:1"}]}});
        self.api
            .create(
                &ResourceScope::namespaced(PODS, "default"),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap()
            .decode()
            .unwrap()
    }

    /// What the attach/detach controller leaves once the node reports the volume in use.
    async fn attach(&self, volume_handle: &str, status: Value) {
        let unique = unique_volume_name(DRIVER, volume_handle);
        let target = ResourceRef::cluster(NODES, NODE).subresource("status");
        let reported = &self.get(&ResourceRef::cluster(NODES, NODE)).await["status"];
        let mut in_use = reported["volumesInUse"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let mut attached = reported["volumesAttached"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        in_use.push(json!(unique));
        attached.push(json!({"name": unique, "devicePath": ""}));
        let patch = json!({"status": {"volumesInUse": in_use, "volumesAttached": attached}});
        self.api
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        let name = format!("csi-{}", hex(&format!("{volume_handle}{DRIVER}{NODE}")));
        self.create(
            VOLUME_ATTACHMENTS,
            None,
            json!({"apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttachment",
                "metadata": {"name": name},
                "spec": {"attacher": DRIVER, "nodeName": NODE,
                    "source": {"persistentVolumeName": "pv"}},
                "status": status}),
        )
        .await;
    }
}

fn volume(name: &str, spec: Value) -> PersistentVolume {
    let mut body = json!({"metadata": {"name": name}, "spec": {
        "accessModes": ["ReadWriteOnce"],
        "capacity": {"storage": "1Gi"},
        "csi": {"driver": DRIVER, "volumeHandle": "vol-1", "fsType": "ext4",
            "volumeAttributes": {"tier": "fast"}},
    }});
    v8s_api_merge(&mut body["spec"], spec);
    serde_json::from_value(body).unwrap()
}

fn v8s_api_merge(target: &mut Value, patch: Value) {
    let (Value::Object(target), Value::Object(patch)) = (target, patch) else {
        return;
    };
    for (key, value) in patch {
        match (target.get_mut(&key), value) {
            (Some(current @ Value::Object(_)), value @ Value::Object(_)) => {
                v8s_api_merge(current, value);
            }
            (_, value) => {
                target.insert(key, value);
            }
        }
    }
}

fn claim(status: Value) -> PersistentVolumeClaim {
    let mut body = json!({"metadata": {"name": "data", "namespace": "default"},
        "spec": {"volumeName": "pv"}});
    body["status"] = status;
    serde_json::from_value(body).unwrap()
}

fn bound() -> PersistentVolumeClaim {
    claim(json!({"phase": "Bound"}))
}

const NO_ATTACH: &str = r#"{"attachRequired": false}"#;

fn spec(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn uid(pod: &Pod) -> &str {
    pod.metadata.uid.as_deref().unwrap()
}

#[tokio::test]
async fn drivers_register_through_their_sockets_and_leave_with_them() {
    let mut node = Node::new().await;
    let driver = FakeDriver::new(&[]);
    let device_plugin = Arc::new(FakeDriver {
        plugin_type: "DevicePlugin",
        name: "gpu.example.com",
        ..Arc::into_inner(FakeDriver::new(&[])).unwrap()
    });
    let too_new = Arc::new(FakeDriver {
        name: "new.example.com",
        versions: vec!["2.0.0".to_owned()],
        ..Arc::into_inner(FakeDriver::new(&[])).unwrap()
    });
    // Sockets that are there before the agent starts are found like later ones.
    serve(&node.socket("driver.sock"), driver.clone());
    serve(&node.socket("gpu.sock"), device_plugin.clone());
    node.register().await;
    serve(&node.socket("nested/new.sock"), too_new.clone());

    eventually("every plugin is answered", async || {
        driver.registered().is_some()
            && device_plugin.registered().is_some()
            && too_new.registered().is_some()
    })
    .await;
    assert_eq!(
        driver.registered().unwrap(),
        pluginregistration::RegistrationStatus {
            plugin_registered: true,
            error: String::new(),
        }
    );
    let refused = device_plugin.registered().unwrap();
    assert!(!refused.plugin_registered);
    assert!(
        refused
            .error
            .contains("no handler registered for plugin type: DevicePlugin")
    );
    let refused = too_new.registered().unwrap();
    assert!(!refused.plugin_registered, "{refused:?}");
    assert!(node.csi.drivers.client("new.example.com").is_err());

    let object = node.get(&ResourceRef::cluster(NODES, NODE)).await;
    let csi_node = node.get(&ResourceRef::cluster(CSI_NODES, NODE)).await;
    assert_eq!(
        object["metadata"]["annotations"]["csi.volume.kubernetes.io/nodeid"],
        r#"{"csi.example.com":"driver-node-id"}"#
    );
    assert_eq!(
        object["metadata"]["labels"]["topology.csi.example.com/zone"],
        "z1"
    );
    assert_eq!(
        csi_node["metadata"]["ownerReferences"],
        json!([{"apiVersion": "v1", "kind": "Node", "name": NODE,
            "uid": object["metadata"]["uid"]}])
    );
    assert_eq!(
        csi_node["spec"]["drivers"],
        json!([{"name": DRIVER, "nodeID": "driver-node-id",
            "topologyKeys": ["topology.csi.example.com/zone"],
            "allocatable": {"count": 16}}])
    );

    std::fs::remove_file(node.socket("driver.sock")).unwrap();
    let csi = node.csi.clone();
    eventually("the driver is deregistered", async || {
        csi.drivers.client(DRIVER).is_err()
    })
    .await;
    eventually("the driver leaves the CSINode", async || {
        node.get(&ResourceRef::cluster(CSI_NODES, NODE)).await["spec"]["drivers"] == json!([])
    })
    .await;
    eventually("the node id leaves the Node", async || {
        node.get(&ResourceRef::cluster(NODES, NODE)).await["metadata"]["annotations"]
            ["csi.volume.kubernetes.io/nodeid"]
            .is_null()
    })
    .await;
    let pod = node.pod("p", json!({})).await;
    node.csi_driver(spec(NO_ATTACH)).await;
    let error = node
        .csi
        .set_up_persistent(&pod, &volume("pv", json!({})), &bound(), false, None)
        .await
        .unwrap_err();
    assert!(matches!(error, CsiError::NotRegistered(_)), "{error}");
}

#[tokio::test]
async fn an_attached_volume_is_staged_once_and_published_per_pod() {
    let (node, driver) = Node::with_driver(&[Rpc::StageUnstageVolume]).await;
    let pod = node.pod("p", json!({})).await;
    node.create(
        SECRETS,
        Some("storage"),
        json!({"apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": "stage", "namespace": "storage"}, "data": {"key": "c3RhZ2U="}}),
    )
    .await;
    node.attach(
        "vol-1",
        json!({"attached": true, "attachmentMetadata": {"lun": "3"}}),
    )
    .await;
    let pv = volume(
        "pv",
        json!({"mountOptions": ["noatime"],
            "csi": {"nodeStageSecretRef": {"namespace": "storage", "name": "stage"}}}),
    );

    let mounted = node
        .csi
        .set_up_persistent(&pod, &pv, &bound(), true, None)
        .await
        .unwrap();

    let global = node
        .root
        .join("plugins/kubernetes.io/csi")
        .join(DRIVER)
        .join(hex("vol-1"));
    let staging = global.join("globalmount");
    let pod_volume = node
        .root
        .join("pods")
        .join(uid(&pod))
        .join("volumes/kubernetes.io~csi/pv");
    let target = pod_volume.join("mount");
    assert_eq!(
        mounted,
        Mounted {
            relabel: false,
            path: target.clone(),
            block: false,
            volume_handle: "vol-1".to_owned(),
            refresh_in: None,
            growth: None,
        }
    );
    let capability = v1::VolumeCapability {
        access_mode: Some(v1::volume_capability::AccessMode {
            mode: i32::from(Mode::SingleNodeWriter),
        }),
        access_type: Some(AccessType::Mount(v1::volume_capability::MountVolume {
            fs_type: "ext4".to_owned(),
            mount_flags: vec!["noatime".to_owned()],
            volume_mount_group: String::new(),
        })),
    };
    let context = HashMap::from([("lun".to_owned(), "3".to_owned())]);
    let attributes = HashMap::from([("tier".to_owned(), "fast".to_owned())]);
    assert_eq!(
        driver.take_calls(),
        [
            Call::Stage(v1::NodeStageVolumeRequest {
                volume_id: "vol-1".to_owned(),
                publish_context: context.clone(),
                staging_target_path: staging.to_string_lossy().into_owned(),
                volume_capability: Some(capability.clone()),
                secrets: HashMap::from([("key".to_owned(), "stage".to_owned())]),
                volume_context: attributes.clone(),
            }),
            Call::Publish(v1::NodePublishVolumeRequest {
                volume_id: "vol-1".to_owned(),
                publish_context: context,
                staging_target_path: staging.to_string_lossy().into_owned(),
                target_path: target.to_string_lossy().into_owned(),
                volume_capability: Some(capability),
                readonly: true,
                secrets: HashMap::new(),
                volume_context: attributes,
            }),
        ]
    );
    let attachment = format!("csi-{}", hex(&format!("vol-1{DRIVER}{NODE}")));
    let record = format!(
        "{{\"attachmentID\":\"{attachment}\",\"driverName\":\"{DRIVER}\",\"nodeName\":\"{NODE}\",\
         \"specVolID\":\"pv\",\"volumeHandle\":\"vol-1\",\"volumeLifecycleMode\":\"Persistent\"}}\n"
    );
    assert_eq!(
        std::fs::read_to_string(pod_volume.join("vol_data.json")).unwrap(),
        record
    );
    assert_eq!(
        std::fs::read_to_string(global.join("vol_data.json")).unwrap(),
        record
    );
    assert_eq!(
        node.in_use.names(),
        ["kubernetes.io/csi/csi.example.com^vol-1"]
    );

    // A later sync of the pod finds the volume as it is.
    node.csi
        .set_up_persistent(&pod, &pv, &bound(), true, None)
        .await
        .unwrap();
    assert_eq!(driver.take_names(), [] as [&str; 0]);

    node.csi.tear_down_pod(uid(&pod)).await.unwrap();
    assert_eq!(driver.take_names(), ["unpublish", "unstage"]);
    assert!(!pod_volume.exists());
    assert!(!global.exists());
    assert!(node.in_use.names().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_volume_is_in_use_before_it_is_attached_and_not_touched_until_then() {
    let mut node = Node::new().await;
    node.restart();
    let pod = node.pod("p", json!({})).await;
    let pv = volume("pv", json!({}));
    let unique = unique_volume_name(DRIVER, "vol-1");

    let error = node
        .csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap_err();
    assert!(matches!(error, CsiError::NotAttached(_)), "{error}");
    assert_eq!(node.in_use.names(), std::slice::from_ref(&unique));

    // Attached according to the VolumeAttachment, but the node status does not say so.
    node.attach("vol-1", json!({"attached": true})).await;
    let target = ResourceRef::cluster(NODES, NODE).subresource("status");
    let patch = json!({"status": {"volumesAttached": null}});
    node.api
        .patch(
            &target,
            Patch::merge(patch.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let error = node
        .csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap_err();
    assert!(matches!(error, CsiError::NotAttached(_)), "{error}");

    let other = volume("pv2", json!({"csi": {"volumeHandle": "vol-2"}}));
    node.attach(
        "vol-2",
        json!({"attached": false, "attachError": {"message": "the cloud said no"}}),
    )
    .await;
    let error = node
        .csi
        .set_up_persistent(&pod, &other, &bound(), false, None)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "the cloud said no");

    // Giving up on the pod gives up the claim on its volumes.
    node.csi.tear_down_pod(uid(&pod)).await.unwrap();
    assert!(node.in_use.names().is_empty());
}

#[tokio::test]
async fn a_driver_that_does_not_attach_or_stage_is_only_published() {
    let (node, driver) = Node::with_driver(&[]).await;
    node.csi_driver(spec(NO_ATTACH)).await;
    let pod = node.pod("p", json!({})).await;

    node.csi
        .set_up_persistent(&pod, &volume("pv", json!({})), &bound(), false, None)
        .await
        .unwrap();

    let calls = driver.take_calls();
    let [Call::Publish(publish)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    assert_eq!(publish.staging_target_path, "");
    assert!(publish.publish_context.is_empty());
    assert!(node.in_use.names().is_empty());
    let global = node
        .root
        .join("plugins/kubernetes.io/csi")
        .join(DRIVER)
        .join(hex("vol-1"));
    assert!(!global.join("vol_data.json").exists());
    let record: Value = serde_json::from_slice(
        &std::fs::read(
            node.root
                .join("pods")
                .join(uid(&pod))
                .join("volumes/kubernetes.io~csi/pv/vol_data.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(record["attachmentID"], "");

    node.csi.tear_down_pod(uid(&pod)).await.unwrap();
    assert_eq!(driver.take_names(), ["unpublish"]);
    assert!(!global.exists());
}

#[tokio::test]
async fn a_driver_that_can_tells_how_full_its_volumes_are() {
    let (node, _driver) = Node::with_driver(&[Rpc::GetVolumeStats]).await;
    node.csi_driver(spec(NO_ATTACH)).await;
    let pod = node.pod("p", json!({})).await;
    let mounted = node
        .csi
        .set_up_persistent(&pod, &volume("pv", json!({})), &bound(), false, None)
        .await
        .unwrap();

    let usage = node.csi.usage(DRIVER, "vol-1", &mounted.path).await;
    assert_eq!(
        usage.unwrap(),
        Some(Figures {
            available_bytes: 70,
            capacity_bytes: 100,
            used_bytes: 30,
            inodes_free: 9,
            inodes: 10,
            inodes_used: 1,
        })
    );
    let missing = node.root.join("missing");
    assert!(node.csi.usage(DRIVER, "vol-1", &missing).await.is_err());
    assert!(
        node.csi
            .usage("other.example.com", "vol-1", &missing)
            .await
            .is_err()
    );

    let (node, _driver) = Node::with_driver(&[]).await;
    let usage = node.csi.usage(DRIVER, "vol-1", &missing).await;
    assert_eq!(usage.unwrap(), None);
}

#[tokio::test]
async fn what_is_no_pod_uid_reaches_no_driver() {
    let (node, driver) = Node::with_driver(&[Rpc::StageUnstageVolume]).await;
    node.csi_driver(spec(NO_ATTACH)).await;
    let mut pod = node.pod("p", json!({})).await;
    pod.metadata.uid = Some("../../elsewhere".to_owned());
    for mode in ["Filesystem", "Block"] {
        let pv = volume("pv", json!({"volumeMode": mode}));
        let set_up = node
            .csi
            .set_up_persistent(&pod, &pv, &bound(), false, None)
            .await;
        let refused = set_up.unwrap_err().to_string();
        assert!(refused.contains("is not the uid of a pod"), "{refused}");
    }
    node.csi.tear_down_pod(uid(&pod)).await.unwrap_err();
    assert_eq!(driver.take_names(), [] as [&str; 0]);
}

#[tokio::test]
async fn a_block_volume_is_published_as_a_device_of_the_pod() {
    let (node, driver) = Node::with_driver(&[Rpc::StageUnstageVolume]).await;
    node.csi_driver(spec(NO_ATTACH)).await;
    let pod = node.pod("p", json!({})).await;
    let pv = volume("pv", json!({"volumeMode": "Block"}));

    let mounted = node
        .csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap();

    let devices = node.root.join("plugins/kubernetes.io/csi/volumeDevices");
    let device = devices.join("publish/pv").join(uid(&pod));
    assert_eq!(mounted.path, device);
    assert!(mounted.block);
    let calls = driver.take_calls();
    let [Call::Stage(stage), Call::Publish(publish)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    let staging = devices.join("staging/pv");
    assert_eq!(stage.staging_target_path, staging.to_string_lossy());
    assert_eq!(publish.staging_target_path, staging.to_string_lossy());
    assert_eq!(publish.target_path, device.to_string_lossy());
    let block = Some(AccessType::Block(v1::volume_capability::BlockVolume {}));
    assert_eq!(stage.volume_capability.as_ref().unwrap().access_type, block);
    assert_eq!(
        publish.volume_capability.as_ref().unwrap().access_type,
        block
    );
    let pod_link = node
        .root
        .join("pods")
        .join(uid(&pod))
        .join("volumeDevices/kubernetes.io~csi/pv");
    let global_link = devices.join("pv/dev").join(uid(&pod));
    assert_eq!(std::fs::read_link(&pod_link).unwrap(), device);
    assert_eq!(std::fs::read_link(&global_link).unwrap(), device);
    assert!(devices.join("pv/data/vol_data.json").exists());

    node.csi.tear_down_pod(uid(&pod)).await.unwrap();
    assert_eq!(driver.take_names(), ["unpublish", "unstage"]);
    assert!(std::fs::symlink_metadata(&pod_link).is_err());
    assert!(!devices.join("pv").exists());
    assert!(!staging.exists());
}

#[test]
fn the_agent_changes_ownership_only_where_the_policy_says() {
    let rwo: &[String] = &["ReadWriteOnce".to_owned()];
    let rwx: &[String] = &["ReadWriteMany".to_owned()];
    let rwop: &[String] = &["ReadOnlyMany".to_owned(), "ReadWriteOncePod".to_owned()];
    let cases = [
        (
            "no fsGroup",
            "ext4",
            None,
            "ReadWriteOnceWithFSType",
            false,
            Some(rwo),
            false,
        ),
        (
            "policy None",
            "ext4",
            Some(1),
            "None",
            false,
            Some(rwo),
            false,
        ),
        ("read-only", "ext4", Some(1), "File", true, Some(rwo), false),
        ("policy File", "", Some(1), "File", false, Some(rwx), true),
        (
            "no fsType",
            "",
            Some(1),
            "ReadWriteOnceWithFSType",
            false,
            Some(rwo),
            false,
        ),
        (
            "shared volume",
            "ext4",
            Some(1),
            "ReadWriteOnceWithFSType",
            false,
            Some(rwx),
            false,
        ),
        (
            "no access modes",
            "ext4",
            Some(1),
            "ReadWriteOnceWithFSType",
            false,
            Some(&[][..]),
            false,
        ),
        (
            "ReadWriteOnce",
            "ext4",
            Some(1),
            "ReadWriteOnceWithFSType",
            false,
            Some(rwo),
            true,
        ),
        (
            "ReadWriteOncePod",
            "ext4",
            Some(1),
            "ReadWriteOnceWithFSType",
            false,
            Some(rwop),
            true,
        ),
        (
            "inline volume",
            "ext4",
            Some(1),
            "ReadWriteOnceWithFSType",
            false,
            None,
            true,
        ),
    ];
    for (name, fs_type, fs_group, policy, read_only, modes, expected) in cases {
        assert_eq!(
            supports_fs_group(fs_type, fs_group, policy, read_only, modes),
            expected,
            "{name}"
        );
    }
}

#[tokio::test]
async fn the_pods_group_owns_the_volume_or_the_driver_is_asked_to_see_to_it() {
    let gid = rustix::process::getegid().as_raw();
    let security = json!({"fsGroup": gid});
    let group_owned = |path: &Path| {
        let metadata = std::fs::metadata(path).unwrap();
        metadata.gid() == gid && metadata.permissions().mode() & 0o2000 != 0
    };

    let (node, driver) = Node::with_driver(&[]).await;
    node.csi_driver(json!({"attachRequired": false, "fsGroupPolicy": "File"}))
        .await;
    let pod = node.pod("p", security.clone()).await;
    let shared = volume(
        "pv",
        json!({"accessModes": ["ReadWriteMany"], "csi": {"fsType": ""}}),
    );
    let mounted = node
        .csi
        .set_up_persistent(&pod, &shared, &bound(), false, None)
        .await
        .unwrap();
    assert!(group_owned(&mounted.path));
    drop(driver);

    let (node, _driver) = Node::with_driver(&[]).await;
    node.csi_driver(json!({"attachRequired": false, "fsGroupPolicy": "None"}))
        .await;
    let pod = node.pod("p", security.clone()).await;
    let mounted = node
        .csi
        .set_up_persistent(&pod, &volume("pv", json!({})), &bound(), false, None)
        .await
        .unwrap();
    assert!(!group_owned(&mounted.path));

    let (node, driver) = Node::with_driver(&[Rpc::VolumeMountGroup]).await;
    node.csi_driver(json!({"attachRequired": false, "fsGroupPolicy": "File"}))
        .await;
    let pod = node.pod("p", security).await;
    let mounted = node
        .csi
        .set_up_persistent(&pod, &volume("pv", json!({})), &bound(), false, None)
        .await
        .unwrap();
    assert!(!group_owned(&mounted.path));
    let calls = driver.take_calls();
    let [Call::Publish(publish)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    let Some(AccessType::Mount(mount)) = &publish.volume_capability.as_ref().unwrap().access_type
    else {
        panic!("{publish:?}");
    };
    assert_eq!(mount.volume_mount_group, gid.to_string());
}

#[tokio::test]
async fn a_driver_is_told_about_the_pod_and_given_its_tokens_again_and_again() {
    let (node, driver) = Node::with_driver(&[]).await;
    node.csi_driver(json!({"attachRequired": false, "podInfoOnMount": true,
        "requiresRepublish": true,
        "tokenRequests": [{"audience": "vault", "expirationSeconds": 600}, {"audience": ""}]}))
        .await;
    let pod = node.pod("p", json!({})).await;
    let pv = volume("pv", json!({}));

    let mounted = node
        .csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap();
    assert_eq!(mounted.refresh_in, Some(REPUBLISH_PERIOD));
    let calls = driver.take_calls();
    let [Call::Publish(publish)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    let context = &publish.volume_context;
    assert_eq!(context["tier"], "fast");
    assert_eq!(context["csi.storage.k8s.io/pod.name"], "p");
    assert_eq!(context["csi.storage.k8s.io/pod.namespace"], "default");
    assert_eq!(context["csi.storage.k8s.io/pod.uid"], uid(&pod));
    assert_eq!(context["csi.storage.k8s.io/serviceAccount.name"], "builder");
    assert_eq!(context["csi.storage.k8s.io/ephemeral"], "false");
    let tokens: Value =
        serde_json::from_str(&context["csi.storage.k8s.io/serviceAccount.tokens"]).unwrap();
    assert_eq!(tokens["vault"]["token"], "token-builder-1");
    assert_eq!(tokens[""]["token"], "token-builder-2");
    let requests = node.api.token_requests();
    assert_eq!(requests[0].0, "builder");
    assert_eq!(requests[0].1["spec"]["audiences"], json!(["vault"]));
    assert_eq!(requests[0].1["spec"]["expirationSeconds"], 600);
    assert_eq!(requests[0].1["spec"]["boundObjectRef"]["uid"], uid(&pod));
    assert_eq!(requests[1].1["spec"]["audiences"], json!([]));
    assert_eq!(requests[1].1["spec"]["expirationSeconds"], 3600);

    node.csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap();
    assert!(driver.take_calls().is_empty());

    tokio::time::pause();
    tokio::time::advance(REPUBLISH_PERIOD).await;
    tokio::time::resume();
    node.csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap();
    let calls = driver.take_calls();
    let [Call::Publish(again)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    assert_eq!(again.target_path, publish.target_path);
    assert!(
        again.volume_context["csi.storage.k8s.io/serviceAccount.tokens"]
            .contains("token-builder-3")
    );

    node.csi.identity_changed();
    node.csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap();
    let calls = driver.take_calls();
    let [Call::Publish(renewed)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    assert!(
        renewed.volume_context["csi.storage.k8s.io/serviceAccount.tokens"]
            .contains("token-builder-5")
    );
}

#[tokio::test]
async fn tokens_travel_as_secrets_when_the_driver_object_says_so() {
    let (node, driver) = Node::with_driver(&[]).await;
    node.csi_driver(
        json!({"attachRequired": false, "serviceAccountTokenInSecrets": true,
        "tokenRequests": [{"audience": "vault"}]}),
    )
    .await;
    let pod = node.pod("p", json!({})).await;
    node.csi
        .set_up_persistent(&pod, &volume("pv", json!({})), &bound(), false, None)
        .await
        .unwrap();
    let calls = driver.take_calls();
    let [Call::Publish(publish)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    assert!(
        publish
            .secrets
            .contains_key("csi.storage.k8s.io/serviceAccount.tokens")
    );
    assert_eq!(
        publish.volume_context,
        HashMap::from([("tier".to_owned(), "fast".to_owned())])
    );
}

#[tokio::test]
async fn an_inline_volume_lives_and_ends_with_its_pod() {
    let (node, driver) = Node::with_driver(&[Rpc::StageUnstageVolume]).await;
    let pod = node.pod("p", json!({})).await;
    let inline: Volume = serde_json::from_value(json!({"name": "scratch", "csi": {
        "driver": DRIVER, "fsType": "xfs", "volumeAttributes": {"size": "1Gi"},
        "nodePublishSecretRef": {"name": "publish"}}}))
    .unwrap();

    let error = node.csi.set_up_inline(&pod, &inline).await.unwrap_err();
    assert!(error.to_string().contains("no CSIDriver object"), "{error}");
    node.csi_driver(json!({"podInfoOnMount": true})).await;
    let error = node.csi.set_up_inline(&pod, &inline).await.unwrap_err();
    assert!(error.to_string().contains("only supports"), "{error}");

    let target = ResourceRef::cluster(CSI_DRIVERS, DRIVER);
    let patch = json!({"spec": {"volumeLifecycleModes": ["Persistent", "Ephemeral"]}});
    node.api
        .patch(
            &target,
            Patch::merge(patch.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    node.create(
        SECRETS,
        Some("default"),
        json!({"apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": "publish", "namespace": "default"}, "data": {"k": "dg=="}}),
    )
    .await;
    let mounted = node.csi.set_up_inline(&pod, &inline).await.unwrap();

    let calls = driver.take_calls();
    let [Call::Publish(publish)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    assert_eq!(
        publish.volume_id,
        format!("csi-{}", hex(&format!("{}scratch", uid(&pod))))
    );
    assert_eq!(publish.target_path, mounted.path.to_string_lossy());
    assert_eq!(publish.staging_target_path, "");
    assert_eq!(
        publish.secrets,
        HashMap::from([("k".to_owned(), "v".to_owned())])
    );
    assert_eq!(publish.volume_context["size"], "1Gi");
    assert_eq!(
        publish.volume_context["csi.storage.k8s.io/ephemeral"],
        "true"
    );
    assert!(node.in_use.names().is_empty());

    node.csi.tear_down_pod(uid(&pod)).await.unwrap();
    assert_eq!(driver.take_names(), ["unpublish"]);
    assert!(!mounted.path.exists());
}

#[tokio::test]
async fn containers_cannot_write_to_a_read_only_inline_volume() {
    let mut node = Node::new().await;
    let volumes = VolumeManager::new(
        node.api.clone(),
        Clock::starting_at(1_700_000_000),
        node.root.clone(),
        NODE,
        Vec::new(),
        Allocatable {
            cpu_millis: 4000,
            memory_bytes: 4 << 30,
            ephemeral_storage_bytes: 100 << 30,
            pods: 110,
        },
        Some(digest),
    );
    node.csi = volumes.csi();
    serve(&node.socket("driver.sock"), FakeDriver::new(&[]));
    node.register().await;
    node.csi_driver(json!({"volumeLifecycleModes": ["Ephemeral"]}))
        .await;
    let mut pod = node.pod("p", json!({})).await;
    pod.spec = serde_json::from_value(json!({
        "volumes": [
            {"name": "fixed", "csi": {"driver": DRIVER, "readOnly": true}},
            {"name": "scratch", "csi": {"driver": DRIVER}},
        ],
        "containers": [{"name": "a", "image": "busybox:1", "volumeMounts": [
            {"name": "fixed", "mountPath": "/fixed"},
            {"name": "scratch", "mountPath": "/scratch"},
        ]}],
    }))
    .unwrap();

    let mounted = volumes.set_up(&pod).await.unwrap();
    let container = &pod.spec.as_ref().unwrap().containers[0];
    let mounts = volumes
        .container_mounts(&pod, container, &[], &mounted, &BTreeMap::new(), true)
        .unwrap();
    let read_only: Vec<_> = mounts
        .iter()
        .map(|mount| (mount.container_path.as_str(), mount.readonly))
        .collect();
    assert_eq!(read_only, [("/fixed", true), ("/scratch", false)]);
}

#[tokio::test]
async fn a_volume_stays_staged_until_its_last_pod_is_gone() {
    let (node, driver) = Node::with_driver(&[Rpc::StageUnstageVolume]).await;
    node.attach("vol-1", json!({"attached": true})).await;
    let pv = volume("pv", json!({}));
    let first = node.pod("first", json!({})).await;
    let second = node.pod("second", json!({})).await;
    let unique = unique_volume_name(DRIVER, "vol-1");
    let staging = node
        .root
        .join("plugins/kubernetes.io/csi")
        .join(DRIVER)
        .join(hex("vol-1"))
        .join("globalmount");

    for pod in [&first, &second] {
        node.csi
            .set_up_persistent(pod, &pv, &bound(), false, None)
            .await
            .unwrap();
    }
    assert_eq!(
        driver.take_names(),
        ["stage", "publish", "stage", "publish"]
    );

    // A driver that cannot unpublish keeps everything as it is.
    driver.fail(Some(("unpublish", Code::Internal)));
    assert!(node.csi.tear_down_pod(uid(&first)).await.is_err());
    let record = node
        .root
        .join("pods")
        .join(uid(&first))
        .join("volumes/kubernetes.io~csi/pv/vol_data.json");
    assert!(record.exists());
    driver.fail(None);

    node.csi.tear_down_pod(uid(&first)).await.unwrap();
    assert_eq!(driver.take_names(), ["unpublish"]);
    assert!(staging.exists());
    assert_eq!(node.in_use.names(), std::slice::from_ref(&unique));

    // Unstaging fails: the volume stays in use, and the next attempt finishes the work.
    driver.fail(Some(("unstage", Code::Internal)));
    assert!(node.csi.tear_down_pod(uid(&second)).await.is_err());
    assert_eq!(driver.take_names(), ["unpublish"]);
    assert_eq!(node.in_use.names(), [unique]);
    assert!(staging.exists());
    driver.fail(None);

    node.csi.tear_down_pod(uid(&second)).await.unwrap();
    assert_eq!(driver.take_names(), ["unpublish", "unstage"]);
    assert!(!staging.exists());
    assert!(node.in_use.names().is_empty());
}

#[tokio::test]
async fn a_restarted_agent_finds_its_volumes_on_disk() {
    let (mut node, driver) = Node::with_driver(&[Rpc::StageUnstageVolume]).await;
    node.attach("vol-1", json!({"attached": true})).await;
    node.csi_driver(json!({"volumeLifecycleModes": ["Persistent", "Ephemeral"]}))
        .await;
    let pv = volume("pv", json!({}));
    let block = volume(
        "raw",
        json!({"volumeMode": "Block", "csi": {"volumeHandle": "vol-2"}}),
    );
    node.attach("vol-2", json!({"attached": true})).await;
    let inline: Volume =
        serde_json::from_value(json!({"name": "scratch", "csi": {"driver": DRIVER}})).unwrap();
    let pod = node.pod("p", json!({})).await;
    node.csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap();
    node.csi
        .set_up_persistent(&pod, &block, &bound(), false, None)
        .await
        .unwrap();
    node.csi.set_up_inline(&pod, &inline).await.unwrap();
    driver.take_calls();

    node.restart();
    assert_eq!(
        node.in_use.names(),
        [
            unique_volume_name(DRIVER, "vol-1"),
            unique_volume_name(DRIVER, "vol-2"),
        ]
    );
    // The driver's socket is found again before anything is taken down.
    assert!(matches!(
        node.csi.tear_down_pod(uid(&pod)).await,
        Err(CsiError::NotRegistered(_))
    ));
    node.register().await;

    // The pod is still there: setting it up again changes nothing for the driver's mounts.
    node.csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap();
    assert_eq!(driver.take_names(), ["stage", "publish"]);

    node.csi.tear_down_pod(uid(&pod)).await.unwrap();
    let mut names = driver.take_names();
    names.sort_unstable();
    assert_eq!(
        names,
        ["unpublish", "unpublish", "unpublish", "unstage", "unstage"]
    );
    assert!(node.in_use.names().is_empty());
    assert!(
        sub_dirs(
            &node
                .root
                .join("pods")
                .join(uid(&pod))
                .join("volumes/kubernetes.io~csi")
        )
        .is_empty()
    );
}

#[tokio::test]
async fn the_node_grows_a_volume_its_claim_waits_for() {
    let (node, driver) = Node::with_driver(&[Rpc::StageUnstageVolume, Rpc::ExpandVolume]).await;
    node.csi_driver(spec(NO_ATTACH)).await;
    let pod = node.pod("p", json!({})).await;
    let pv = volume("pv", json!({"capacity": {"storage": "2Gi"}}));
    let waiting = json!({"phase": "Bound", "capacity": {"storage": "1Gi"},
        "allocatedResources": {"storage": "2Gi"},
        "allocatedResourceStatuses": {"storage": "NodeResizePending"},
        "conditions": [
            {"type": "FileSystemResizePending", "status": "True"},
            {"type": "Other", "status": "True"}]});
    let body = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "data", "namespace": "default"},
        "spec": {"volumeName": "pv"}, "status": waiting});
    node.create(PERSISTENT_VOLUME_CLAIMS, Some("default"), body)
        .await;
    let target = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS, "default").object("data");

    // A size the driver refuses is final for this claim, and keeps the pod waiting.
    driver.fail(Some(("expand", Code::OutOfRange)));
    let error = node
        .csi
        .set_up_persistent(&pod, &pv, &claim(waiting.clone()), false, None)
        .await
        .unwrap_err();
    assert!(matches!(error, CsiError::Expand(_)), "{error}");
    let status = &node.get(&target).await["status"];
    assert_eq!(
        status["allocatedResourceStatuses"]["storage"],
        "NodeResizeInfeasible"
    );
    assert_eq!(status["capacity"]["storage"], "1Gi");
    let error = status["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|condition| condition["type"] == "NodeResizeError")
        .unwrap();
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("the driver was told to fail")
    );
    driver.fail(None);
    driver.take_calls();

    let mounted = node
        .csi
        .set_up_persistent(&pod, &pv, &claim(waiting), false, None)
        .await
        .unwrap();
    assert_eq!(mounted.growth, Some(Growth::Done));
    let calls = driver.take_calls();
    let [Call::Expand(expand)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    assert_eq!(expand.volume_id, "vol-1");
    assert_eq!(expand.capacity_range.unwrap().required_bytes, 2 << 30);
    assert!(
        expand
            .volume_path
            .ends_with("/volumes/kubernetes.io~csi/pv/mount")
    );
    assert!(expand.staging_target_path.ends_with("/globalmount"));
    let status = &node.get(&target).await["status"];
    assert_eq!(status["capacity"]["storage"], "2Gi");
    assert!(status["allocatedResourceStatuses"].get("storage").is_none());
    assert_eq!(
        status["conditions"],
        json!([{"type": "Other", "status": "True"}])
    );

    // A claim that waits for nothing costs the driver no call.
    node.csi
        .set_up_persistent(&pod, &pv, &bound(), false, None)
        .await
        .unwrap();
    assert!(driver.take_calls().is_empty());
}

#[tokio::test]
async fn whether_the_node_grows_a_volume_is_for_the_claim_to_say() {
    // (name, volume, claim, read only, the size reported after an expansion)
    let cases = [
        (
            "a controller that keeps no record",
            json!({"accessModes": ["ReadWriteOnce"]}),
            json!({"status": {"capacity": {"storage": "1Gi"}}}),
            false,
            Some("2Gi"),
        ),
        (
            "the controller is not done",
            json!({}),
            json!({"status": {"capacity": {"storage": "1Gi"},
                "allocatedResources": {"storage": "2Gi"},
                "allocatedResourceStatuses": {"storage": "ControllerResizeInProgress"}}}),
            false,
            None,
        ),
        (
            "given up",
            json!({}),
            json!({"status": {"capacity": {"storage": "1Gi"},
                "allocatedResources": {"storage": "2Gi"},
                "allocatedResourceStatuses": {"storage": "NodeResizeInfeasible"}}}),
            false,
            None,
        ),
        (
            "for reading only",
            json!({}),
            json!({"status": {"capacity": {"storage": "1Gi"},
                "allocatedResources": {"storage": "2Gi"},
                "allocatedResourceStatuses": {"storage": "NodeResizePending"}}}),
            true,
            None,
        ),
    ];
    for (name, pv_spec, claimed, read_only, reported) in cases {
        let (node, driver) = Node::with_driver(&[Rpc::ExpandVolume]).await;
        node.csi_driver(spec(NO_ATTACH)).await;
        let pod = node.pod("p", json!({})).await;
        let mut pv = volume("pv", pv_spec);
        pv.spec.as_mut().unwrap().capacity =
            serde_json::from_value(json!({"storage": "2Gi"})).unwrap();
        let mut body = json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": "data", "namespace": "default"},
            "spec": {"volumeName": "pv"}});
        v8s_api_merge(&mut body, claimed);
        node.create(PERSISTENT_VOLUME_CLAIMS, Some("default"), body.clone())
            .await;
        let mounted = node
            .csi
            .set_up_persistent(
                &pod,
                &pv,
                &serde_json::from_value(body).unwrap(),
                read_only,
                None,
            )
            .await
            .unwrap();
        let expected: &[&str] = if reported.is_some() {
            &["publish", "expand"]
        } else {
            &["publish"]
        };
        assert_eq!(driver.take_names(), expected, "{name}");
        let growth = match (reported, read_only) {
            (Some(_), _) => Some(Growth::Done),
            (None, true) => Some(Growth::ReadOnly),
            (None, false) => None,
        };
        assert_eq!(mounted.growth, growth, "{name}");
        let target = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS, "default").object("data");
        assert_eq!(
            node.get(&target).await["status"]["capacity"]["storage"],
            reported.unwrap_or("1Gi"),
            "{name}"
        );
    }
}

#[tokio::test]
async fn every_node_of_a_shared_volume_grows_it() {
    let (node, driver) = Node::with_driver(&[Rpc::ExpandVolume]).await;
    node.csi_driver(spec(NO_ATTACH)).await;
    let pod = node.pod("p", json!({})).await;
    let shared = json!({"accessModes": ["ReadWriteMany"]});
    let small = json!({"phase": "Bound", "capacity": {"storage": "1Gi"}});
    node.csi
        .set_up_persistent(
            &pod,
            &volume("pv", shared.clone()),
            &claim(small),
            false,
            None,
        )
        .await
        .unwrap();
    driver.take_calls();

    // Another node was first and has reported the size already.
    let mut pv = volume("pv", shared);
    pv.spec.as_mut().unwrap().capacity = serde_json::from_value(json!({"storage": "2Gi"})).unwrap();
    let grown = json!({"phase": "Bound", "capacity": {"storage": "2Gi"},
        "allocatedResources": {"storage": "2Gi"}});
    for expected in [&["expand"][..], &[]] {
        node.csi
            .set_up_persistent(&pod, &pv, &claim(grown.clone()), false, None)
            .await
            .unwrap();
        assert_eq!(driver.take_names(), expected);
    }
}

#[tokio::test]
async fn drivers_that_can_mount_a_volume_with_its_label() {
    let (node, driver) = Node::with_driver(&[]).await;
    node.csi_driver(spec(r#"{"attachRequired": false, "seLinuxMount": true}"#))
        .await;
    let first = node.pod("first", json!({})).await;
    let second = node.pod("second", json!({})).await;
    let pv = volume("pv", json!({"mountOptions": ["noatime"]}));
    let set_up = async |pod: &Pod, label: &str| {
        let label = Some(label.to_owned()).filter(|label| !label.is_empty());
        node.csi
            .set_up_persistent(pod, &pv, &bound(), false, label)
            .await
    };
    let (own, other) = ("u:r:t:s0:c1,c2", "u:r:t:s0:c3,c4");
    set_up(&first, own).await.unwrap();
    let calls = driver.take_calls();
    let [Call::Publish(publish)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    let access = publish.volume_capability.clone().unwrap().access_type;
    let Some(AccessType::Mount(mount)) = access else {
        panic!("{access:?}");
    };
    let option = "context=\"u:r:t:s0:c1,c2\"";
    assert_eq!(mount.mount_flags, ["noatime", option]);

    for label in [other, ""] {
        let error = set_up(&second, label).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("conflicting SELinux labels of volume pv: {own:?} and {label:?}")
        );
    }
    assert_eq!(driver.take_names(), [] as [&str; 0]);
    set_up(&second, own).await.unwrap();
    node.csi.tear_down_pod(uid(&first)).await.unwrap();
    node.csi.tear_down_pod(uid(&second)).await.unwrap();
    set_up(&second, other).await.unwrap();
}

#[tokio::test]
async fn drivers_that_cannot_mount_with_a_label_are_not_asked_to() {
    let (node, driver) = Node::with_driver(&[]).await;
    node.csi_driver(spec(NO_ATTACH)).await;
    let pv = volume("pv", json!({}));
    for (name, label) in [("first", "u:r:t:s0:c1,c2"), ("second", "u:r:t:s0:c3,c4")] {
        let pod = node.pod(name, json!({})).await;
        node.csi
            .set_up_persistent(&pod, &pv, &bound(), false, Some(label.to_owned()))
            .await
            .unwrap();
    }
    for call in driver.take_calls() {
        assert!(!format!("{call:?}").contains("context="), "{call:?}");
    }
}

#[tokio::test]
async fn a_volume_for_one_pod_is_refused_to_the_next() {
    let (node, driver) = Node::with_driver(&[]).await;
    node.csi_driver(spec(NO_ATTACH)).await;
    let first = node.pod("first", json!({})).await;
    let second = node.pod("second", json!({})).await;
    let pv = volume("pv", json!({"accessModes": ["ReadWriteOncePod"]}));
    let set_up = async |pod: &Pod| {
        node.csi
            .set_up_persistent(pod, &pv, &bound(), false, None)
            .await
    };
    set_up(&first).await.unwrap();
    assert!(matches!(
        set_up(&second).await,
        Err(CsiError::InUseByOtherPod)
    ));
    set_up(&first).await.unwrap();
    node.csi.tear_down_pod(uid(&first)).await.unwrap();
    set_up(&second).await.unwrap();
    assert_eq!(driver.take_names(), ["publish", "unpublish", "publish"]);
}

#[tokio::test]
async fn a_full_node_asks_the_driver_for_its_limit_again() {
    let (node, _driver) = Node::with_driver(&[]).await;
    node.csi_driver(json!({"nodeAllocatableUpdatePeriodSeconds": 3600}))
        .await;
    let csi_node = ResourceRef::cluster(CSI_NODES, NODE);
    eventually("the driver is listed", async || {
        node.get(&csi_node).await["spec"]["drivers"][0]["name"] == DRIVER
    })
    .await;
    let stale = json!({"spec": {"drivers": [
        {"name": DRIVER, "nodeID": "driver-node-id", "topologyKeys": [],
            "allocatable": {"count": 99}}]}});
    node.api
        .patch(
            &csi_node,
            Patch::merge(stale.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let full = json!({"attached": false,
        "attachError": {"message": "no slot is free", "errorCode": 8}});
    node.attach("vol-1", full).await;
    let pod = node.pod("p", json!({})).await;

    let error = node
        .csi
        .set_up_persistent(&pod, &volume("pv", json!({})), &bound(), false, None)
        .await
        .unwrap_err();

    assert!(matches!(error, CsiError::AttachLimit(_)), "{error}");
    let limit = &node.get(&csi_node).await["spec"]["drivers"][0]["allocatable"]["count"];
    assert_eq!(limit, 16);
}

#[test]
fn a_connection_that_breaks_says_nothing_about_the_call() {
    let broken: CsiError = tonic::Status::from_error("the connection was reset".into()).into();
    assert!(!broken.is_final(), "{broken}");
    let answered: CsiError = tonic::Status::unknown("the driver does not know").into();
    assert!(answered.is_final(), "{answered}");
}

#[test]
fn a_driver_object_says_which_kinds_of_volume_its_driver_takes() {
    let with = |modes: Value| -> CSIDriverSpec {
        serde_json::from_value(json!({"volumeLifecycleModes": modes})).unwrap()
    };
    let unset: CSIDriverSpec = serde_json::from_value(json!({})).unwrap();
    let cases = [
        ("no object, persistent", None, PERSISTENT, true),
        ("no object, inline", None, EPHEMERAL, false),
        (
            "default is persistent",
            Some(unset.clone()),
            PERSISTENT,
            true,
        ),
        ("default excludes inline", Some(unset), EPHEMERAL, false),
        (
            "inline listed",
            Some(with(json!(["Ephemeral"]))),
            EPHEMERAL,
            true,
        ),
        (
            "persistent not listed",
            Some(with(json!(["Ephemeral"]))),
            PERSISTENT,
            false,
        ),
        (
            "both",
            Some(with(json!(["Persistent", "Ephemeral"]))),
            PERSISTENT,
            true,
        ),
    ];
    for (name, spec, lifecycle, expected) in cases {
        assert_eq!(
            check_lifecycle(DRIVER, spec.as_ref(), lifecycle).is_ok(),
            expected,
            "{name}"
        );
    }
}

#[tokio::test]
async fn names_shared_with_the_control_plane_and_drivers() {
    assert_eq!(
        unique_volume_name("csi.example.com", "vol/1^a"),
        "kubernetes.io/csi/csi.example.com^vol/1^a"
    );
    let node = Node::new().await;
    assert_eq!(
        node.csi.attachment_name("vol-1", DRIVER).unwrap(),
        format!("csi-{}", hex("vol-1csi.example.comnode-1"))
    );
    assert_eq!(
        node.csi.attachment_name("vol-1", DRIVER).unwrap().len(),
        4 + 64
    );

    let without = Csi::new(
        node.api.clone(),
        Clock::starting_at(0),
        node.root.clone(),
        NODE,
        None,
        Arc::default(),
    );
    assert!(matches!(
        without.attachment_name("vol-1", DRIVER),
        Err(CsiError::NoDigest)
    ));
}
