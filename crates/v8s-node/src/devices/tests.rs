//! The device manager against plugins that run in the test: gRPC servers on unix
//! sockets that record every call.

use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};

use futures_core::Stream;
use http::uri::PathAndQuery;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tonic::client::Grpc;
use tonic_prost::ProstCodec;

use super::proto::v1beta1::device_plugin_server::{DevicePlugin, DevicePluginServer};
use super::*;
use crate::volume::csi::channel;

const GPU: &str = "example.com/gpu";

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

type Answer<T> = Result<Response<T>, Status>;

struct Devices(mpsc::Receiver<v1beta1::ListAndWatchResponse>);

impl Stream for Devices {
    type Item = Result<v1beta1::ListAndWatchResponse, Status>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.0.poll_recv(context).map(|list| list.map(Ok))
    }
}

#[derive(Default)]
struct FakePlugin {
    options: v1beta1::DevicePluginOptions,
    lists: Mutex<Option<mpsc::Receiver<v1beta1::ListAndWatchResponse>>>,
    /// What the plugin prefers when asked.
    prefers: Vec<String>,
    allocated: Mutex<Vec<Vec<String>>>,
    pre_started: Mutex<Vec<Vec<String>>>,
    refuses: bool,
}

#[tonic::async_trait]
impl DevicePlugin for FakePlugin {
    type ListAndWatchStream = Devices;

    async fn get_device_plugin_options(
        &self,
        _: Request<v1beta1::Empty>,
    ) -> Answer<v1beta1::DevicePluginOptions> {
        Ok(Response::new(self.options))
    }

    async fn list_and_watch(&self, _: Request<v1beta1::Empty>) -> Answer<Devices> {
        let lists = self.lists.lock().unwrap().take();
        lists
            .map(|lists| Response::new(Devices(lists)))
            .ok_or_else(|| Status::unavailable("already watched"))
    }

    async fn get_preferred_allocation(
        &self,
        _: Request<v1beta1::PreferredAllocationRequest>,
    ) -> Answer<v1beta1::PreferredAllocationResponse> {
        Ok(Response::new(v1beta1::PreferredAllocationResponse {
            container_responses: vec![v1beta1::ContainerPreferredAllocationResponse {
                device_i_ds: self.prefers.clone(),
            }],
        }))
    }

    async fn allocate(
        &self,
        request: Request<v1beta1::AllocateRequest>,
    ) -> Answer<v1beta1::AllocateResponse> {
        if self.refuses {
            return Err(Status::internal("out of order"));
        }
        let request = request.into_inner();
        let ids = request.container_requests[0].devices_ids.clone();
        self.allocated.lock().unwrap().push(ids.clone());
        let response = v1beta1::ContainerAllocateResponse {
            envs: [("GPUS".to_owned(), ids.join(","))].into(),
            mounts: vec![v1beta1::Mount {
                container_path: "/usr/lib/gpu".to_owned(),
                host_path: "/opt/gpu/lib".to_owned(),
                read_only: true,
            }],
            devices: vec![v1beta1::DeviceSpec {
                container_path: "/dev/gpu0".to_owned(),
                host_path: format!("/dev/{}", ids[0]),
                permissions: "rw".to_owned(),
            }],
            annotations: [("gpu.example.com/ids".to_owned(), ids.join(","))].into(),
            cdi_devices: vec![v1beta1::CdiDevice {
                name: format!("example.com/gpu={}", ids[0]),
            }],
        };
        Ok(Response::new(v1beta1::AllocateResponse {
            container_responses: vec![response],
        }))
    }

    async fn pre_start_container(
        &self,
        request: Request<v1beta1::PreStartContainerRequest>,
    ) -> Answer<v1beta1::PreStartContainerResponse> {
        let ids = request.into_inner().devices_ids;
        self.pre_started.lock().unwrap().push(ids);
        Ok(Response::new(v1beta1::PreStartContainerResponse {}))
    }
}

fn device(id: &str, healthy: bool, numa: Option<i64>) -> v1beta1::Device {
    v1beta1::Device {
        id: id.to_owned(),
        health: if healthy { "Healthy" } else { "Unhealthy" }.to_owned(),
        topology: numa.map(|id| v1beta1::TopologyInfo {
            nodes: vec![v1beta1::NumaNode { id }],
        }),
    }
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never happened: {what}");
}

struct Node {
    root: PathBuf,
    manager: Arc<DeviceManager>,
    tasks: Vec<AbortHandle>,
}

impl Drop for Node {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Node {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "v8s-devices-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        Self::at(root)
    }

    fn at(root: PathBuf) -> Self {
        let manager = DeviceManager::new(&root);
        Self {
            root,
            manager,
            tasks: Vec::new(),
        }
    }

    /// The same node after its agent restarted.
    fn restarted(mut self) -> Self {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        let root = std::mem::take(&mut self.root);
        Self::at(root)
    }

    fn dir(&self) -> PathBuf {
        self.root.join(DIRECTORY)
    }

    async fn serve_registration(&mut self) {
        let manager = self.manager.clone();
        let serving = tokio::spawn(async move { manager.run().await });
        self.tasks.push(serving.abort_handle());
        let socket = self.dir().join(SOCKET);
        eventually("the registration socket", || socket.exists()).await;
    }

    /// Serves the plugin on a socket in the plugin directory and hands back the way to
    /// send its device lists.
    fn plug(
        &mut self,
        socket: &str,
        mut plugin: FakePlugin,
    ) -> (Arc<FakePlugin>, mpsc::Sender<v1beta1::ListAndWatchResponse>) {
        let (lists, receiver) = mpsc::channel(8);
        plugin.lists = Mutex::new(Some(receiver));
        let plugin = Arc::new(plugin);
        let listener = bind(&self.dir().join(socket)).unwrap();
        let server = DevicePluginServer::from_arc(plugin.clone());
        self.tasks
            .push(tokio::spawn(serve(listener, server)).abort_handle());
        (plugin, lists)
    }

    /// A plugin with these healthy devices, registered and listed.
    async fn with_gpus(
        &mut self,
        ids: &[&str],
        plugin: FakePlugin,
    ) -> (Arc<FakePlugin>, mpsc::Sender<v1beta1::ListAndWatchResponse>) {
        let options = plugin.options;
        let (plugin, lists) = self.plug("gpu.sock", plugin);
        self.manager
            .add(GPU, &self.dir().join("gpu.sock"), Some(options))
            .unwrap();
        let devices = ids.iter().map(|id| device(id, true, None)).collect();
        lists
            .send(v1beta1::ListAndWatchResponse { devices })
            .await
            .unwrap();
        let (manager, wanted) = (self.manager.clone(), ids.len());
        eventually("the devices are listed", || {
            manager.capacity().first().map(|c| c.allocatable) == i64::try_from(wanted).ok()
        })
        .await;
        (plugin, lists)
    }

    fn capacity(&self) -> Vec<(String, i64, i64)> {
        let capacity = self.manager.capacity();
        capacity
            .into_iter()
            .map(|c| (c.resource, c.capacity, c.allocatable))
            .collect()
    }
}

async fn register(node: &Node, request: v1beta1::RegisterRequest) -> Result<(), Status> {
    let channel = channel(&node.dir().join(SOCKET)).unwrap();
    let mut grpc = Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|error| Status::unavailable(error.to_string()))?;
    let codec = ProstCodec::<v1beta1::RegisterRequest, v1beta1::Empty>::default();
    let path = PathAndQuery::from_static("/v1beta1.Registration/Register");
    grpc.unary(Request::new(request), path, codec)
        .await
        .map(drop)
}

fn request(endpoint: &str, resource: &str) -> v1beta1::RegisterRequest {
    v1beta1::RegisterRequest {
        version: "v1beta1".to_owned(),
        endpoint: endpoint.to_owned(),
        resource_name: resource.to_owned(),
        options: None,
    }
}

fn pod(uid: &str, init: &Value, containers: &Value) -> Pod {
    serde_json::from_value(json!({
        "metadata": {"name": uid, "namespace": "ns", "uid": uid},
        "spec": {"initContainers": init, "containers": containers},
    }))
    .unwrap()
}

fn wants(name: &str, gpus: u32) -> Value {
    json!({"name": name, "resources": {"limits": {GPU: gpus.to_string()}}})
}

fn container<'a>(pod: &'a Pod, name: &str) -> &'a Container {
    containers(pod)
        .into_iter()
        .map(|(container, _)| container)
        .find(|container| container.name == name)
        .unwrap()
}

fn ids(node: &Node, pod_uid: &str, container: &str) -> Vec<String> {
    let held = node.manager.held();
    held.into_iter()
        .find(|h| h.pod_uid == pod_uid && h.container == container)
        .map(|h| h.device_ids)
        .unwrap_or_default()
}

#[tokio::test]
async fn a_plugin_registers_on_the_socket_and_its_devices_are_the_nodes_capacity() {
    let mut node = Node::new();
    node.serve_registration().await;
    let (_plugin, lists) = node.plug("gpu.sock", FakePlugin::default());
    register(&node, request("gpu.sock", GPU)).await.unwrap();
    lists
        .send(v1beta1::ListAndWatchResponse {
            devices: vec![
                device("gpu-0", true, Some(0)),
                device("gpu-1", true, Some(1)),
            ],
        })
        .await
        .unwrap();
    let manager = node.manager.clone();
    eventually("two devices", || {
        manager.capacity().first().map(|c| c.allocatable) == Some(2)
    })
    .await;
    assert_eq!(node.capacity(), [(GPU.to_owned(), 2, 2)]);

    lists
        .send(v1beta1::ListAndWatchResponse {
            devices: vec![
                device("gpu-0", true, Some(0)),
                device("gpu-1", false, Some(1)),
            ],
        })
        .await
        .unwrap();
    eventually("one device fell ill", || {
        manager.capacity().first().map(|c| c.allocatable) == Some(1)
    })
    .await;
    assert_eq!(node.capacity(), [(GPU.to_owned(), 2, 1)]);

    // The plugin ends its stream: its devices stay the node's, none can be given out.
    drop(lists);
    eventually("the plugin went away", || {
        manager.capacity().first().map(|c| c.allocatable) == Some(0)
    })
    .await;
    assert_eq!(node.capacity(), [(GPU.to_owned(), 2, 0)]);
}

#[tokio::test]
async fn a_stream_that_ended_is_opened_again_while_the_socket_is_there() {
    let mut node = Node::new();
    let (plugin, lists) = node.with_gpus(&["gpu-0"], FakePlugin::default()).await;
    drop(lists);
    let manager = node.manager.clone();
    eventually("the stream's end is noticed", || {
        manager.capacity().first().map(|c| c.allocatable) == Some(0)
    })
    .await;
    // The device counts, unhealthy, until the plugin lists it again.
    assert_eq!(node.capacity(), [(GPU.to_owned(), 1, 0)]);

    let (again, receiver) = mpsc::channel(8);
    *plugin.lists.lock().unwrap() = Some(receiver);
    again
        .send(v1beta1::ListAndWatchResponse {
            devices: vec![device("gpu-0", true, None), device("gpu-1", true, None)],
        })
        .await
        .unwrap();
    eventually("the plugin is watched again", || {
        manager.capacity().first().map(|c| c.allocatable) == Some(2)
    })
    .await;

    // Without its socket the plugin is gone for good.
    std::fs::remove_file(node.dir().join("gpu.sock")).unwrap();
    drop(again);
    eventually("the plugin is given up", || {
        manager.state().resources[GPU].stopped.is_some()
    })
    .await;
    assert_eq!(node.capacity(), [(GPU.to_owned(), 2, 0)]);
}

#[tokio::test]
async fn registrations_that_cannot_be_served_are_refused() {
    let mut node = Node::new();
    node.serve_registration().await;
    let mut old = request("gpu.sock", GPU);
    old.version = "v1alpha".to_owned();
    for (bad, why) in [
        (old, "version"),
        (request("gpu.sock", "cpu"), "a native resource"),
        (
            request("gpu.sock", "kubernetes.io/gpu"),
            "a reserved domain",
        ),
        (
            request("../gpu.sock", GPU),
            "a socket outside the directory",
        ),
        (request("kubelet.sock", GPU), "the agent's own socket"),
    ] {
        let refused = register(&node, bad).await.unwrap_err();
        assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{why}");
    }
    assert!(node.capacity().is_empty());
}

#[tokio::test]
async fn sockets_left_by_an_earlier_agent_are_removed() {
    let mut node = Node::new();
    std::fs::create_dir_all(node.dir()).unwrap();
    let stale = node.dir().join("old.sock");
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    std::fs::write(node.dir().join("notes"), "kept").unwrap();
    node.serve_registration().await;
    assert!(!stale.exists());
    assert!(node.dir().join("notes").exists());
}

#[tokio::test]
async fn containers_get_their_own_devices_and_what_the_plugin_says_they_need() {
    let mut node = Node::new();
    let (plugin, _lists) = node
        .with_gpus(&["gpu-0", "gpu-1", "gpu-2"], FakePlugin::default())
        .await;
    let first = pod("a", &json!([]), &json!([wants("main", 2)]));
    node.manager
        .admit(&first, &[], &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(ids(&node, "a", "main"), ["gpu-0", "gpu-1"]);
    assert_eq!(*plugin.allocated.lock().unwrap(), [["gpu-0", "gpu-1"]]);

    let got = node
        .manager
        .container_devices(&first, container(&first, "main"))
        .unwrap();
    assert_eq!(got.envs, [("GPUS".to_owned(), "gpu-0,gpu-1".to_owned())]);
    assert_eq!(got.mounts.len(), 1);
    assert_eq!(got.mounts[0].host_path, "/opt/gpu/lib");
    assert!(got.mounts[0].readonly);
    assert_eq!(got.devices[0].host_path, "/dev/gpu-0");
    assert_eq!(got.devices[0].permissions, "rw");
    assert_eq!(
        got.annotations,
        [("gpu.example.com/ids".to_owned(), "gpu-0,gpu-1".to_owned())]
    );
    assert_eq!(got.cdi_devices, ["example.com/gpu=gpu-0"]);

    // Admitting again changes nothing and asks the plugin nothing.
    node.manager
        .admit(&first, &[], &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(plugin.allocated.lock().unwrap().len(), 1);

    let second = pod("b", &json!([]), &json!([wants("main", 2)]));
    let refused = node
        .manager
        .admit(&second, &["a"], &BTreeMap::new())
        .await
        .unwrap_err();
    assert_eq!(
        refused,
        "requested number of devices unavailable for example.com/gpu. Requested: 2, Available: 1"
    );
    // Once the first pod is gone its devices are free.
    node.manager
        .admit(&second, &[], &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(ids(&node, "b", "main"), ["gpu-0", "gpu-1"]);
    assert!(ids(&node, "a", "main").is_empty());
}

#[tokio::test]
async fn the_health_of_held_devices_is_told_in_the_pod_status() {
    let mut node = Node::new();
    let (pokes, mut poked) = mpsc::channel(8);
    node.manager.poke_pods_through(pokes);
    let (_plugin, lists) = node
        .with_gpus(&["gpu-0", "gpu-1", "gpu-2"], FakePlugin::default())
        .await;
    let holder = pod(
        "a",
        &json!([]),
        &json!([wants("main", 2), wants("none", 0)]),
    );
    let other = pod("b", &json!([]), &json!([wants("main", 1)]));
    for pod in [&holder, &other] {
        let admitted = node.manager.admit(pod, &["a"], &BTreeMap::new()).await;
        admitted.unwrap();
    }
    let told = |node: &Node| {
        let status = json!({"containerStatuses": [
            {"name": "main", "image": "", "imageID": "", "ready": true, "restartCount": 0,
             "allocatedResourcesStatus": [
                {"name": GPU, "resources": []},
                {"name": "claim:c", "resources": [{"resourceID": "x", "health": "Healthy"}]}]},
            {"name": "none", "image": "", "imageID": "", "ready": true, "restartCount": 0}]});
        let mut status: PodStatus = serde_json::from_value(status).unwrap();
        node.manager.update_status(&holder, &mut status);
        let mut containers = status.container_statuses.unwrap();
        assert_eq!(containers.remove(1).allocated_resources_status, None);
        serde_json::to_value(containers.remove(0).allocated_resources_status).unwrap()
    };
    let want = |first: &str, second: &str| {
        json!([
            {"name": "claim:c", "resources": [{"resourceID": "x", "health": "Healthy"}]},
            {"name": GPU, "resources": [
                {"resourceID": "gpu-0", "health": first},
                {"resourceID": "gpu-1", "health": second}]}])
    };
    assert_eq!(told(&node), want("Healthy", "Healthy"));
    assert!(poked.try_recv().is_err());

    let list = |devices| v1beta1::ListAndWatchResponse { devices };
    let ill = vec![
        device("gpu-0", true, None),
        device("gpu-1", false, None),
        device("gpu-2", true, None),
    ];
    lists.send(list(ill)).await.unwrap();
    assert_eq!(poked.recv().await.as_deref(), Some("a"));
    assert_eq!(told(&node), want("Healthy", "Unhealthy"));

    // A device the plugin no longer lists, and the plugin gone altogether.
    let fewer = vec![device("gpu-0", true, None), device("gpu-2", true, None)];
    lists.send(list(fewer)).await.unwrap();
    assert_eq!(poked.recv().await.as_deref(), Some("a"));
    assert_eq!(told(&node), want("Healthy", "Unknown"));
    drop(lists);
    let gone = [poked.recv().await.unwrap(), poked.recv().await.unwrap()];
    assert_eq!(gone, ["a", "b"]);
    assert_eq!(told(&node), want("Unhealthy", "Unknown"));
}

#[tokio::test]
async fn a_container_without_its_devices_does_not_start() {
    let mut node = Node::new();
    let _plugged = node.with_gpus(&["gpu-0"], FakePlugin::default()).await;
    let unadmitted = pod(
        "a",
        &json!([]),
        &json!([wants("main", 1), {"name": "plain"}]),
    );
    let refused = node
        .manager
        .container_devices(&unadmitted, container(&unadmitted, "main"))
        .unwrap_err();
    assert_eq!(
        refused,
        "container main holds no devices of example.com/gpu"
    );
    let plain = node
        .manager
        .container_devices(&unadmitted, container(&unadmitted, "plain"))
        .unwrap();
    assert!(plain.envs.is_empty() && plain.cdi_devices.is_empty());
}

#[tokio::test]
async fn devices_of_init_containers_go_on_to_the_containers_that_follow() {
    let mut node = Node::new();
    let _plugged = node
        .with_gpus(&["gpu-0", "gpu-1", "gpu-2"], FakePlugin::default())
        .await;
    let mut sidecar = wants("sidecar", 1);
    sidecar["restartPolicy"] = "Always".into();
    let the_pod = pod(
        "a",
        &json!([wants("setup", 2), sidecar]),
        &json!([wants("main", 2)]),
    );
    node.manager
        .admit(&the_pod, &[], &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(ids(&node, "a", "setup"), ["gpu-0", "gpu-1"]);
    // The sidecar keeps running: its device is its own from then on.
    assert_eq!(ids(&node, "a", "sidecar"), ["gpu-0"]);
    assert_eq!(ids(&node, "a", "main"), ["gpu-1", "gpu-2"]);
}

#[tokio::test]
async fn the_plugins_choice_and_its_wish_to_hear_of_starts_are_honoured() {
    let mut node = Node::new();
    let choosy = FakePlugin {
        options: v1beta1::DevicePluginOptions {
            pre_start_required: true,
            get_preferred_allocation_available: true,
        },
        prefers: vec!["gpu-2".to_owned()],
        ..FakePlugin::default()
    };
    let (plugin, _lists) = node.with_gpus(&["gpu-0", "gpu-1", "gpu-2"], choosy).await;
    let the_pod = pod("a", &json!([]), &json!([wants("main", 1)]));
    node.manager
        .admit(&the_pod, &[], &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(ids(&node, "a", "main"), ["gpu-2"]);
    node.manager
        .pre_start(&the_pod, container(&the_pod, "main"))
        .await
        .unwrap();
    assert_eq!(*plugin.pre_started.lock().unwrap(), [["gpu-2"]]);
}

#[tokio::test]
async fn a_plugin_that_refuses_keeps_the_pod_out() {
    let mut node = Node::new();
    let broken = FakePlugin {
        refuses: true,
        ..FakePlugin::default()
    };
    let _plugged = node.with_gpus(&["gpu-0"], broken).await;
    let the_pod = pod("a", &json!([]), &json!([wants("main", 1)]));
    let refused = node
        .manager
        .admit(&the_pod, &[], &BTreeMap::new())
        .await
        .unwrap_err();
    assert!(refused.contains("refused to allocate"), "{refused}");
    assert!(node.manager.held().is_empty());
}

#[tokio::test]
async fn allocations_outlive_the_agent() {
    let mut node = Node::new();
    let _plugged = node
        .with_gpus(&["gpu-0", "gpu-1"], FakePlugin::default())
        .await;
    let the_pod = pod("a", &json!([]), &json!([wants("main", 1)]));
    node.manager
        .admit(&the_pod, &[], &BTreeMap::new())
        .await
        .unwrap();
    assert!(node.dir().join(checkpoint::FILE).exists());

    let node = node.restarted();
    assert_eq!(ids(&node, "a", "main"), ["gpu-0"]);
    // The plugin has not come back: the resource is the node's, with nothing to give.
    assert_eq!(node.capacity(), [(GPU.to_owned(), 0, 0)]);
    let got = node
        .manager
        .container_devices(&the_pod, container(&the_pod, "main"))
        .unwrap();
    assert_eq!(got.cdi_devices, ["example.com/gpu=gpu-0"]);
    // The pod that runs keeps its device; another finds none.
    node.manager
        .admit(&the_pod, &[], &BTreeMap::new())
        .await
        .unwrap();
    let other = pod("b", &json!([]), &json!([wants("main", 1)]));
    let refused = node
        .manager
        .admit(&other, &["a"], &BTreeMap::new())
        .await
        .unwrap_err();
    assert!(refused.ends_with("Requested: 1, Available: 0"), "{refused}");
}

#[tokio::test]
async fn an_unreadable_checkpoint_is_set_aside() {
    let node = Node::new();
    std::fs::create_dir_all(node.dir()).unwrap();
    std::fs::write(node.dir().join(checkpoint::FILE), "not json").unwrap();
    let node = node.restarted();
    assert!(node.manager.held().is_empty());
    assert!(!node.dir().join(checkpoint::FILE).exists());
    assert!(node.dir().join("device-allocations.unreadable").exists());
}

#[tokio::test(start_paused = true)]
async fn a_plugin_that_stays_away_leaves_the_resource_at_zero() {
    let node = Node::new();
    {
        let mut state = node.manager.state();
        let known = state.resources.entry(GPU.to_owned()).or_default();
        known.devices.insert(
            "gpu-0".to_owned(),
            Device {
                healthy: true,
                numa_nodes: Vec::new(),
            },
        );
        known.stopped = Some(Instant::now());
    }
    assert_eq!(node.capacity(), [(GPU.to_owned(), 1, 0)]);
    tokio::time::advance(STOP_GRACE).await;
    assert_eq!(node.capacity(), [(GPU.to_owned(), 0, 0)]);
}

#[tokio::test]
async fn devices_come_from_the_numa_nodes_asked_for_where_they_are() {
    let mut node = Node::new();
    let (_plugin, lists) = node.with_gpus(&["gpu-0"], FakePlugin::default()).await;
    let devices = vec![
        device("gpu-0", true, Some(0)),
        device("gpu-1", true, Some(1)),
        device("gpu-2", true, Some(1)),
    ];
    lists
        .send(v1beta1::ListAndWatchResponse { devices })
        .await
        .unwrap();
    let manager = node.manager.clone();
    eventually("the devices are listed", || {
        manager.capacity().first().map(|c| c.allocatable) == Some(3)
    })
    .await;

    let two = pod("a", &json!([]), &json!([wants("main", 2)]));
    let hints = node
        .manager
        .hints("a", container(&two, "main"), &[0b01, 0b10, 0b11]);
    let hints: Vec<Vec<(Option<Mask>, bool)>> = hints
        .into_iter()
        .map(|hints| {
            hints
                .unwrap()
                .iter()
                .map(|h| (h.nodes, h.preferred))
                .collect()
        })
        .collect();
    assert_eq!(hints, [[(Some(0b10), true), (Some(0b11), false)]]);

    let on_one: BTreeMap<String, Mask> = [("main".to_owned(), 0b10)].into();
    node.manager.admit(&two, &[], &on_one).await.unwrap();
    assert_eq!(ids(&node, "a", "main"), ["gpu-1", "gpu-2"]);
    // Where it has its devices is all a placed container says.
    let hints = node
        .manager
        .hints("a", container(&two, "main"), &[0b01, 0b10, 0b11]);
    assert_eq!(hints[0].as_ref().unwrap()[0].nodes, Some(0b10));
}
