//! The scheduler against the in-memory API: what it writes when pods and nodes come and go.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, ObjectList, Patch, Result, WatchOptions,
    WatchStream, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_scheduler::{Config, Configuration, run};

pub const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
const NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
const CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumeclaims");
const VOLUMES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumes");
const CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("storage.k8s.io", "v1", "storageclasses");
const EVENTS: GroupVersionResource =
    GroupVersionResource::from_static("events.k8s.io", "v1", "events");
pub const NS: &str = "default";

pub struct Cluster {
    pub client: Arc<dyn Client>,
    scheduler: tokio::task::JoinHandle<()>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        self.scheduler.abort();
    }
}

impl Cluster {
    fn start() -> Self {
        Self::over(Arc::new(FakeClient::new()))
    }

    fn over(client: Arc<dyn Client>) -> Self {
        Self::configured(client, Configuration::default())
    }

    pub fn configured(client: Arc<dyn Client>, configuration: Configuration) -> Self {
        let config = Config {
            configuration,
            ..Config::default()
        };
        let scheduler = tokio::spawn(run(Arc::clone(&client), config));
        Self { client, scheduler }
    }

    async fn create(&self, resource: GroupVersionResource, namespace: Option<&str>, object: Value) {
        let scope = match namespace {
            Some(namespace) => ResourceScope::namespaced(resource, namespace),
            None => ResourceScope::all(resource),
        };
        self.client
            .create(
                &scope,
                Bytes::from(object.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    pub async fn node(&self, name: &str, cpu: &str) {
        self.create(
            NODES,
            None,
            json!({
                "apiVersion": "v1", "kind": "Node",
                "metadata": {"name": name, "labels": {"kubernetes.io/hostname": name}},
                "status": {"allocatable": {"cpu": cpu, "memory": "8Gi", "pods": "10"}},
            }),
        )
        .await;
    }

    pub async fn pod(&self, name: &str, spec: Value) {
        self.create(
            PODS,
            Some(NS),
            json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": spec}),
        )
        .await;
    }

    pub async fn get(&self, name: &str) -> Option<Value> {
        let target = ResourceRef::namespaced(PODS, NS, name);
        match self.client.get(&target).await {
            Ok(object) => Some(serde_json::from_slice(&object.bytes).unwrap()),
            Err(status) if status.is_not_found() => None,
            Err(status) => panic!("{status}"),
        }
    }

    async fn patch(&self, name: &str, patch: Value) {
        let target = ResourceRef::namespaced(PODS, NS, name);
        self.client
            .patch(
                &target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    pub async fn node_of(&self, name: &str) -> String {
        self.get(name).await.map_or_else(String::new, |pod| {
            pod["spec"]["nodeName"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
    }

    /// Waits until the pod is bound and returns its node.
    pub async fn bound(&self, name: &str) -> String {
        for _ in 0..2000 {
            let node = self.node_of(name).await;
            if !node.is_empty() {
                return node;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("pod {name} was not bound: {:?}", self.get(name).await);
    }

    async fn condition(&self, name: &str, kind: &str) -> Option<Value> {
        let pod = self.get(name).await?;
        pod["status"]["conditions"]
            .as_array()?
            .iter()
            .find(|c| c["type"] == kind)
            .cloned()
    }

    /// Waits until the pod is reported unschedulable and returns the message.
    pub async fn unschedulable(&self, name: &str) -> String {
        for _ in 0..200 {
            if let Some(condition) = self.condition(name, "PodScheduled").await {
                assert_eq!(condition["status"], "False");
                return format!(
                    "{}: {}",
                    condition["reason"].as_str().unwrap(),
                    condition["message"].as_str().unwrap()
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("pod {name} got no condition");
    }

    /// `(type, reason, regarding name, note, series count)` of every event.
    pub async fn events(&self) -> Vec<(String, String, String, String, u64)> {
        let scope = ResourceScope::namespaced(EVENTS, NS);
        let list = self
            .client
            .list(&scope, &ListOptions::default())
            .await
            .unwrap();
        list.items
            .iter()
            .map(|event| {
                let event: Value = serde_json::from_slice(&event.bytes).unwrap();
                assert_eq!(event["reportingController"], "default-scheduler");
                let text = |name: &str| event[name].as_str().unwrap().to_owned();
                (
                    text("type"),
                    text("reason"),
                    event["regarding"]["name"].as_str().unwrap().to_owned(),
                    text("note"),
                    event["series"]["count"].as_u64().unwrap_or(1),
                )
            })
            .collect()
    }
}

pub fn cpu(amount: &str) -> Value {
    json!({"containers": [{"name": "c", "image": "img", "resources": {"requests": {"cpu": amount}}}]})
}

pub fn with(mut spec: Value, extra: Value) -> Value {
    for (name, value) in extra.as_object().unwrap() {
        spec[name] = value.clone();
    }
    spec
}

#[tokio::test(start_paused = true)]
async fn a_pod_is_bound_and_the_binding_is_reported() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster.pod("p", cpu("1")).await;
    assert_eq!(cluster.bound("p").await, "n1");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        cluster.events().await,
        [(
            "Normal".to_owned(),
            "Scheduled".to_owned(),
            "p".to_owned(),
            "Successfully assigned default/p to n1".to_owned(),
            1
        )]
    );
}

#[tokio::test(start_paused = true)]
async fn an_unschedulable_pod_is_told_why_and_retried_when_a_node_appears() {
    let cluster = Cluster::start();
    cluster.pod("early", cpu("1")).await;
    assert_eq!(
        cluster.unschedulable("early").await,
        "Unschedulable: no nodes available to schedule pods"
    );

    cluster.node("small", "1").await;
    assert_eq!(cluster.bound("early").await, "small");

    cluster.pod("big", cpu("2")).await;
    let message = "0/1 nodes are available: 1 Insufficient cpu. preemption: 0/1 nodes are \
                   available: 1 Preemption is not helpful for scheduling.";
    assert_eq!(
        cluster.unschedulable("big").await,
        format!("Unschedulable: {message}")
    );
    let condition = cluster.condition("big", "PodScheduled").await.unwrap();
    assert!(condition["lastTransitionTime"].is_string());
    assert!(cluster.events().await.contains(&(
        "Warning".to_owned(),
        "FailedScheduling".to_owned(),
        "big".to_owned(),
        message.to_owned(),
        1
    )));

    cluster.node("large", "4").await;
    assert_eq!(cluster.bound("big").await, "large");
}

#[tokio::test(start_paused = true)]
async fn placements_count_before_the_api_echoes_them() {
    let cluster = Cluster::start();
    cluster.node("n1", "2").await;
    for name in ["a", "b", "c"] {
        cluster.pod(name, cpu("1")).await;
    }
    tokio::time::sleep(Duration::from_secs(30)).await;
    let mut bound = 0;
    for name in ["a", "b", "c"] {
        bound += usize::from(!cluster.node_of(name).await.is_empty());
    }
    assert_eq!(bound, 2);
}

#[tokio::test(start_paused = true)]
async fn a_deleted_pod_makes_room() {
    let cluster = Cluster::start();
    cluster.node("n1", "2").await;
    cluster.pod("first", cpu("2")).await;
    cluster.bound("first").await;
    cluster.pod("second", cpu("2")).await;
    cluster.unschedulable("second").await;
    let target = ResourceRef::namespaced(PODS, NS, "first");
    cluster
        .client
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap();
    assert_eq!(cluster.bound("second").await, "n1");
}

#[tokio::test(start_paused = true)]
async fn repeated_failures_become_one_event_series() {
    let cluster = Cluster::start();
    cluster.node("n1", "1").await;
    cluster.pod("big", cpu("2")).await;
    cluster.unschedulable("big").await;
    // Every relevant change retries the pod; the verdict stays the same.
    for i in 0..3 {
        tokio::time::sleep(Duration::from_secs(20)).await;
        cluster.node(&format!("tiny-{i}"), "1").await;
    }
    tokio::time::sleep(Duration::from_secs(20)).await;
    let events = cluster.events().await;
    assert_eq!(
        events.len(),
        4,
        "one event per distinct message: {events:?}"
    );
    cluster.node("tiny-9", "1").await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    cluster
        .patch("big", json!({"metadata": {"labels": {"touched": "yes"}}}))
        .await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    let events = cluster.events().await;
    let last = events.iter().find(|e| e.3.starts_with("0/5")).unwrap();
    assert_eq!(last.4, 2, "the same verdict twice is a series: {events:?}");
}

#[tokio::test(start_paused = true)]
async fn only_ungated_pods_of_the_default_scheduler_are_placed() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster
        .pod("foreign", with(cpu("1"), json!({"schedulerName": "other"})))
        .await;
    cluster
        .pod(
            "gated",
            with(cpu("1"), json!({"schedulingGates": [{"name": "wait"}]})),
        )
        .await;
    cluster
        .pod(
            "named",
            with(cpu("1"), json!({"schedulerName": "default-scheduler"})),
        )
        .await;
    assert_eq!(cluster.bound("named").await, "n1");
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(cluster.node_of("foreign").await, "");
    assert_eq!(cluster.node_of("gated").await, "");
    assert!(cluster.condition("foreign", "PodScheduled").await.is_none());
    assert!(cluster.condition("gated", "PodScheduled").await.is_none());

    cluster
        .patch("gated", json!({"spec": {"schedulingGates": null}}))
        .await;
    assert_eq!(cluster.bound("gated").await, "n1");
}

#[tokio::test(start_paused = true)]
async fn each_pod_is_placed_by_the_profile_it_names() {
    let configuration = Configuration::parse(
        br#"
apiVersion: kubescheduler.config.k8s.io/v1
kind: KubeSchedulerConfiguration
profiles:
- schedulerName: default-scheduler
- schedulerName: lenient
  plugins:
    multiPoint:
      disabled: [{name: NodeUnschedulable}, {name: DefaultPreemption}]
"#,
        &|_| Err("there are no extenders".to_owned()),
    )
    .unwrap();
    let cluster = Cluster::configured(Arc::new(FakeClient::new()), configuration);
    cluster.node("n1", "4").await;
    let node = ResourceRef::cluster(NODES, "n1");
    let cordon = Patch::merge(json!({"spec": {"unschedulable": true}}).to_string());
    let options = WriteOptions::default();
    cluster.client.patch(&node, cordon, &options).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    cluster.pod("strict", cpu("1")).await;
    let lenient = with(cpu("1"), json!({"schedulerName": "lenient"}));
    cluster.pod("lenient", lenient).await;
    assert_eq!(cluster.bound("lenient").await, "n1");
    let why = cluster.unschedulable("strict").await;
    assert!(why.contains("1 node(s) were unschedulable"), "{why}");
    assert!(why.contains("preemption: "), "{why}");

    let large = with(cpu("9"), json!({"schedulerName": "lenient"}));
    cluster.pod("large", large).await;
    let why = cluster.unschedulable("large").await;
    assert_eq!(
        why,
        "Unschedulable: 0/1 nodes are available: 1 Insufficient cpu."
    );
}

#[tokio::test(start_paused = true)]
async fn node_rules_decide_among_nodes() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster.node("n2", "4").await;
    cluster
        .create(
            NODES,
            None,
            json!({
                "apiVersion": "v1", "kind": "Node",
                "metadata": {"name": "n3", "labels": {"disk": "ssd"}},
                "spec": {"taints": [{"key": "dedicated", "value": "db", "effect": "NoSchedule"}]},
                "status": {"allocatable": {"cpu": "4", "memory": "8Gi", "pods": "10"}},
            }),
        )
        .await;
    cluster
        .pod(
            "selecting",
            with(cpu("1"), json!({"nodeSelector": {"disk": "ssd"}})),
        )
        .await;
    assert_eq!(
        cluster.unschedulable("selecting").await,
        "Unschedulable: 0/3 nodes are available: 1 node(s) had untolerated taint(s), 2 node(s) \
         didn't match Pod's node affinity/selector. preemption: 0/3 nodes are available: 3 \
         Preemption is not helpful for scheduling."
    );
    cluster
        .pod(
            "tolerating",
            with(
                cpu("1"),
                json!({
                    "nodeSelector": {"disk": "ssd"},
                    "tolerations": [{"key": "dedicated", "operator": "Exists", "effect": "NoSchedule"}],
                }),
            ),
        )
        .await;
    assert_eq!(cluster.bound("tolerating").await, "n3");

    // A daemon pod names its node by field.
    cluster
        .pod(
            "daemon",
            with(
                cpu("1"),
                json!({"affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {
                    "nodeSelectorTerms": [{"matchFields": [
                        {"key": "metadata.name", "operator": "In", "values": ["n2"]},
                    ]}],
                }}}}),
            ),
        )
        .await;
    assert_eq!(cluster.bound("daemon").await, "n2");

    // Host ports: the second pod of a pair must go to the other node, the third nowhere.
    let web = || json!({"containers": [{"name": "c", "image": "img", "ports": [{"hostPort": 80, "containerPort": 80}]}]});
    cluster.pod("web-1", web()).await;
    cluster.pod("web-2", web()).await;
    let first = cluster.bound("web-1").await;
    let second = cluster.bound("web-2").await;
    assert_ne!(first, second);
    cluster.pod("web-3", web()).await;
    assert!(
        cluster
            .unschedulable("web-3")
            .await
            .contains("2 node(s) didn't have free ports for the requested pod ports")
    );
}

#[tokio::test(start_paused = true)]
async fn anti_affinity_keeps_replicas_apart() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster.node("n2", "4").await;
    let replica = |name: &str| {
        json!({
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "labels": {"app": "db"}},
            "spec": with(cpu("1"), json!({"affinity": {"podAntiAffinity": {
                "requiredDuringSchedulingIgnoredDuringExecution": [{
                    "labelSelector": {"matchLabels": {"app": "db"}},
                    "topologyKey": "kubernetes.io/hostname",
                }],
            }}})),
        })
    };
    for name in ["db-0", "db-1"] {
        cluster.create(PODS, Some(NS), replica(name)).await;
    }
    assert_ne!(cluster.bound("db-0").await, cluster.bound("db-1").await);
    cluster.create(PODS, Some(NS), replica("db-2")).await;
    assert!(
        cluster
            .unschedulable("db-2")
            .await
            .contains("2 node(s) didn't match pod anti-affinity rules")
    );
}

#[tokio::test(start_paused = true)]
async fn a_pod_waits_for_its_claim() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster.pod("p", mounting("data")).await;
    assert_eq!(
        cluster.unschedulable("p").await,
        "Unschedulable: 0/1 nodes are available: persistentvolumeclaim \"data\" not found. \
         preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling."
    );
    cluster
        .create(VOLUMES, None, volume("pv-1", "", json!({})))
        .await;
    cluster
        .create(
            CLAIMS,
            Some(NS),
            json!({
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {
                    "name": "data",
                    "annotations": {"pv.kubernetes.io/bind-completed": "yes"},
                },
                "spec": {"volumeName": "pv-1"},
            }),
        )
        .await;
    assert_eq!(cluster.bound("p").await, "n1");
}

fn mounting(claim: &str) -> Value {
    with(
        cpu("1"),
        json!({"volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": claim}}]}),
    )
}

fn volume(name: &str, class: &str, spec: Value) -> Value {
    json!({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": name},
        "spec": with(
            json!({"capacity": {"storage": "10Gi"}, "storageClassName": class}),
            spec,
        ),
        "status": {"phase": "Available"},
    })
}

impl Cluster {
    /// A class that waits for the first consumer and an unbound claim `data` of it.
    async fn waiting_claim(&self, provisioner: &str) {
        self.create(
            CLASSES,
            None,
            json!({
                "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
                "metadata": {"name": "local"},
                "provisioner": provisioner,
                "volumeBindingMode": "WaitForFirstConsumer",
            }),
        )
        .await;
        self.create(
            CLAIMS,
            Some(NS),
            json!({
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": "data"},
                "spec": {
                    "storageClassName": "local",
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }),
        )
        .await;
    }

    async fn object(&self, target: &ResourceRef) -> Value {
        serde_json::from_slice(&self.client.get(target).await.unwrap().bytes).unwrap()
    }

    async fn merge(&self, target: &ResourceRef, patch: Value) {
        self.client
            .patch(
                target,
                Patch::merge(patch.to_string()),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    /// What the volume controller does once claim and volume are meant for each other.
    async fn complete_binding(&self, volume: &str) {
        let patch = json!({
            "metadata": {"annotations": {"pv.kubernetes.io/bind-completed": "yes"}},
            "spec": {"volumeName": volume},
        });
        self.merge(&ResourceRef::namespaced(CLAIMS, NS, "data"), patch)
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_claim_that_waits_is_bound_to_a_volume_the_node_reaches() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster.node("n2", "4").await;
    cluster.waiting_claim("kubernetes.io/no-provisioner").await;
    let reachable_from_n2 = json!({"nodeAffinity": {"required": {"nodeSelectorTerms": [{
        "matchExpressions": [
            {"key": "kubernetes.io/hostname", "operator": "In", "values": ["n2"]},
        ],
    }]}}});
    cluster
        .create(VOLUMES, None, volume("pv-n2", "local", reachable_from_n2))
        .await;
    cluster.pod("p", mounting("data")).await;
    tokio::time::sleep(Duration::from_secs(30)).await;

    // The volume is reserved for the claim; the pod waits for the binding to complete.
    let volume = cluster
        .object(&ResourceRef::cluster(VOLUMES, "pv-n2"))
        .await;
    let claim = cluster
        .object(&ResourceRef::namespaced(CLAIMS, NS, "data"))
        .await;
    assert_eq!(volume["spec"]["claimRef"]["name"], "data");
    assert_eq!(volume["spec"]["claimRef"]["namespace"], NS);
    assert_eq!(volume["spec"]["claimRef"]["uid"], claim["metadata"]["uid"]);
    assert_eq!(
        volume["metadata"]["annotations"]["pv.kubernetes.io/bound-by-controller"],
        "yes"
    );
    assert_eq!(cluster.node_of("p").await, "");
    assert!(cluster.condition("p", "PodScheduled").await.is_none());

    cluster.complete_binding("pv-n2").await;
    assert_eq!(cluster.bound("p").await, "n2");
}

#[tokio::test(start_paused = true)]
async fn a_claim_that_waits_is_provisioned_for_the_chosen_node() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster.waiting_claim("example.com/csi").await;
    cluster.pod("p", mounting("data")).await;
    tokio::time::sleep(Duration::from_secs(30)).await;

    let target = ResourceRef::namespaced(CLAIMS, NS, "data");
    let claim = cluster.object(&target).await;
    assert_eq!(
        claim["metadata"]["annotations"]["volume.kubernetes.io/selected-node"],
        "n1"
    );
    assert_eq!(cluster.node_of("p").await, "");

    // The node counts as taken while the pod waits.
    cluster.pod("big", cpu("4")).await;
    assert!(
        cluster
            .unschedulable("big")
            .await
            .contains("1 Insufficient cpu")
    );

    cluster
        .create(VOLUMES, None, volume("pvc-1", "local", json!({})))
        .await;
    cluster.complete_binding("pvc-1").await;
    assert_eq!(cluster.bound("p").await, "n1");
}

#[tokio::test(start_paused = true)]
async fn volumes_that_nobody_is_to_write_are_only_counted_on() {
    let configuration = Configuration::parse(
        br#"
apiVersion: kubescheduler.config.k8s.io/v1
kind: KubeSchedulerConfiguration
profiles:
- plugins:
    preBind:
      disabled: [{name: VolumeBinding}]
"#,
        &|_| Err("there are no extenders".to_owned()),
    )
    .unwrap();
    let cluster = Cluster::configured(Arc::new(FakeClient::new()), configuration);
    cluster.node("n1", "4").await;
    cluster.waiting_claim("kubernetes.io/no-provisioner").await;
    cluster
        .create(VOLUMES, None, volume("pv-1", "local", json!({})))
        .await;
    let other = json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": "other"},
        "spec": {
            "storageClassName": "local",
            "resources": {"requests": {"storage": "1Gi"}},
        },
    });
    cluster.create(CLAIMS, Some(NS), other).await;
    cluster.pod("p", mounting("data")).await;
    assert_eq!(cluster.bound("p").await, "n1");
    let volume = ResourceRef::cluster(VOLUMES, "pv-1");
    assert!(cluster.object(&volume).await["spec"]["claimRef"].is_null());

    cluster.pod("q", mounting("other")).await;
    let why = cluster.unschedulable("q").await;
    assert!(why.contains("persistent volumes to bind"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn failed_provisioning_sends_the_pod_back() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster.waiting_claim("example.com/csi").await;
    cluster.pod("p", mounting("data")).await;
    tokio::time::sleep(Duration::from_secs(30)).await;

    // The provisioner gives up on the node.
    let target = ResourceRef::namespaced(CLAIMS, NS, "data");
    let patch = json!({"metadata": {"annotations": {"volume.kubernetes.io/selected-node": null}}});
    cluster.merge(&target, patch).await;
    assert_eq!(
        cluster.unschedulable("p").await,
        "SchedulerError: running PreBind plugin \"VolumeBinding\": binding volumes: \
         selectedNode annotation reset for PVC \"data\""
    );

    // The next attempt selects the node again.
    tokio::time::sleep(Duration::from_secs(60)).await;
    let claim = cluster.object(&target).await;
    assert_eq!(
        claim["metadata"]["annotations"]["volume.kubernetes.io/selected-node"],
        "n1"
    );
    cluster
        .create(VOLUMES, None, volume("pvc-1", "local", json!({})))
        .await;
    cluster.complete_binding("pvc-1").await;
    assert_eq!(cluster.bound("p").await, "n1");
}

#[tokio::test(start_paused = true)]
async fn volumes_that_do_not_bind_in_time_fail_the_attempt() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster.waiting_claim("example.com/csi").await;
    cluster.pod("p", mounting("data")).await;
    tokio::time::sleep(Duration::from_secs(590)).await;
    assert!(cluster.condition("p", "PodScheduled").await.is_none());
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(
        cluster.unschedulable("p").await,
        "SchedulerError: running PreBind plugin \"VolumeBinding\": binding volumes: timed out \
         waiting for the condition"
    );
    assert_eq!(cluster.node_of("p").await, "");
}

#[tokio::test(start_paused = true)]
async fn a_pod_deleted_while_it_waits_frees_its_volume() {
    let cluster = Cluster::start();
    cluster.node("n1", "4").await;
    cluster.waiting_claim("kubernetes.io/no-provisioner").await;
    cluster
        .create(VOLUMES, None, volume("pv-1", "local", json!({})))
        .await;
    cluster.pod("p", mounting("data")).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    cluster
        .client
        .delete(
            &ResourceRef::namespaced(PODS, NS, "p"),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    // The node is free again and a second pod is not held up by the first one's wait.
    cluster.pod("q", cpu("4")).await;
    assert_eq!(cluster.bound("q").await, "n1");
}

#[tokio::test(start_paused = true)]
async fn a_more_important_pod_preempts() {
    let cluster = Cluster::start();
    cluster.node("n1", "2").await;
    cluster
        .create(
            PODS,
            Some(NS),
            json!({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "victim", "finalizers": ["example.com/hold"]},
                "spec": with(cpu("2"), json!({"priority": 1})),
            }),
        )
        .await;
    cluster.bound("victim").await;
    cluster
        .pod("bystander", with(cpu("2"), json!({"priority": 1})))
        .await;
    cluster.unschedulable("bystander").await;

    cluster
        .pod("urgent", with(cpu("2"), json!({"priority": 1000})))
        .await;
    assert_eq!(
        cluster.unschedulable("urgent").await,
        "Unschedulable: 0/1 nodes are available: 1 Insufficient cpu. preemption: found a \
         potential placement for pod on node n1, preempting 1 victims"
    );
    let urgent = cluster.get("urgent").await.unwrap();
    assert_eq!(urgent["status"]["nominatedNodeName"], "n1");
    let urgent_uid = urgent["metadata"]["uid"].as_str().unwrap().to_owned();

    // The victim is on its way out, marked as disrupted by the scheduler.
    let victim = cluster.get("victim").await.unwrap();
    assert!(victim["metadata"]["deletionTimestamp"].is_string());
    let disruption = cluster
        .condition("victim", "DisruptionTarget")
        .await
        .unwrap();
    assert_eq!(disruption["status"], "True");
    assert_eq!(disruption["reason"], "PreemptionByScheduler");
    assert_eq!(
        disruption["message"],
        "default-scheduler: preempting to accommodate a higher priority pod"
    );
    assert!(cluster.events().await.contains(&(
        "Normal".to_owned(),
        "Preempted".to_owned(),
        "victim".to_owned(),
        format!("Preempted by pod {urgent_uid} on node n1"),
        1
    )));

    // While the victim lingers nobody else is evicted, and the room is kept for the
    // preemptor: the less important pod that was there first does not slip in.
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert_eq!(cluster.node_of("urgent").await, "");
    cluster
        .patch("victim", json!({"metadata": {"finalizers": null}}))
        .await;
    assert_eq!(cluster.bound("urgent").await, "n1");
    assert!(cluster.get("victim").await.is_none());
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert_eq!(cluster.node_of("bystander").await, "");
}

#[tokio::test(start_paused = true)]
async fn a_resize_the_node_put_off_makes_room_and_is_handed_back() {
    let cluster = Cluster::start();
    cluster.node("n1", "2").await;
    for (name, priority) in [("low", 1), ("growing", 1000)] {
        let spec = with(cpu("1"), json!({"priority": priority}));
        cluster.pod(name, spec).await;
        cluster.bound(name).await;
    }
    cluster
        .patch(
            "growing",
            json!({
                "spec": cpu("2"),
                "status": {
                    "conditions": [
                        {"type": "PodResizePending", "status": "True", "reason": "Deferred"},
                    ],
                    "containerStatuses": [{"name": "c", "allocatedResources": {"cpu": "1"}}],
                },
            }),
        )
        .await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    assert!(cluster.get("low").await.is_none());
    let growing = cluster.get("growing").await.unwrap();
    assert!(growing["status"]["nominatedNodeName"].is_null());
    let condition = cluster
        .condition("growing", "SchedulerEvaluationCompleted")
        .await
        .unwrap();
    assert_eq!(condition["status"], "True");
    assert_eq!(condition["reason"], "DeferredPodResize");
    assert_eq!(
        condition["observedGeneration"],
        growing["metadata"]["generation"]
    );
    assert!(cluster.condition("growing", "PodScheduled").await.is_none());
    assert!(
        cluster.events().await.contains(&(
            "Warning".to_owned(),
            "FailedScheduling".to_owned(),
            "growing".to_owned(),
            "0/1 nodes are available: 1 Insufficient cpu. preemption: found potential victims for \
         pod resize on node n1, preempting 1 victims"
                .to_owned(),
            1
        ))
    );
}

#[tokio::test(start_paused = true)]
async fn a_resize_beyond_the_node_evicts_nobody() {
    let cluster = Cluster::start();
    cluster.node("n1", "2").await;
    for (name, priority) in [("low", 1), ("growing", 1000)] {
        let spec = with(cpu("1"), json!({"priority": priority}));
        cluster.pod(name, spec).await;
        cluster.bound(name).await;
    }
    cluster
        .patch(
            "growing",
            json!({
                "spec": cpu("3"),
                "status": {
                    "conditions": [
                        {"type": "PodResizePending", "status": "True", "reason": "Deferred"},
                    ],
                    "containerStatuses": [{"name": "c", "allocatedResources": {"cpu": "1"}}],
                },
            }),
        )
        .await;
    tokio::time::sleep(Duration::from_secs(60)).await;

    assert_eq!(cluster.node_of("low").await, "n1");
    let evaluated = cluster
        .condition("growing", "SchedulerEvaluationCompleted")
        .await;
    assert!(evaluated.is_none());
    let events = cluster.events().await;
    assert!(events.iter().any(|(_, reason, name, note, _)| {
        reason == "FailedScheduling"
            && name == "growing"
            && note
                == "0/1 nodes are available: 1 Insufficient cpu. preemption: 0/1 nodes are \
                    available: 1 Preemption is not helpful for pod resize."
    }));
}

#[tokio::test(start_paused = true)]
async fn a_pod_that_never_preempts_stays_pending() {
    let cluster = Cluster::start();
    cluster.node("n1", "2").await;
    cluster
        .pod("low", with(cpu("2"), json!({"priority": 1})))
        .await;
    cluster.bound("low").await;
    cluster
        .pod(
            "polite",
            with(
                cpu("2"),
                json!({"priority": 1000, "preemptionPolicy": "Never"}),
            ),
        )
        .await;
    assert_eq!(
        cluster.unschedulable("polite").await,
        "Unschedulable: 0/1 nodes are available: 1 Insufficient cpu. preemption: not eligible \
         due to preemptionPolicy=Never."
    );
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(cluster.node_of("low").await, "n1");
}

/// Fails the first bindings, as an API server under pressure might.
struct FailingBinds {
    inner: FakeClient,
    failures_left: AtomicUsize,
}

impl Client for FailingBinds {
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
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
        let fail = self
            .failures_left
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        if fail {
            Box::pin(std::future::ready(Err(Status::service_unavailable(
                "try again",
            ))))
        } else {
            self.inner.create_subresource(target, body, options)
        }
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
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

#[tokio::test(start_paused = true)]
async fn a_failed_binding_is_rolled_back_and_retried() {
    let cluster = Cluster::over(Arc::new(FailingBinds {
        inner: FakeClient::new(),
        failures_left: AtomicUsize::new(2),
    }));
    // The node has room for exactly this pod: a placement that stayed counted after the
    // failure would keep the pod out for good.
    cluster.node("n1", "1").await;
    cluster.pod("p", cpu("1")).await;
    let message = cluster.unschedulable("p").await;
    assert!(
        message.starts_with(
            "SchedulerError: binding rejected: running Bind plugin \"DefaultBinder\": "
        ),
        "{message}"
    );
    assert_eq!(cluster.bound("p").await, "n1");
}

#[tokio::test(start_paused = true)]
async fn pods_bound_by_others_and_finished_pods_are_accounted() {
    let cluster = Cluster::start();
    cluster.node("n1", "2").await;
    cluster
        .create(
            PODS,
            Some(NS),
            json!({
                "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "static"},
                "spec": with(cpu("2"), json!({"nodeName": "n1"})),
            }),
        )
        .await;
    cluster.pod("p", cpu("1")).await;
    assert!(
        cluster
            .unschedulable("p")
            .await
            .contains("1 Insufficient cpu")
    );
    // A pod that ran to completion no longer holds its resources.
    cluster
        .patch("static", json!({"status": {"phase": "Succeeded"}}))
        .await;
    assert_eq!(cluster.bound("p").await, "n1");
}
