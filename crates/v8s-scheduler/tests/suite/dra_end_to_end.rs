//! The scheduler against the in-memory API, for pods with ResourceClaims: what it writes
//! to the claims and when it binds.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{Client, DeleteOptions, Patch, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_scheduler::{Config, Configuration, Connection, run};

const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
const NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
const CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaims");
const SLICES: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceslices");
const CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "deviceclasses");
const NS: &str = "default";
const DRIVER: &str = "gpu.example.com";

struct Cluster {
    client: Arc<dyn Client>,
    scheduler: tokio::task::JoinHandle<()>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        self.scheduler.abort();
    }
}

impl Cluster {
    /// Nodes `n1` and `n2`, the class `gpu`, and on `n1` the devices `gpu-0`… with
    /// these extra fields.
    async fn start(devices: usize, device: Value) -> Self {
        Self::configured("", devices, device).await
    }

    /// As [`Cluster::start`], with the plugins of the only profile set so.
    async fn configured(plugins: &str, devices: usize, device: Value) -> Self {
        let file = format!(
            "apiVersion: kubescheduler.config.k8s.io/v1\nkind: KubeSchedulerConfiguration\n\
             profiles: [{{plugins: {{{plugins}}}}}]"
        );
        let no_extenders = |_: Connection| Err("there are no extenders".to_owned());
        let config = Config {
            configuration: Configuration::parse(file.as_bytes(), &no_extenders).unwrap(),
            ..Config::default()
        };
        let client: Arc<dyn Client> = Arc::new(FakeClient::new());
        let scheduler = tokio::spawn(run(Arc::clone(&client), config));
        let cluster = Self { client, scheduler };
        for name in ["n1", "n2"] {
            let node = json!({
                "apiVersion": "v1", "kind": "Node", "metadata": {"name": name},
                "status": {"allocatable": {"cpu": "4", "memory": "8Gi", "pods": "10"}},
            });
            cluster.create(NODES, None, node).await;
        }
        let class = json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass",
            "metadata": {"name": "gpu"}, "spec": {},
        });
        cluster.create(CLASSES, None, class).await;
        let devices: Value = (0..devices)
            .map(|index| {
                let mut device = device.clone();
                device["name"] = format!("gpu-{index}").into();
                device
            })
            .collect();
        let slice = json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceSlice",
            "metadata": {"name": "n1-gpus"},
            "spec": {
                "driver": DRIVER, "nodeName": "n1", "devices": devices,
                "pool": {"name": "n1", "generation": 1, "resourceSliceCount": 1},
            },
        });
        cluster.create(SLICES, None, slice).await;
        cluster
    }

    async fn create(&self, resource: GroupVersionResource, namespace: Option<&str>, object: Value) {
        let scope = match namespace {
            Some(namespace) => ResourceScope::namespaced(resource, namespace),
            None => ResourceScope::all(resource),
        };
        let body = Bytes::from(object.to_string());
        let options = WriteOptions::default();
        self.client.create(&scope, body, &options).await.unwrap();
    }

    /// A claim for one device of the class and a pod that uses it.
    async fn pod_with_claim(&self, pod: &str, claim: &str) {
        let object = json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": claim},
            "spec": {"devices": {"requests": [
                {"name": "gpu", "exactly": {"deviceClassName": "gpu"}},
            ]}},
        });
        self.create(CLAIMS, Some(NS), object).await;
        self.pod(pod, claim).await;
    }

    async fn pod(&self, pod: &str, claim: &str) {
        let object = json!({
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": pod},
            "spec": {
                "containers": [{"name": "c", "image": "img"}],
                "resourceClaims": [{"name": "gpu", "resourceClaimName": claim}],
            },
        });
        self.create(PODS, Some(NS), object).await;
    }

    async fn claim(&self, claim: &str, requests: Value) {
        let object = json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": claim}, "spec": {"devices": {"requests": requests}},
        });
        self.create(CLAIMS, Some(NS), object).await;
    }

    async fn pod_naming(&self, pod: &str, claims: impl Iterator<Item = String>) {
        let claims: Value = claims
            .enumerate()
            .map(|(index, claim)| json!({"name": format!("c{index}"), "resourceClaimName": claim}))
            .collect();
        let object = json!({
            "apiVersion": "v1", "kind": "Pod", "metadata": {"name": pod},
            "spec": {"containers": [{"name": "c", "image": "img"}], "resourceClaims": claims},
        });
        self.create(PODS, Some(NS), object).await;
    }

    /// A pod with a claim of its own for one device of the class.
    async fn pods_with_claims(&self, pods: &[(&str, &str)]) {
        for (pod, claim) in pods {
            self.pod_with_claim(pod, claim).await;
        }
    }

    /// Has `n1` say that it applies what a pod's status says the pod's devices take.
    async fn declare_extra_resources(&self) {
        let target = ResourceRef::cluster(NODES, "n1").subresource("status");
        let features =
            json!({"status": {"declaredFeatures": ["DRAExtraNodeAllocatableResources"]}});
        let options = WriteOptions::default();
        let patch = Patch::merge(features.to_string());
        self.client.patch(&target, patch, &options).await.unwrap();
    }

    async fn get(&self, resource: GroupVersionResource, name: &str) -> Value {
        let target = ResourceRef::namespaced(resource, NS, name);
        serde_json::from_slice(&self.client.get(&target).await.unwrap().bytes).unwrap()
    }

    async fn patch_claim_status(&self, name: &str, status: Value) {
        let target = ResourceRef::namespaced(CLAIMS, NS, name).subresource("status");
        let patch = Patch::merge(json!({"status": status}).to_string());
        let options = WriteOptions::default();
        self.client.patch(&target, patch, &options).await.unwrap();
    }

    /// Waits until `done` says so of the object.
    async fn eventually(
        &self,
        resource: GroupVersionResource,
        name: &str,
        done: impl Fn(&Value) -> bool,
    ) -> Value {
        for _ in 0..8000 {
            let object = self.get(resource.clone(), name).await;
            if done(&object) {
                return object;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{name} stays {}", self.get(resource, name).await);
    }

    async fn bound(&self, pod: &str) -> String {
        let bound = |pod: &Value| pod["spec"]["nodeName"].is_string();
        let pod = self.eventually(PODS, pod, bound).await;
        pod["spec"]["nodeName"].as_str().unwrap().to_owned()
    }

    /// Waits until the pod is reported as not scheduled and returns why.
    async fn not_scheduled(&self, pod: &str, reason: &str) -> String {
        let condition = |pod: &Value| {
            let conditions = pod["status"]["conditions"].as_array()?;
            let condition = conditions.iter().find(|c| c["type"] == "PodScheduled")?;
            (condition["reason"] == reason).then(|| condition["message"].clone())
        };
        let pod = self
            .eventually(PODS, pod, |pod| condition(pod).is_some())
            .await;
        condition(&pod).unwrap().as_str().unwrap().to_owned()
    }
}

#[tokio::test(start_paused = true)]
async fn a_claim_is_allocated_and_reserved_before_the_pod_is_bound() {
    let cluster = Cluster::start(1, json!({})).await;
    cluster.pod_with_claim("p", "c").await;
    assert_eq!(cluster.bound("p").await, "n1");
    let claim = cluster.get(CLAIMS, "c").await;
    let pod = cluster.get(PODS, "p").await;
    assert_eq!(
        claim["metadata"]["finalizers"],
        json!(["resource.kubernetes.io/delete-protection"])
    );
    let allocation = &claim["status"]["allocation"];
    assert_eq!(
        allocation["devices"]["results"],
        json!([{"request": "gpu", "driver": DRIVER, "pool": "n1", "device": "gpu-0"}])
    );
    assert_eq!(
        allocation["nodeSelector"]["nodeSelectorTerms"][0]["matchFields"],
        json!([{"key": "metadata.name", "operator": "In", "values": ["n1"]}])
    );
    assert!(allocation["allocationTimestamp"].is_string());
    assert_eq!(
        claim["status"]["reservedFor"],
        json!([{"resource": "pods", "name": "p", "uid": pod["metadata"]["uid"]}])
    );

    // A second pod may share the claim, and goes where its devices are.
    cluster.pod("q", "c").await;
    assert_eq!(cluster.bound("q").await, "n1");
    let claim = cluster.get(CLAIMS, "c").await;
    assert_eq!(claim["status"]["reservedFor"].as_array().unwrap().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_pod_can_name_very_many_claims() {
    let cluster = Cluster::start(1, json!({})).await;
    cluster.claim("empty", json!([])).await;
    let same = std::iter::repeat_n("empty".to_owned(), 25_000);
    cluster.pod_naming("one", same).await;
    cluster.bound("one").await;
    let claim = cluster.get(CLAIMS, "empty").await;
    assert_eq!(claim["status"]["reservedFor"].as_array().unwrap().len(), 1);

    let names = || (0..1500).map(|index| format!("e{index}"));
    for name in names() {
        cluster.claim(&name, json!([])).await;
    }
    cluster.pod_naming("each", names()).await;
    cluster.bound("each").await;

    let requests: Value = (0..32)
        .map(|index| json!({"name": format!("r{index}"), "exactly": {"deviceClassName": "gpu"}}))
        .collect();
    let names = || (0..64).map(|index| format!("r{index}"));
    for name in names() {
        cluster.claim(&name, requests.clone()).await;
    }
    cluster.pod_naming("much", names()).await;
    let why = cluster.not_scheduled("much", "Unschedulable").await;
    assert!(
        why.contains("are 4160 together, more than the limit of 4096"),
        "{why}"
    );
    cluster.pod_with_claim("p", "c").await;
    assert_eq!(cluster.bound("p").await, "n1");
}

#[tokio::test(start_paused = true)]
async fn what_the_filter_did_not_look_at_is_not_allocated() {
    let off = "filter: {disabled: [{name: DynamicResources}]}";
    let cluster = Cluster::configured(off, 1, json!({})).await;
    cluster.pod_with_claim("p", "c").await;
    assert_eq!(
        cluster.not_scheduled("p", "SchedulerError").await,
        "running Reserve plugin \"DynamicResources\": claim allocation not found for node"
    );
}

#[tokio::test(start_paused = true)]
async fn claims_nobody_is_to_write_stay_as_they_are() {
    let off = "preBind: {disabled: [{name: DynamicResources}]}";
    let cluster = Cluster::configured(off, 1, json!({})).await;
    cluster.pod_with_claim("p", "c").await;
    assert_eq!(cluster.bound("p").await, "n1");
    let claim = cluster.get(CLAIMS, "c").await;
    assert!(claim["status"]["allocation"].is_null());

    // Its device counts as taken all the same.
    cluster.pod_with_claim("q", "d").await;
    let why = cluster.not_scheduled("q", "Unschedulable").await;
    assert!(why.contains("cannot allocate all claims"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn a_device_goes_to_one_claim_at_a_time() {
    let cluster = Cluster::start(1, json!({})).await;
    cluster.pod_with_claim("p", "c").await;
    assert_eq!(cluster.bound("p").await, "n1");
    cluster.pod_with_claim("q", "d").await;
    assert_eq!(
        cluster.not_scheduled("q", "Unschedulable").await,
        "0/2 nodes are available: 2 cannot allocate all claims. preemption: 0/2 nodes are \
         available: 2 Preemption is not helpful for scheduling."
    );
    // What the claim's controller does when its pod is gone.
    let target = ResourceRef::namespaced(PODS, NS, "p");
    let options = DeleteOptions::default();
    cluster.client.delete(&target, &options).await.unwrap();
    let freed = json!({"allocation": null, "reservedFor": null});
    cluster.patch_claim_status("c", freed).await;
    assert_eq!(cluster.bound("q").await, "n1");
}

#[tokio::test(start_paused = true)]
async fn pods_wait_for_the_binding_conditions_of_their_devices() {
    let device = json!({
        "bindingConditions": ["Attached"],
        "bindingFailureConditions": ["AttachFailed"],
        "bindsToNode": true,
    });
    let cluster = Cluster::start(1, device).await;
    cluster.pod_with_claim("p", "c").await;
    let reserved = |claim: &Value| claim["status"]["reservedFor"].is_array();
    let claim = cluster.eventually(CLAIMS, "c", reserved).await;
    let result = &claim["status"]["allocation"]["devices"]["results"][0];
    assert_eq!(result["bindingConditions"], json!(["Attached"]));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(cluster.get(PODS, "p").await["spec"]["nodeName"].is_null());

    let attached = json!({"devices": [{
        "driver": DRIVER, "pool": "n1", "device": "gpu-0",
        "conditions": [{"type": "Attached", "status": "True"}],
    }]});
    cluster.patch_claim_status("c", attached).await;
    assert_eq!(cluster.bound("p").await, "n1");
}

#[tokio::test(start_paused = true)]
async fn a_device_that_fails_to_bind_sends_the_pod_back() {
    let device = json!({
        "bindingConditions": ["Attached"],
        "bindingFailureConditions": ["AttachFailed"],
    });
    let cluster = Cluster::start(1, device).await;
    cluster.pod_with_claim("p", "c").await;
    let reserved = |claim: &Value| claim["status"]["reservedFor"].is_array();
    cluster.eventually(CLAIMS, "c", reserved).await;
    let failed = json!({"devices": [{
        "driver": DRIVER, "pool": "n1", "device": "gpu-0",
        "conditions": [{
            "type": "AttachFailed", "status": "True", "reason": "NoCable", "message": "unplugged",
        }],
    }]});
    cluster.patch_claim_status("c", failed).await;
    assert_eq!(
        cluster.not_scheduled("p", "SchedulerError").await,
        "running PreBind plugin \"DynamicResources\": device binding failed: claim=c, \
         reason=NoCable, message=\"unplugged\""
    );
    // The failed devices are given up, so that the next attempt can take others. That one may
    // follow at once and allocate again; what the driver said of the devices goes only with them.
    let released = |claim: &Value| claim["status"]["devices"].is_null();
    cluster.eventually(CLAIMS, "c", released).await;
    assert!(cluster.get(PODS, "p").await["spec"]["nodeName"].is_null());
}

#[tokio::test(start_paused = true)]
async fn devices_that_never_become_ready_time_out() {
    let cluster = Cluster::start(1, json!({"bindingConditions": ["Attached"]})).await;
    cluster.pod_with_claim("p", "c").await;
    assert_eq!(
        cluster.not_scheduled("p", "SchedulerError").await,
        "running PreBind plugin \"DynamicResources\": device binding timeout"
    );
}

#[tokio::test(start_paused = true)]
async fn extended_resources_are_served_by_devices() {
    let cluster = Cluster::start(2, json!({})).await;
    let class = json!({
        "apiVersion": "resource.k8s.io/v1", "kind": "DeviceClass",
        "metadata": {"name": "accelerator"},
        "spec": {"extendedResourceName": "example.com/gpu"},
    });
    cluster.create(CLASSES, None, class).await;
    let pod = json!({
        "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"},
        "spec": {"containers": [{
            "name": "c", "image": "img",
            "resources": {"requests": {"example.com/gpu": "2"}},
        }]},
    });
    cluster.create(PODS, Some(NS), pod).await;
    assert_eq!(cluster.bound("p").await, "n1");
    let pod = cluster.get(PODS, "p").await;
    let status = &pod["status"]["extendedResourceClaimStatus"];
    assert_eq!(
        status["requestMappings"],
        json!([{
            "containerName": "c", "resourceName": "example.com/gpu",
            "requestName": "container-0-request-0",
        }])
    );
    let name = status["resourceClaimName"].as_str().unwrap();
    assert!(name.starts_with("p-extended-resources-"), "{name}");
    let claim = cluster.get(CLAIMS, name).await;
    let metadata = &claim["metadata"];
    assert_eq!(
        metadata["annotations"]["resource.kubernetes.io/extended-resource-claim"],
        "true"
    );
    assert_eq!(
        metadata["ownerReferences"][0]["uid"],
        pod["metadata"]["uid"]
    );
    assert_eq!(
        claim["spec"]["devices"]["requests"],
        json!([{"name": "container-0-request-0", "exactly": {
            "deviceClassName": "accelerator", "allocationMode": "ExactCount", "count": 2,
        }}])
    );
    let devices: Vec<_> = claim["status"]["allocation"]["devices"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["device"].as_str().unwrap())
        .collect();
    assert_eq!(devices, ["gpu-0", "gpu-1"]);
    assert_eq!(
        claim["status"]["reservedFor"][0]["uid"],
        pod["metadata"]["uid"]
    );
}

#[tokio::test(start_paused = true)]
async fn a_claim_that_cannot_be_judged_ends_the_attempt_and_is_tried_again() {
    // A list of twice the one before it, thirty times over.
    let mut doubled = "v29 == v29".to_owned();
    for level in (1..30).rev() {
        let within = level - 1;
        doubled = format!("cel.bind(v{level}, [v{within}, v{within}], {doubled})");
    }
    let doubled = format!("cel.bind(v0, ['x', 'x'], {doubled})");
    let cluster = Cluster::start(1, json!({})).await;
    for (name, expression, reason) in [
        (
            "missing",
            "device.attributes[\"none\"].size == 1",
            "no such key: size",
        ),
        ("doubled", &*doubled, "actual cost limit exceeded"),
        (
            "repeated",
            "device.driver.matches('(a{1000}){15}')",
            "invalid repeat count",
        ),
        (
            "precise",
            "'%.99999999f'.format([1.0]) == ''",
            "memory limit exceeded",
        ),
    ] {
        let object = json!({
            "apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaim",
            "metadata": {"name": name},
            "spec": {"devices": {"requests": [{"name": "gpu", "exactly": {
                "deviceClassName": "gpu",
                "selectors": [{"cel": {"expression": expression}}],
            }}]}},
        });
        cluster.create(CLAIMS, Some(NS), object).await;
        cluster.pod(name, name).await;
        let why = cluster.not_scheduled(name, "SchedulerError").await;
        assert!(
            why.starts_with("running \"DynamicResources\" filter plugin: "),
            "{why}"
        );
        assert!(why.contains("CEL runtime error"), "{why}");
        assert!(why.contains(reason), "{why}");
    }
    cluster.pod_with_claim("p", "c").await;
    cluster.bound("p").await;
}

#[tokio::test(start_paused = true)]
async fn what_devices_take_of_the_node_is_written_and_counted() {
    let device =
        json!({"nodeAllocatableResources": {"cpu": {"mapping": {"deviceMultiplier": "2"}}}});
    let cluster = Cluster::start(3, device).await;
    cluster.pod_with_claim("p", "c").await;
    let why = cluster.not_scheduled("p", "Unschedulable").await;
    assert!(
        why.contains("node does not declare the DRAExtraNodeAllocatableResources feature"),
        "{why}"
    );
    cluster.declare_extra_resources().await;
    assert_eq!(cluster.bound("p").await, "n1");
    assert_eq!(
        cluster.get(PODS, "p").await["status"]["extraNodeAllocatableResources"],
        json!([{"containerName": "", "requests": {"cpu": "2"}, "limits": {"cpu": "2"}}])
    );
    // The node has four CPUs: two devices take them all.
    cluster.pods_with_claims(&[("q", "d")]).await;
    assert_eq!(cluster.bound("q").await, "n1");
    cluster.pods_with_claims(&[("r", "e")]).await;
    let why = cluster.not_scheduled("r", "Unschedulable").await;
    assert!(why.contains("Insufficient cpu"), "{why}");
    assert!(cluster.get(PODS, "r").await["status"]["extraNodeAllocatableResources"].is_null());
}

#[tokio::test(start_paused = true)]
async fn what_devices_take_is_taken_back_when_the_pod_is_not_bound() {
    let device = json!({
        "bindingConditions": ["Attached"],
        "bindingFailureConditions": ["AttachFailed"],
        "nodeAllocatableResources": {"cpu": {"mapping": {"deviceMultiplier": "2"}}},
    });
    let cluster = Cluster::start(1, device).await;
    cluster.declare_extra_resources().await;
    cluster.pod_with_claim("p", "c").await;
    let reserved = |claim: &Value| claim["status"]["reservedFor"].is_array();
    cluster.eventually(CLAIMS, "c", reserved).await;
    // The status says so before the claim has its devices.
    assert_eq!(
        cluster.get(PODS, "p").await["status"]["extraNodeAllocatableResources"][0]["requests"],
        json!({"cpu": "2"})
    );
    let failed = json!({"devices": [{
        "driver": DRIVER, "pool": "n1", "device": "gpu-0",
        "conditions": [{"type": "AttachFailed", "status": "True", "reason": "NoCable"}],
    }]});
    cluster.patch_claim_status("c", failed).await;
    cluster.not_scheduled("p", "SchedulerError").await;
    assert_eq!(
        cluster.get(PODS, "p").await["status"]["extraNodeAllocatableResources"],
        json!([])
    );
}
