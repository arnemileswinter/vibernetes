use serde_json::{Value, json};
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_api::time::Time;
use v8s_store::{Config, Memory, Store};

use super::*;
use crate::registry::{Registry, UserInfo};

static PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
static BUDGETS: GroupVersionResource =
    GroupVersionResource::from_static("policy", "v1", "poddisruptionbudgets");

struct Fixture {
    registry: Registry,
    user: UserInfo,
}

async fn fixture() -> Fixture {
    let config = Registry::store_config(Config::default());
    let store = Store::open(Box::new(Memory::new()), config).unwrap();
    let registry = Registry::new(store);
    registry.bootstrap().await.unwrap();
    Fixture {
        registry,
        user: crate::registry::system_user("test"),
    }
}

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn pod_ref(name: &str) -> ResourceRef {
    ResourceRef::namespaced(PODS.clone(), "default", name)
}

fn pod(name: &str) -> Value {
    json!({
        "metadata": {"name": name, "labels": {"app": "web"}},
        "spec": {"containers": [{"name": "main", "image": "registry.example/app:1"}]},
    })
}

impl Fixture {
    async fn create(&self, gvr: &GroupVersionResource, body: Value) -> Result<Value, Status> {
        let scope = ResourceScope::namespaced(gvr.clone(), "default");
        self.registry
            .create(
                &self.user,
                &scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
    }

    async fn update(&self, target: &ResourceRef, body: &Value) -> Result<Value, Status> {
        self.registry
            .update(
                &self.user,
                target,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
    }

    async fn post(&self, name: &str, subresource: &str, body: Value) -> Result<Value, Status> {
        self.registry
            .create_subresource(
                &self.user,
                &pod_ref(name).subresource(subresource),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|written| parse(&written.object))
    }

    fn get(&self, name: &str) -> Result<Value, Status> {
        self.registry.get(&pod_ref(name)).map(|b| parse(&b))
    }

    async fn bind(&self, name: &str, node: &str) -> Result<Value, Status> {
        let binding = json!({"metadata": {"name": name}, "target": {"kind": "Node", "name": node}});
        self.post(name, "binding", binding).await
    }

    /// A bound pod whose status says it runs and is ready.
    async fn running(&self, name: &str) -> Value {
        self.create(&PODS, pod(name)).await.unwrap();
        self.bind(name, "node-a").await.unwrap();
        let mut stored = self.get(name).unwrap();
        stored["status"]["phase"] = "Running".into();
        stored["status"]["conditions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type": "Ready", "status": "True"}));
        self.update(&pod_ref(name).subresource("status"), &stored)
            .await
            .unwrap()
    }

    async fn budget(&self, allowed: i64) {
        let created = self
            .create(
                &BUDGETS,
                json!({
                    "metadata": {"name": "web"},
                    "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "web"}}},
                }),
            )
            .await
            .unwrap();
        let mut with_status = created.clone();
        with_status["status"] = json!({
            "observedGeneration": created["metadata"]["generation"],
            "disruptionsAllowed": allowed,
            "currentHealthy": 1,
            "desiredHealthy": 1,
            "expectedPods": 1,
        });
        let target =
            ResourceRef::namespaced(BUDGETS.clone(), "default", "web").subresource("status");
        self.update(&target, &with_status).await.unwrap();
    }
}

#[tokio::test]
async fn create_applies_defaults_and_initial_status() {
    let f = fixture().await;
    let created = f.create(&PODS, pod("a")).await.unwrap();
    assert_eq!(created["metadata"]["generation"], 1);
    assert_eq!(
        created["status"],
        json!({"phase": "Pending", "qosClass": "BestEffort"})
    );
    let spec = &created["spec"];
    assert_eq!(spec["restartPolicy"], "Always");
    assert_eq!(spec["dnsPolicy"], "ClusterFirst");
    assert_eq!(spec["terminationGracePeriodSeconds"], 30);
    assert_eq!(spec["schedulerName"], "default-scheduler");
    assert_eq!(spec["containers"][0]["imagePullPolicy"], "IfNotPresent");
    assert_eq!(
        spec["containers"][0]["terminationMessagePath"],
        "/dev/termination-log"
    );
}

#[tokio::test]
async fn create_refuses_what_only_later_writes_may_set() {
    let f = fixture().await;
    let mut body = pod("a");
    body["spec"]["ephemeralContainers"] = json!([{"name": "debug", "image": "busybox"}]);
    let error = f.create(&PODS, body).await.unwrap_err();
    assert!(
        error
            .message
            .contains("spec.ephemeralContainers: Forbidden: cannot be set on create"),
        "{}",
        error.message
    );

    let mut body = pod("b");
    body["spec"]["nodeName"] = "node-a".into();
    body["spec"]["schedulingGates"] = json!([{"name": "example.com/hold"}]);
    let error = f.create(&PODS, body).await.unwrap_err();
    assert!(
        error.message.contains(
            "spec.nodeName: Forbidden: cannot be set until all schedulingGates have been cleared"
        ),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn a_gated_pod_says_so_until_its_gates_are_removed() {
    let f = fixture().await;
    let mut body = pod("a");
    body["spec"]["schedulingGates"] = json!([{"name": "example.com/hold"}]);
    let created = f.create(&PODS, body).await.unwrap();
    let condition = &created["status"]["conditions"][0];
    assert_eq!(condition["type"], "PodScheduled");
    assert_eq!(condition["status"], "False");
    assert_eq!(condition["reason"], "SchedulingGated");
    assert_eq!(Pod.cells(&created)[1], "SchedulingGated");

    let error = f.bind("a", "node-a").await.unwrap_err();
    assert_eq!(error.code, 409);
    assert!(
        error
            .message
            .contains("has non-empty .spec.schedulingGates")
    );

    let mut more = created.clone();
    more["spec"]["schedulingGates"] = json!([{"name": "example.com/hold"}, {"name": "x.io/y"}]);
    let error = f.update(&pod_ref("a"), &more).await.unwrap_err();
    assert!(
        error
            .message
            .contains("only deletion is allowed, but found new scheduling gate 'x.io/y'"),
        "{}",
        error.message
    );

    let mut directed = created.clone();
    directed["spec"]["nodeSelector"] = json!({"zone": "a"});
    let directed = f.update(&pod_ref("a"), &directed).await.unwrap();
    assert_eq!(directed["metadata"]["generation"], 2);

    let mut open = directed.clone();
    open["spec"]
        .as_object_mut()
        .unwrap()
        .remove("schedulingGates");
    let open = f.update(&pod_ref("a"), &open).await.unwrap();
    assert_eq!(open["metadata"]["generation"], 3);
    f.bind("a", "node-a").await.unwrap();
}

#[tokio::test]
async fn update_may_change_only_the_mutable_fields() {
    let f = fixture().await;
    let created = f.create(&PODS, pod("a")).await.unwrap();

    let mut image = created.clone();
    image["spec"]["containers"][0]["image"] = "registry.example/app:2".into();
    image["spec"]["activeDeadlineSeconds"] = 50.into();
    image["spec"]["tolerations"] = json!([{"key": "k", "operator": "Exists"}]);
    image["status"]["phase"] = "Running".into();
    let updated = f.update(&pod_ref("a"), &image).await.unwrap();
    assert_eq!(updated["metadata"]["generation"], 2);
    assert_eq!(
        updated["spec"]["containers"][0]["image"],
        "registry.example/app:2"
    );
    assert_eq!(updated["status"]["phase"], "Pending");

    let same = f.update(&pod_ref("a"), &updated).await.unwrap();
    assert_eq!(same["metadata"]["generation"], 2);

    let mut hostname = updated.clone();
    hostname["spec"]["hostname"] = "other".into();
    let error = f.update(&pod_ref("a"), &hostname).await.unwrap_err();
    assert_eq!(error.code, 422);
    assert!(
        error.message.contains(
            "spec: Forbidden: pod updates may not change fields other than \
             `spec.containers[*].image`"
        ),
        "{}",
        error.message
    );

    let mut longer = updated.clone();
    longer["spec"]["activeDeadlineSeconds"] = 60.into();
    let error = f.update(&pod_ref("a"), &longer).await.unwrap_err();
    assert!(
        error.message.contains(
            "spec.activeDeadlineSeconds: Invalid value: 60: must be less than or equal to \
             previous value"
        ),
        "{}",
        error.message
    );

    let mut fewer = updated.clone();
    fewer["spec"]["tolerations"] = json!([]);
    let error = f.update(&pod_ref("a"), &fewer).await.unwrap_err();
    assert!(
        error
            .message
            .contains("existing toleration can not be modified except its tolerationSeconds"),
        "{}",
        error.message
    );

    let mut extra = updated.clone();
    extra["spec"]["containers"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "more", "image": "x"}));
    let error = f.update(&pod_ref("a"), &extra).await.unwrap_err();
    assert!(
        error
            .message
            .contains("spec.containers: Forbidden: pod updates may not add or remove containers"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn status_updates_leave_the_spec_and_keep_what_they_omit() {
    let f = fixture().await;
    let created = f.create(&PODS, pod("a")).await.unwrap();
    let target = pod_ref("a").subresource("status");

    let mut status = created.clone();
    status["spec"]["hostname"] = "ignored".into();
    status["status"] = json!({
        "phase": "Running",
        "observedGeneration": 1,
        "podIP": "10.0.0.5",
        "podIPs": [{"ip": "10.0.0.5"}],
        "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 1}],
    });
    let updated = f.update(&target, &status).await.unwrap();
    assert_eq!(updated["metadata"]["generation"], 1);
    assert!(updated["spec"].get("hostname").is_none());
    assert_eq!(updated["status"]["qosClass"], "BestEffort");
    assert_eq!(Pod.field(&updated, "status.podIP"), "10.0.0.5");
    assert_eq!(Pod.field(&updated, "status.phase"), "Running");
    assert_eq!(Pod.field(&updated, "spec.hostNetwork"), "false");

    let mut again = updated.clone();
    again["status"]
        .as_object_mut()
        .unwrap()
        .remove("observedGeneration");
    again["status"]["conditions"] = json!([{"type": "Ready", "status": "False"}]);
    let again = f.update(&target, &again).await.unwrap();
    assert_eq!(again["status"]["observedGeneration"], 1);
    assert_eq!(again["status"]["conditions"][0]["observedGeneration"], 1);

    let mut bad = again.clone();
    bad["status"]["qosClass"] = "Guaranteed".into();
    bad["status"]["podIP"] = "10.0.0.6".into();
    bad["status"]["podIPs"] = json!([{"ip": "10.0.0.6"}, {"ip": "10.0.0.7"}]);
    bad["status"]["conditions"] = json!([{"type": "not a name", "status": "True"}]);
    let error = f.update(&target, &bad).await.unwrap_err();
    for expected in [
        "status.qosClass: Invalid value: \"Guaranteed\": field is immutable",
        "status.podIPs: Invalid value",
        "may specify no more than one IP for each IP family",
        "status.conditions[0].Type: Invalid value: \"not a name\"",
    ] {
        assert!(
            error.message.contains(expected),
            "{expected}: {}",
            error.message
        );
    }
}

#[tokio::test]
async fn binding_assigns_a_pod_once() {
    let f = fixture().await;
    f.create(&PODS, pod("a")).await.unwrap();
    let binding = json!({
        "metadata": {"name": "a", "annotations": {"example.com/why": "fits"}},
        "target": {"kind": "Node", "name": "node-a"},
    });
    let answer = f.post("a", "binding", binding).await.unwrap();
    assert_eq!(answer["status"], "Success");
    let bound = f.get("a").unwrap();
    assert_eq!(
        answer["metadata"]["resourceVersion"],
        bound["metadata"]["resourceVersion"]
    );
    assert_eq!(bound["spec"]["nodeName"], "node-a");
    assert_eq!(bound["metadata"]["generation"], 1);
    assert_eq!(bound["metadata"]["annotations"]["example.com/why"], "fits");
    let condition = &bound["status"]["conditions"][0];
    assert_eq!(condition["type"], "PodScheduled");
    assert_eq!(condition["status"], "True");
    assert!(condition["lastTransitionTime"].is_string());

    let error = f.bind("a", "node-b").await.unwrap_err();
    assert_eq!(error.code, 409);
    assert!(
        error
            .message
            .contains("pod a is already assigned to node \"node-a\""),
        "{}",
        error.message
    );

    let error = f.bind("missing", "node-a").await.unwrap_err();
    assert_eq!(error.code, 404);
    let mismatch = json!({"metadata": {"name": "b"}, "target": {"name": "node-a"}});
    assert_eq!(
        f.post("a", "binding", mismatch).await.unwrap_err().code,
        400
    );

    f.create(&PODS, pod("c")).await.unwrap();
    let stale = json!({
        "metadata": {"name": "c", "uid": "someone-else"},
        "target": {"name": "node-a"},
    });
    assert_eq!(f.post("c", "binding", stale).await.unwrap_err().code, 409);
}

#[tokio::test]
async fn deletion_is_graceful_only_for_pods_a_node_runs() {
    let f = fixture().await;
    f.create(&PODS, pod("unscheduled")).await.unwrap();
    let deleted = f
        .registry
        .delete(&f.user, &pod_ref("unscheduled"), &DeleteOptions::default())
        .await
        .unwrap();
    assert!(!deleted.pending);

    f.running("a").await;
    let deleted = f
        .registry
        .delete(&f.user, &pod_ref("a"), &DeleteOptions::default())
        .await
        .unwrap();
    assert!(deleted.pending);
    let marked = parse(&deleted.object);
    assert_eq!(marked["metadata"]["deletionGracePeriodSeconds"], 30);
    assert_eq!(marked["metadata"]["generation"], 2);
    assert_eq!(Pod.cells(&marked)[1], "Terminating");

    let longer = DeleteOptions {
        grace_period_seconds: Some(60),
        ..DeleteOptions::default()
    };
    let deleted = f
        .registry
        .delete(&f.user, &pod_ref("a"), &longer)
        .await
        .unwrap();
    assert_eq!(
        parse(&deleted.object)["metadata"]["deletionGracePeriodSeconds"],
        30
    );
    let shorter = DeleteOptions {
        grace_period_seconds: Some(5),
        ..DeleteOptions::default()
    };
    let deleted = f
        .registry
        .delete(&f.user, &pod_ref("a"), &shorter)
        .await
        .unwrap();
    let marked = parse(&deleted.object);
    assert_eq!(marked["metadata"]["deletionGracePeriodSeconds"], 5);
    assert_eq!(marked["metadata"]["generation"], 2);

    let now = DeleteOptions {
        grace_period_seconds: Some(0),
        ..DeleteOptions::default()
    };
    let deleted = f
        .registry
        .delete(&f.user, &pod_ref("a"), &now)
        .await
        .unwrap();
    assert!(!deleted.pending);
    assert_eq!(f.get("a").unwrap_err().code, 404);

    let mut done = f.running("b").await;
    done["status"]["phase"] = "Succeeded".into();
    f.update(&pod_ref("b").subresource("status"), &done)
        .await
        .unwrap();
    let deleted = f
        .registry
        .delete(&f.user, &pod_ref("b"), &DeleteOptions::default())
        .await
        .unwrap();
    assert!(!deleted.pending);
}

#[tokio::test]
async fn eviction_respects_the_disruption_budget() {
    let f = fixture().await;
    let eviction = |name: &str| json!({"metadata": {"name": name}});

    f.create(&PODS, pod("pending")).await.unwrap();
    f.budget(0).await;
    let answer = f
        .post("pending", "eviction", eviction("pending"))
        .await
        .unwrap();
    assert_eq!(answer["status"], "Success");
    assert_eq!(f.get("pending").unwrap_err().code, 404);

    f.running("a").await;
    let error = f.post("a", "eviction", eviction("a")).await.unwrap_err();
    assert_eq!(error.code, 429);
    assert_eq!(
        error.message,
        "Cannot evict pod as it would violate the pod's disruption budget."
    );
    assert_eq!(
        error.details.as_ref().unwrap().causes[0].message,
        "The disruption budget web needs 1 healthy pods and has 1 currently"
    );
    assert!(
        f.get("a").unwrap()["metadata"]
            .get("deletionTimestamp")
            .is_none()
    );
}

#[tokio::test]
async fn eviction_spends_an_allowed_disruption() {
    let f = fixture().await;
    f.running("a").await;
    f.budget(1).await;

    let dry = json!({"metadata": {"name": "a"}, "deleteOptions": {"dryRun": ["All"]}});
    f.post("a", "eviction", dry).await.unwrap();
    assert!(
        f.get("a").unwrap()["metadata"]
            .get("deletionTimestamp")
            .is_none()
    );

    let answer = f
        .post("a", "eviction", json!({"metadata": {"name": "a"}}))
        .await
        .unwrap();
    assert_eq!(answer["status"], "Success");
    let evicted = f.get("a").unwrap();
    assert!(evicted["metadata"]["deletionTimestamp"].is_string());
    let conditions = evicted["status"]["conditions"].as_array().unwrap();
    let target = conditions
        .iter()
        .find(|c| c["type"] == "DisruptionTarget")
        .unwrap();
    assert_eq!(target["reason"], "EvictionByEvictionAPI");

    let budget = parse(
        &f.registry
            .get(&ResourceRef::namespaced(BUDGETS.clone(), "default", "web"))
            .unwrap(),
    );
    assert_eq!(budget["status"]["disruptionsAllowed"], 0);
    assert!(budget["status"]["disruptedPods"]["a"].is_string());
    let condition = &budget["status"]["conditions"][0];
    assert_eq!(condition["type"], "DisruptionAllowed");
    assert_eq!(condition["reason"], "InsufficientPods");

    let mismatch = json!({"metadata": {"name": "other"}});
    assert_eq!(
        f.post("a", "eviction", mismatch).await.unwrap_err().code,
        400
    );
}

#[tokio::test]
async fn ephemeral_containers_are_added_through_their_subresource_only() {
    let f = fixture().await;
    let created = f.create(&PODS, pod("a")).await.unwrap();
    let target = pod_ref("a").subresource("ephemeralcontainers");

    let mut debug = created.clone();
    debug["spec"]["hostname"] = "ignored".into();
    debug["spec"]["ephemeralContainers"] = json!([{"name": "debug", "image": "busybox"}]);
    let updated = f.update(&target, &debug).await.unwrap();
    assert_eq!(updated["metadata"]["generation"], 2);
    assert!(updated["spec"].get("hostname").is_none());
    let container = &updated["spec"]["ephemeralContainers"][0];
    assert_eq!(container["terminationMessagePolicy"], "File");
    assert_eq!(container["imagePullPolicy"], "Always");

    let mut changed = updated.clone();
    changed["spec"]["ephemeralContainers"][0]["image"] = "other".into();
    let error = f.update(&target, &changed).await.unwrap_err();
    assert!(
        error
            .message
            .contains("existing ephemeral containers \"debug\" may not be changed"),
        "{}",
        error.message
    );
    let mut removed = updated.clone();
    removed["spec"]["ephemeralContainers"] = json!([]);
    let error = f.update(&target, &removed).await.unwrap_err();
    assert!(
        error
            .message
            .contains("existing ephemeral containers \"debug\" may not be removed"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn resize_changes_cpu_and_memory_and_nothing_else() {
    let f = fixture().await;
    let mut body = pod("a");
    body["spec"]["containers"][0]["resources"] =
        json!({"requests": {"cpu": "100m", "memory": "64Mi"}, "limits": {"cpu": "200m"}});
    let created = f.create(&PODS, body).await.unwrap();
    assert_eq!(created["status"]["qosClass"], "Burstable");
    let target = pod_ref("a").subresource("resize");

    let mut bigger = created.clone();
    bigger["spec"]["containers"][0]["resources"]["requests"]["cpu"] = "150m".into();
    bigger["spec"]["containers"][0]["image"] = "ignored".into();
    let resized = f.update(&target, &bigger).await.unwrap();
    assert_eq!(resized["metadata"]["generation"], 2);
    let container = &resized["spec"]["containers"][0];
    assert_eq!(container["resources"]["requests"]["cpu"], "150m");
    assert_eq!(container["image"], "registry.example/app:1");

    let mut none = resized.clone();
    none["spec"]["containers"][0]["resources"] = json!({});
    let error = f.update(&target, &none).await.unwrap_err();
    for expected in [
        "Pod QOS Class may not change as a result of resizing",
        "spec.containers[0].resources.requests: Forbidden: resource requests cannot be removed",
        "spec.containers[0].resources.limits: Forbidden: resource limits cannot be removed",
    ] {
        assert!(
            error.message.contains(expected),
            "{expected}: {}",
            error.message
        );
    }

    let mut storage = resized.clone();
    storage["spec"]["containers"][0]["resources"]["requests"]["ephemeral-storage"] = "1Gi".into();
    let error = f.update(&target, &storage).await.unwrap_err();
    assert!(
        error
            .message
            .contains("spec: Forbidden: only cpu and memory resources are mutable"),
        "{}",
        error.message
    );
}

#[test]
fn qos_classes() {
    let class = |containers: Value| compute_qos(&json!({"spec": {"containers": containers}}));
    assert_eq!(class(json!([{}])), "BestEffort");
    assert_eq!(
        class(json!([{"resources": {"requests": {"cpu": "1"}}}])),
        "Burstable"
    );
    let full = json!({
        "requests": {"cpu": "1", "memory": "1Gi"},
        "limits": {"cpu": "1000m", "memory": "1Gi"},
    });
    assert_eq!(class(json!([{"resources": full}])), "Guaranteed");
    assert_eq!(class(json!([{"resources": full}, {}])), "Burstable");
    assert_eq!(
        class(json!([{"resources": {"limits": {"cpu": "1"}, "requests": {"cpu": "1"}}}])),
        "Burstable"
    );
    let pod_level = json!({
        "spec": {
            "resources": {"requests": {"cpu": "1", "memory": "1Gi"},
                          "limits": {"cpu": "1", "memory": "1Gi"}},
            "containers": [{}],
        },
    });
    assert_eq!(compute_qos(&pod_level), "Guaranteed");
}

#[test]
fn pod_level_resources_are_completed_from_the_containers() {
    let mut pod = json!({"spec": {
        "resources": {"limits": {"cpu": "2"}},
        "containers": [
            {"resources": {"requests": {"memory": "100Mi"}, "limits": {"memory": "200Mi"}}},
            {"resources": {"requests": {"memory": "50Mi"}, "limits": {"memory": "100Mi"}}},
        ],
        "initContainers": [
            {"resources": {"requests": {"memory": "400Mi"}, "limits": {"memory": "400Mi"}}},
        ],
    }});
    default_pod_level_resources(&mut pod);
    assert_eq!(
        pod["spec"]["resources"],
        json!({
            "requests": {"cpu": "2", "memory": "400Mi"},
            "limits": {"cpu": "2", "memory": "400Mi"},
        })
    );
}

#[test]
fn label_keys_become_selector_requirements() {
    let mut pod = json!({
        "metadata": {"labels": {"app": "web", "rev": "7"}},
        "spec": {
            "affinity": {"podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [{
                "labelSelector": {"matchLabels": {"app": "web"}},
                "matchLabelKeys": ["rev", "absent"],
                "mismatchLabelKeys": ["app"],
                "topologyKey": "zone",
            }]}},
            "topologySpreadConstraints": [{
                "labelSelector": {},
                "matchLabelKeys": ["rev"],
            }],
        },
    });
    merge_label_keys_into_selectors(&mut pod);
    let term = &pod["spec"]["affinity"]["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
        [0];
    assert_eq!(
        term["labelSelector"]["matchExpressions"],
        json!([
            {"key": "rev", "operator": "In", "values": ["7"]},
            {"key": "app", "operator": "NotIn", "values": ["web"]},
        ])
    );
    assert_eq!(
        pod["spec"]["topologySpreadConstraints"][0]["labelSelector"]["matchExpressions"],
        json!([{"key": "rev", "operator": "In", "values": ["7"]}])
    );
}

#[test]
fn table_rows_show_what_kubectl_shows() {
    let now = Time::from_unix(1_000_000);
    let cells = |pod: Value| printer::cells(&pod, now);
    let spec = json!({"containers": [{"name": "a"}, {"name": "b"}], "nodeName": "node-a"});
    let running = |ready: bool, restarts: i64| {
        json!({"ready": ready, "restartCount": restarts, "state": {"running": {}},
               "lastState": {"terminated": {"finishedAt": "1970-01-12T13:41:40Z"}}})
    };

    let row = cells(json!({
        "spec": spec,
        "status": {
            "phase": "Running",
            "podIPs": [{"ip": "10.0.0.5"}],
            "containerStatuses": [running(true, 2), running(false, 1)],
        },
    }));
    assert_eq!(
        row,
        [
            json!("1/2"),
            json!("Running"),
            json!("3 (5m ago)"),
            json!("10.0.0.5"),
            json!("node-a"),
            json!("<none>"),
            json!("<none>"),
        ]
    );

    let row = cells(json!({
        "spec": spec,
        "status": {"phase": "Pending", "containerStatuses": [
            {"state": {"waiting": {"reason": "ImagePullBackOff"}}},
            {"state": {"waiting": {"reason": "ContainerCreating"}}},
        ]},
    }));
    assert_eq!(
        row[..3],
        [json!("0/2"), json!("ImagePullBackOff"), json!("0")]
    );

    let row = cells(json!({
        "spec": {"containers": [{"name": "a"}], "initContainers": [{"name": "i"}, {"name": "j"}]},
        "status": {"phase": "Pending", "initContainerStatuses": [
            {"name": "i", "state": {"terminated": {"exitCode": 0}}},
            {"name": "j", "state": {"running": {}}},
        ]},
    }));
    assert_eq!(row[1], "Init:1/2");

    let row = cells(json!({
        "spec": {"containers": [{"name": "a"}], "initContainers": [{"name": "i"}]},
        "status": {"phase": "Pending", "initContainerStatuses": [
            {"name": "i", "state": {"terminated": {"exitCode": 2}}},
        ]},
    }));
    assert_eq!(row[1], "Init:ExitCode:2");

    let row = cells(json!({
        "spec": {"containers": [{"name": "a"}]},
        "status": {"phase": "Failed", "containerStatuses": [
            {"state": {"terminated": {"exitCode": 137, "signal": 9}}},
        ]},
    }));
    assert_eq!(row[1], "Signal:9");

    let row = cells(json!({
        "spec": {"containers": [{"name": "a"}, {"name": "b"}],
                 "readinessGates": [{"conditionType": "example.com/gate"}]},
        "status": {
            "phase": "Running",
            "conditions": [{"type": "example.com/gate", "status": "True"}],
            "containerStatuses": [
                {"state": {"terminated": {"exitCode": 0, "reason": "Completed"}}},
                {"ready": true, "state": {"running": {}}},
            ],
        },
    }));
    assert_eq!(row[1], "NotReady");
    assert_eq!(row[6], "1/1");

    let row = cells(json!({
        "metadata": {"deletionTimestamp": "1970-01-12T13:46:40Z"},
        "spec": spec,
        "status": {"phase": "Running", "reason": "NodeLost"},
    }));
    assert_eq!(row[1], "Unknown");
    let row = cells(json!({"spec": spec, "status": {"phase": "Failed", "reason": "Evicted"}}));
    assert_eq!(row[1], "Evicted");
}

#[test]
fn pod_from_outside_the_api_gets_the_defaults_and_checks_of_a_create() {
    let pod = |container: serde_json::Value| {
        serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "web-n1", "namespace": "default"},
            "spec": {"nodeName": "n1", "containers": [container]},
        })
    };
    let mut good = pod(serde_json::json!({"name": "main", "image": "busybox:1"}));
    default_and_validate(&mut good).unwrap();
    assert_eq!(good["spec"]["restartPolicy"], "Always");
    assert_eq!(good["spec"]["dnsPolicy"], "ClusterFirst");
    assert_eq!(
        good["spec"]["containers"][0]["imagePullPolicy"],
        "IfNotPresent"
    );

    let mut bad = pod(serde_json::json!({"name": "Main"}));
    let problem = default_and_validate(&mut bad).unwrap_err();
    assert!(problem.contains("spec.containers[0].name"), "{problem}");
    assert!(problem.contains("spec.containers[0].image"), "{problem}");

    for hook in ["postStart", "preStop"] {
        let mut hooked = pod(serde_json::json!({
            "name": "main",
            "image": "busybox:1",
            "lifecycle": {hook: {"tcpSocket": {"port": 80}}},
        }));
        let problem = default_and_validate(&mut hooked).unwrap_err();
        let field = format!("spec.containers[0].lifecycle.{hook}.tcpSocket");
        assert!(problem.contains(&field), "{problem}");
    }

    let mut unnamed = pod(serde_json::json!({"name": "main", "image": "busybox:1"}));
    unnamed["metadata"]["name"] = serde_json::json!("Not_A_Name");
    let problem = default_and_validate(&mut unnamed).unwrap_err();
    assert!(problem.contains("metadata.name"), "{problem}");
}
