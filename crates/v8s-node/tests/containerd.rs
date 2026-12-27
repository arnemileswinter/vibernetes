//! The agent against a real container runtime, with the in-memory API.
//!
//! Needs root, a CRI socket and a pod network on the machine:
//! `V8S_CRI_SOCKET=unix:///run/containerd/containerd.sock cargo test -p v8s-node --test
//! containerd -- --ignored --nocapture`. `V8S_TEST_IMAGE` names a busybox image the
//! runtime can pull.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test code")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::core::v1::Pod;
use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{Client, DeleteOptions, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_node::cri::{GrpcRuntime, Runtime};
use v8s_node::node::Machine;
use v8s_node::{Agent, Clock, Config};

const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
const CONFIGMAPS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "configmaps");
const EVENTS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "events");
const SERVICES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "services");

async fn create(client: &FakeClient, resource: GroupVersionResource, body: Value) -> String {
    let created = client
        .create(
            &ResourceScope::namespaced(resource, "default"),
            Bytes::from(body.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    created.meta.uid.to_string()
}

async fn pod(client: &FakeClient, name: &str) -> Option<Pod> {
    let target = ResourceScope::namespaced(PODS, "default").object(name);
    client.get(&target).await.ok().map(|o| o.decode().unwrap())
}

async fn events(client: &FakeClient) -> Vec<String> {
    let list = client
        .list(&ResourceScope::all(EVENTS), &Default::default())
        .await
        .unwrap();
    list.items
        .iter()
        .map(|o| {
            let event: Value = serde_json::from_slice(&o.bytes).unwrap();
            format!(
                "{} {}: {}",
                event["involvedObject"]["name"].as_str().unwrap_or_default(),
                event["reason"].as_str().unwrap_or_default(),
                event["message"].as_str().unwrap_or_default()
            )
        })
        .collect()
}

async fn wait_for(client: &FakeClient, name: &str, what: &str, done: impl Fn(&Pod) -> bool) -> Pod {
    for _ in 0..240 {
        if let Some(pod) = pod(client, name).await.filter(|p| done(p)) {
            return pod;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!(
        "pod {name} never reached: {what}\nstatus: {}\nevents: {:#?}",
        serde_json::to_string_pretty(&pod(client, name).await.and_then(|p| p.status)).unwrap(),
        events(client).await
    );
}

fn phase(pod: &Pod) -> &str {
    pod.status
        .as_ref()
        .and_then(|s| s.phase.as_deref())
        .unwrap_or_default()
}

fn is_ready(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|s| s.conditions.as_ref())
        .into_iter()
        .flatten()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

fn log_of(logs: &Path, uid: &str, container: &str) -> String {
    let dir = std::fs::read_dir(logs)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().ends_with(uid))
        .unwrap()
        .path();
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir.join(container))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    files.sort();
    std::fs::read_to_string(files.pop().unwrap()).unwrap()
}

#[tokio::test]
#[ignore = "needs root and a container runtime"]
#[expect(clippy::too_many_lines, reason = "one pod's life, step by step")]
async fn pod_runs_in_a_real_runtime() {
    let socket = std::env::var("V8S_CRI_SOCKET").expect("V8S_CRI_SOCKET names the runtime");
    let image = std::env::var("V8S_TEST_IMAGE")
        .unwrap_or_else(|_| "registry.k8s.io/e2e-test-images/busybox:1.38.0-1".to_owned());
    let root = PathBuf::from(format!("/var/lib/v8s-node-test-{}", std::process::id()));
    let runtime = Arc::new(GrpcRuntime::connect(&socket).unwrap());
    let version = tokio::time::timeout(Duration::from_secs(10), runtime.version())
        .await
        .expect("the runtime answers")
        .unwrap();
    println!(
        "runtime: {} {}",
        version.runtime_name, version.runtime_version
    );
    let client = Arc::new(FakeClient::new());
    let mut config = Config::new("trial", vec!["127.0.0.1".parse().unwrap()]);
    config.root_dir = root.join("state");
    config.pod_logs_dir = root.join("logs");
    config.cluster_dns.set(v8s_node::ClusterDns {
        servers: vec!["10.96.0.10".parse().unwrap()],
        ..v8s_node::ClusterDns::default()
    });
    std::fs::create_dir_all(&config.root_dir).unwrap();
    let machine = Machine::read(Path::new("/"), &config.root_dir).unwrap();
    let logs = config.pod_logs_dir.clone();
    let state = config.root_dir.clone();
    let agent = Agent::new(
        client.clone() as Arc<dyn Client>,
        runtime.clone(),
        config,
        machine,
        Clock::system(),
    );
    let running = tokio::spawn(agent.run());

    create(
        &client,
        SERVICES,
        json!({"apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "kubernetes", "namespace": "default"},
            "spec": {"clusterIP": "10.96.0.1", "ports": [{"name": "https", "port": 443}]}}),
    )
    .await;
    create(
        &client,
        CONFIGMAPS,
        json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "settings", "namespace": "default"}, "data": {"color": "blue"}}),
    )
    .await;
    let script = "echo color=$(cat /etc/settings/color); echo who=$(id -u):$(id -g); \
                  echo groups=$(id -G); echo mode=$MODE ip=$POD_IP; hostname; \
                  cat /etc/hosts; cat /etc/resolv.conf; cat /sys/fs/cgroup/memory.max; \
                  cat /sys/fs/cgroup/cpu.max; echo data > /work/sub/file; ls -ld /work/sub; \
                  cat /init/made; grep Seccomp: /proc/self/status; echo image=$(ls /image/bin/sh); \
                  echo bye > /dev/termination-log; touch /work/ready; \
                  trap 'exit 0' TERM; while true; do sleep 1; done";
    let uid = create(
        &client,
        PODS,
        json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "trial", "namespace": "default"},
            "spec": {"nodeName": "trial", "terminationGracePeriodSeconds": 5,
                "securityContext": {"runAsUser": 1000, "runAsGroup": 3000, "fsGroup": 2000},
                "volumes": [{"name": "settings", "configMap": {"name": "settings"}},
                            {"name": "work", "emptyDir": {}},
                            {"name": "mem", "emptyDir": {"medium": "Memory"}},
                            {"name": "image", "image": {"reference": image}}],
                "initContainers": [{"name": "init", "image": image,
                    "command": ["sh", "-c", "echo made > /init/made"],
                    "volumeMounts": [{"name": "mem", "mountPath": "/init"}]}],
                "containers": [{"name": "main", "image": image,
                    "command": ["sh", "-c", script],
                    "env": [{"name": "MODE", "value": "trial"},
                            {"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}],
                    "resources": {"limits": {"cpu": "200m", "memory": "64Mi"}},
                    "readinessProbe": {"exec": {"command": ["test", "-f", "/work/ready"]}, "periodSeconds": 1},
                    "livenessProbe": {"exec": {"command": ["true"]}, "periodSeconds": 2},
                    "volumeMounts": [{"name": "settings", "mountPath": "/etc/settings"},
                                     {"name": "work", "mountPath": "/work"},
                                     {"name": "work", "mountPath": "/work/sub", "subPath": "nested/dir"},
                                     {"name": "mem", "mountPath": "/init", "readOnly": true},
                                     {"name": "image", "mountPath": "/image"}]}]}}),
    )
    .await;

    let ready = wait_for(&client, "trial", "ready", is_ready).await;
    let status = ready.status.as_ref().unwrap();
    assert_eq!(phase(&ready), "Running");
    let ip = status.pod_ip.clone().unwrap();
    let log = log_of(&logs, &uid, "main");
    println!("{log}\nevents: {:#?}", events(&client).await);
    for want in [
        "color=blue".to_owned(),
        "who=1000:3000".to_owned(),
        "mode=trial".to_owned(),
        format!("ip={ip}"),
        format!("{ip}\ttrial"),
        "nameserver 10.96.0.10".to_owned(),
        "search default.svc.cluster.local svc.cluster.local cluster.local".to_owned(),
        "67108864".to_owned(),
        "20000 100000".to_owned(),
        "made".to_owned(),
        "Seccomp:\t2".to_owned(),
        "image=/image/bin/sh".to_owned(),
    ] {
        assert!(log.contains(&want), "log lacks {want:?}");
    }
    assert!(log.contains("2000"), "fsGroup is a supplementary group");
    let work = state.join(format!("pods/{uid}/volumes/kubernetes.io~empty-dir/work"));
    assert_eq!(
        std::fs::read_to_string(work.join("nested/dir/file")).unwrap(),
        "data\n"
    );
    let main = &status.container_statuses.as_ref().unwrap()[0];
    assert!(
        main.container_id
            .as_deref()
            .unwrap()
            .starts_with("containerd://")
    );
    assert!(main.image_id.contains("sha256:"));

    // Killed from outside, the container is restarted, and reports how it ended.
    let id = main
        .container_id
        .as_deref()
        .unwrap()
        .trim_start_matches("containerd://");
    runtime.stop_container(id, Duration::ZERO).await.unwrap();
    let before = main.restart_count;
    let restarted = wait_for(&client, "trial", "restarted", |p| {
        let statuses = p
            .status
            .as_ref()
            .and_then(|s| s.container_statuses.as_ref());
        is_ready(p) && statuses.is_some_and(|s| s[0].restart_count == before + 1)
    })
    .await;
    let last = restarted.status.unwrap().container_statuses.unwrap()[0]
        .last_state
        .clone()
        .unwrap()
        .terminated
        .unwrap();
    assert_eq!(last.message.as_deref(), Some("bye\n"));

    // More CPU and memory reach the running container without a restart.
    let target = ResourceScope::namespaced(PODS, "default").object("trial");
    let mut more: Value =
        serde_json::from_slice(&client.get(&target).await.unwrap().bytes).unwrap();
    more["spec"]["containers"][0]["resources"] =
        json!({"limits": {"cpu": "300m", "memory": "96Mi"}});
    client
        .update(
            &target,
            Bytes::from(more.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let resized = wait_for(&client, "trial", "resized", |p| {
        let statuses = p
            .status
            .as_ref()
            .and_then(|s| s.container_statuses.as_ref());
        statuses.is_some_and(|s| {
            let limits = s[0].resources.as_ref().and_then(|r| r.limits.as_ref());
            limits.is_some_and(|l| l["cpu"].0 == "300m" && l["memory"].0 == "96Mi")
        })
    })
    .await;
    let statuses = resized.status.unwrap().container_statuses.unwrap();
    assert_eq!(statuses[0].restart_count, before + 1);

    client
        .delete(&target, &DeleteOptions::default())
        .await
        .unwrap();
    for _ in 0..120 {
        let sandboxes = runtime.list_pod_sandbox(None).await.unwrap();
        let left = sandboxes
            .iter()
            .any(|s| s.labels.get("io.kubernetes.pod.uid") == Some(&uid));
        if !left && !state.join("pods").join(&uid).exists() {
            running.abort();
            std::fs::remove_dir_all(&root).unwrap();
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!(
        "the deleted pod was not cleaned up; events: {:#?}",
        events(&client).await
    );
}
