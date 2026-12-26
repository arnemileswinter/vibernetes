use std::net::IpAddr;

use k8s_openapi::api::core::v1::{Event, Pod};
use serde_json::json;
use tokio::sync::Notify;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{Client, ListOptions};
use v8s_api::ident::ResourceScope;

use super::*;
use crate::Clock;
use crate::api::EVENTS;
use crate::cri::ErrorKind;
use crate::cri::fake::FakeRuntime;

struct Fixture {
    runtime: Arc<FakeRuntime>,
    pods: Arc<PodDirectory>,
    client: Arc<FakeClient>,
    events: EventRecorder,
    config: Config,
}

fn fixture() -> Fixture {
    let clock = Clock::starting_at(1_000);
    let runtime = FakeRuntime::new(clock);
    runtime.add_local_image("busybox:1");
    let ip: IpAddr = "192.168.1.7".parse().unwrap();
    let mut config = Config::new("n1", vec![ip]);
    config.pod_logs_dir = PathBuf::from("/nonexistent/logs");
    let pods = Arc::new(PodDirectory::default());
    pods.mark_synced();
    let client = Arc::new(FakeClient::new());
    let (events, task) = EventRecorder::new(client.clone(), clock, "n1");
    tokio::spawn(task);
    Fixture {
        runtime,
        pods,
        client,
        events,
        config,
    }
}

impl Fixture {
    fn gc(&self) -> ContainerGc<FakeRuntime> {
        ContainerGc::new(
            self.runtime.clone(),
            self.pods.clone(),
            self.events.clone(),
            &self.config,
        )
    }

    fn know(&self, uid: &str, phase: &str) {
        let pod: Pod = serde_json::from_value(json!({
            "metadata": {"name": uid, "namespace": "default", "uid": uid},
            "status": {"phase": phase},
        }))
        .unwrap();
        self.pods.put(uid, Arc::new(pod), &Arc::new(Notify::new()));
    }

    async fn sandbox(&self, uid: &str, attempt: u32) -> (String, v1::PodSandboxConfig) {
        let config = v1::PodSandboxConfig {
            metadata: Some(v1::PodSandboxMetadata {
                name: uid.to_owned(),
                uid: uid.to_owned(),
                namespace: "default".to_owned(),
                attempt,
            }),
            ..v1::PodSandboxConfig::default()
        };
        let id = self
            .runtime
            .run_pod_sandbox(config.clone(), String::new())
            .await
            .unwrap();
        (id, config)
    }

    /// A container of pod `uid`, started and, unless `running`, stopped again.
    async fn container(
        &self,
        uid: &str,
        sandbox: &(String, v1::PodSandboxConfig),
        name: &str,
        attempt: u32,
        running: bool,
    ) -> String {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let config = v1::ContainerConfig {
            metadata: Some(v1::ContainerMetadata {
                name: name.to_owned(),
                attempt,
            }),
            labels: [
                (POD_UID_LABEL.to_owned(), uid.to_owned()),
                (POD_NAME_LABEL.to_owned(), uid.to_owned()),
                (POD_NAMESPACE_LABEL.to_owned(), "default".to_owned()),
            ]
            .into(),
            image: Some(v1::ImageSpec {
                image: "busybox:1".to_owned(),
                ..v1::ImageSpec::default()
            }),
            ..v1::ContainerConfig::default()
        };
        let id = self
            .runtime
            .create_container(&sandbox.0, config, sandbox.1.clone())
            .await
            .unwrap();
        self.runtime.start_container(&id).await.unwrap();
        if !running {
            self.runtime
                .stop_container(&id, Duration::ZERO)
                .await
                .unwrap();
        }
        id
    }

    async fn container_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .runtime
            .list_containers(None)
            .await
            .unwrap()
            .into_iter()
            .map(|c| c.id)
            .collect();
        ids.sort();
        ids
    }

    async fn sandbox_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .runtime
            .list_pod_sandbox(None)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        ids.sort();
        ids
    }
}

fn sorted(mut ids: Vec<String>) -> Vec<String> {
    ids.sort();
    ids
}

#[tokio::test(start_paused = true)]
async fn live_pods_keep_the_newest_dead_instance_of_each_container() {
    let f = fixture();
    f.know("u1", "Running");
    let sandbox = f.sandbox("u1", 0).await;
    let _oldest = f.container("u1", &sandbox, "a", 0, false).await;
    let _older = f.container("u1", &sandbox, "a", 1, false).await;
    let newest_dead = f.container("u1", &sandbox, "a", 2, false).await;
    let running = f.container("u1", &sandbox, "a", 3, true).await;
    let other = f.container("u1", &sandbox, "b", 0, false).await;

    f.gc().collect(false).await.unwrap();
    assert_eq!(
        f.container_ids().await,
        sorted(vec![newest_dead.clone(), running.clone(), other.clone()])
    );
    // Reclaiming disk space does not touch a pod that still runs either.
    f.gc().collect(true).await.unwrap();
    assert_eq!(
        f.container_ids().await,
        sorted(vec![newest_dead, running, other])
    );
    assert_eq!(f.sandbox_ids().await, vec![sandbox.0]);
}

#[tokio::test(start_paused = true)]
async fn gone_pods_lose_everything_and_finished_ones_on_demand() {
    let f = fixture();
    f.know("done", "Succeeded");
    let done = f.sandbox("done", 0).await;
    let last = f.container("done", &done, "a", 0, false).await;
    f.runtime.stop_pod_sandbox(&done.0).await.unwrap();
    let gone = f.sandbox("gone", 0).await;
    f.container("gone", &gone, "a", 0, false).await;
    f.runtime.stop_pod_sandbox(&gone.0).await.unwrap();

    f.gc().collect(false).await.unwrap();
    assert_eq!(f.container_ids().await, vec![last]);
    assert_eq!(f.sandbox_ids().await, vec![done.0.clone()]);

    f.gc().collect(true).await.unwrap();
    assert!(f.container_ids().await.is_empty());
    assert!(f.sandbox_ids().await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn nothing_is_judged_gone_before_the_pods_are_listed() {
    let f = fixture();
    let pods = Arc::new(PodDirectory::default());
    let gc = ContainerGc::new(f.runtime.clone(), pods, f.events.clone(), &f.config);
    let sandbox = f.sandbox("u1", 0).await;
    let dead = f.container("u1", &sandbox, "a", 0, false).await;
    f.runtime.stop_pod_sandbox(&sandbox.0).await.unwrap();
    gc.collect(true).await.unwrap();
    assert_eq!(f.container_ids().await, vec![dead]);
    assert_eq!(f.sandbox_ids().await, vec![sandbox.0]);
}

#[tokio::test(start_paused = true)]
async fn old_sandboxes_of_a_live_pod_go_once_they_are_empty() {
    let f = fixture();
    f.know("u1", "Running");
    let first = f.sandbox("u1", 0).await;
    f.runtime.stop_pod_sandbox(&first.0).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let second = f.sandbox("u1", 1).await;
    f.gc().collect(false).await.unwrap();
    assert_eq!(f.sandbox_ids().await, vec![second.0]);
}

#[tokio::test(start_paused = true)]
async fn the_node_wide_bound_takes_the_oldest_first() {
    let mut f = fixture();
    f.config.max_dead_containers_per_container = Some(2);
    f.config.max_dead_containers = Some(3);
    f.know("u1", "Running");
    let sandbox = f.sandbox("u1", 0).await;
    let _a0 = f.container("u1", &sandbox, "a", 0, false).await;
    let _b0 = f.container("u1", &sandbox, "b", 0, false).await;
    let a1 = f.container("u1", &sandbox, "a", 1, false).await;
    let b1 = f.container("u1", &sandbox, "b", 1, false).await;
    let _c0 = f.container("u1", &sandbox, "c", 0, false).await;
    let c1 = f.container("u1", &sandbox, "c", 1, false).await;
    f.gc().collect(false).await.unwrap();
    // Six dead, three allowed: one per container, the newest.
    assert_eq!(f.container_ids().await, sorted(vec![a1, b1, c1]));
}

#[tokio::test(start_paused = true)]
async fn logs_go_with_their_container() {
    let mut f = fixture();
    let root = std::env::temp_dir().join(format!("v8s-container-gc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    f.config.pod_logs_dir.clone_from(&root);
    let dir = root.join("default_gone_gone/a");
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["0.log", "0.log.20231114-221320.gz", "10.log"] {
        std::fs::write(dir.join(name), "x").unwrap();
    }
    let gone = f.sandbox("gone", 0).await;
    f.container("gone", &gone, "a", 0, false).await;

    f.gc().collect(false).await.unwrap();
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["10.log"]);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(start_paused = true)]
async fn a_pass_the_runtime_does_not_answer_is_told() {
    let f = fixture();
    f.runtime.fail_next(
        "ListContainers",
        RuntimeError::new(ErrorKind::Unavailable, "gone"),
    );
    let gc = tokio::spawn(Arc::new(f.gc()).run());
    tokio::time::sleep(PERIOD * 3).await;
    gc.abort();
    let scope = ResourceScope::all(EVENTS);
    let events = f.client.list(&scope, &ListOptions::default()).await;
    let events: Vec<Event> = events
        .unwrap()
        .items
        .iter()
        .map(|event| event.decode().unwrap())
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].reason.as_deref(), Some("ContainerGCFailed"));
    assert_eq!(events[0].type_.as_deref(), Some("Warning"));
    assert_eq!(events[0].count, Some(1));
    assert!(events[0].message.as_ref().unwrap().contains("gone"));
}

#[tokio::test(start_paused = true)]
async fn a_sandbox_in_which_a_container_is_being_made_is_left_to_a_later_pass() {
    let f = fixture();
    let (busy, config) = f.sandbox("gone", 0).await;
    let (idle, _) = f.sandbox("gone-too", 0).await;
    f.runtime.create_containers_in(Duration::from_secs(60));
    let creating = tokio::spawn({
        let (runtime, busy) = (f.runtime.clone(), busy.clone());
        async move {
            let container = v1::ContainerConfig {
                image: Some(v1::ImageSpec {
                    image: "busybox:1".to_owned(),
                    ..v1::ImageSpec::default()
                }),
                ..v1::ContainerConfig::default()
            };
            runtime.create_container(&busy, container, config).await
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    for sandbox in [&busy, &idle] {
        f.runtime.stop_pod_sandbox(sandbox).await.unwrap();
    }
    f.gc().collect(false).await.unwrap();
    assert_eq!(f.sandbox_ids().await, [busy]);
    creating.await.unwrap().unwrap();
    f.gc().collect(false).await.unwrap();
    assert!(f.sandbox_ids().await.is_empty());
    assert!(f.container_ids().await.is_empty());
}
