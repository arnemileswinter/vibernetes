use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use tokio::sync::Notify;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{Client, ListOptions};
use v8s_api::ident::ResourceScope;

use super::*;
use crate::api::EVENTS;
use crate::cri::fake::FakeRuntime;
use crate::cri::{ErrorKind, RuntimeError, v1};
use crate::node::Machine;
use crate::pod::resources::pod_cgroup_path;
use crate::{Clock, Config};

const MI: u64 = 1024 * 1024;

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

struct Fixture {
    root: PathBuf,
    client: Arc<FakeClient>,
    runtime: Arc<FakeRuntime>,
    pods: Arc<PodDirectory>,
    alerts: Arc<Alerts>,
    manager: EvictionManager<FakeRuntime>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn fixture(name: &str, eviction: EvictionConfig) -> Fixture {
    let root = std::env::temp_dir().join(format!("v8s-eviction-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let clock = Clock::starting_at(1_000);
    let runtime = FakeRuntime::new(clock);
    let ip: IpAddr = "192.168.1.7".parse().unwrap();
    let mut config = Config::new("n1", vec![ip]);
    config.cgroup_root = root.join("cgroup");
    config.root_dir = root.join("state");
    config.pod_logs_dir = root.join("logs");
    config.image_minimum_gc_age = Duration::ZERO;
    config.eviction = eviction;
    std::fs::create_dir_all(&config.root_dir).unwrap();
    let machine = Machine {
        cpus: 4,
        memory_bytes: 1024 * MI,
        ephemeral_storage_bytes: 0,
        machine_id: String::new(),
        system_uuid: String::new(),
        boot_id: String::new(),
        kernel_version: String::new(),
        os_image: String::new(),
        hugepages: Vec::new(),
        swap_bytes: 0,
    };
    let client = Arc::new(FakeClient::new());
    let dyn_client: Arc<dyn Client> = client.clone();
    let (events, task) = EventRecorder::new(dyn_client, clock, "n1");
    tokio::spawn(task);
    let stats = Arc::new(StatsProvider::new(
        runtime.clone(),
        clock,
        &config,
        &machine,
    ));
    let pods = Arc::new(PodDirectory::default());
    pods.mark_synced();
    let alerts = Arc::new(Alerts::default());
    let image_gc = Arc::new(ImageGc::new(
        runtime.clone(),
        stats.clone(),
        events.clone(),
        &config,
    ));
    let container_gc = Arc::new(ContainerGc::new(
        runtime.clone(),
        pods.clone(),
        events.clone(),
        &config,
    ));
    let manager = EvictionManager::new(
        config.eviction.clone(),
        "n1",
        stats,
        pods.clone(),
        alerts.clone(),
        events,
        image_gc,
        container_gc,
    );
    Fixture {
        root,
        client,
        runtime,
        pods,
        alerts,
        manager,
    }
}

impl Fixture {
    /// Sets what the machine's memory holds that cannot be reclaimed.
    fn node_memory(&self, working_set: u64) {
        write(
            &self.root.join("cgroup/memory.stat"),
            &format!("anon {working_set}\nfile 0\ninactive_file 0\n"),
        );
    }

    /// A pod of the node whose cgroup accounts `working_set` bytes.
    fn pod(&self, name: &str, working_set: u64, spec: Value) -> Arc<Pod> {
        let mut body = json!({
            "metadata": {"name": name, "namespace": "default", "uid": name},
            "status": {"phase": "Running"},
        });
        body["spec"] = spec;
        let pod: Arc<Pod> = Arc::new(serde_json::from_value(body).unwrap());
        let cgroup = self.root.join("cgroup").join(pod_cgroup_path(&pod));
        write(&cgroup.join("memory.current"), &working_set.to_string());
        write(&cgroup.join("memory.stat"), "inactive_file 0\n");
        self.pods.put(name, pod.clone(), &Arc::new(Notify::new()));
        pod
    }

    /// Has the runtime run a container `c` for each of the pods.
    fn runs(&self, uids: &[&str]) {
        for uid in uids {
            self.runtime.add_running(uid, "c");
        }
    }

    /// Has the runtime say that these writable layers hold so many bytes: as measured just
    /// now, or not since it started.
    fn layers(&self, layers: &[(&str, u64, bool)]) {
        let value = |value| Some(v1::UInt64Value { value });
        let stats = |(id, bytes, is_new): &(&str, u64, bool)| v1::ContainerStats {
            attributes: Some(v1::ContainerAttributes {
                id: (*id).to_owned(),
                ..v1::ContainerAttributes::default()
            }),
            writable_layer: Some(v1::FilesystemUsage {
                timestamp: if *is_new { i64::MAX } else { 0 },
                used_bytes: value(*bytes),
                inodes_used: value(1),
                ..v1::FilesystemUsage::default()
            }),
            ..v1::ContainerStats::default()
        };
        let stats = layers.iter().map(stats).collect();
        self.runtime.set_container_stats(stats);
    }

    /// Puts a file into the pod's volume `data`.
    fn volume_file(&self, uid: &str, file: &str, bytes: usize) {
        let volumes = format!("state/pods/{uid}/volumes/kubernetes.io~empty-dir/data");
        write(&self.root.join(volumes).join(file), &"x".repeat(bytes));
    }

    async fn events(&self) -> Vec<Value> {
        // The recorder writes from a task of its own.
        tokio::time::sleep(Duration::from_millis(10)).await;
        self.client
            .list(&ResourceScope::all(EVENTS), &ListOptions::default())
            .await
            .unwrap()
            .items
            .iter()
            .map(|o| serde_json::from_slice(&o.bytes).unwrap())
            .collect()
    }
}

/// The default threshold on memory alone: the test's own disk is not part of the test.
fn memory_only() -> EvictionConfig {
    EvictionConfig {
        thresholds: vec![Threshold::hard(
            Signal::MemoryAvailable,
            Amount::Absolute(100 * MI),
        )],
        ..EvictionConfig::default()
    }
}

/// Disk space that is always short.
fn disk_only() -> EvictionConfig {
    let always = Threshold::hard(Signal::NodeFsAvailable, Amount::Absolute(u64::MAX / 2));
    EvictionConfig {
        thresholds: vec![always],
        ..EvictionConfig::default()
    }
}

fn with_volume() -> Value {
    json!({
        "containers": [{"name": "c", "image": "i"}],
        "volumes": [{"name": "data", "emptyDir": {}}],
    })
}

fn container(memory_request: &str) -> Value {
    if memory_request.is_empty() {
        json!({"containers": [{"name": "c", "image": "i"}]})
    } else {
        json!({"containers": [{"name": "c", "image": "i",
            "resources": {"requests": {"memory": memory_request}}}]})
    }
}

#[tokio::test(start_paused = true)]
async fn low_memory_evicts_the_pod_furthest_above_its_request() {
    let mut f = fixture("memory", memory_only());
    f.pod("modest", 50 * MI, container("100Mi"));
    f.pod("greedy", 300 * MI, container(""));
    let mut critical = container("");
    critical["priority"] = json!(2_000_000_001_i64);
    f.pod("critical", 400 * MI, critical);

    f.node_memory(500 * MI);
    assert!(f.manager.synchronize().await.is_empty());
    assert!(f.alerts.pressures().is_empty());

    f.node_memory(950 * MI);
    // The critical pod uses the most and still stays.
    assert_eq!(f.manager.synchronize().await, ["greedy"]);
    assert_eq!(f.alerts.pressures(), [Pressure::Memory]);
    let order = f.pods.take_order("greedy").unwrap();
    assert_eq!(order.reason, "Evicted");
    assert_eq!(order.grace_seconds, 1);
    assert_eq!(
        order.message,
        "The node was low on resource: memory. Threshold quantity: 100Mi, available: 74Mi. "
    );
    assert_eq!(order.disruption.as_deref(), Some(order.message.as_str()));
    let events = f.events().await;
    let event = |reason: &str| {
        events
            .iter()
            .find(|e| e["reason"] == reason)
            .unwrap_or_else(|| panic!("no {reason} event"))
    };
    assert_eq!(events.len(), 2);
    let met = event("EvictionThresholdMet");
    assert_eq!(met["message"], "Attempting to reclaim memory");
    assert_eq!(met["involvedObject"]["kind"], "Node");
    assert_eq!(
        event("Evicted")["metadata"]["annotations"]["starved_resource"],
        "memory"
    );

    // The next look takes the next pod; an ordered one is not counted twice.
    assert_eq!(f.manager.synchronize().await, ["modest"]);
    assert!(
        f.manager.synchronize().await.is_empty(),
        "only the critical pod is left"
    );

    // Relief ends the evictions at once and the condition after the transition period.
    f.node_memory(100 * MI);
    assert!(f.manager.synchronize().await.is_empty());
    assert_eq!(f.alerts.pressures(), [Pressure::Memory]);
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert!(f.manager.synchronize().await.is_empty());
    assert!(f.alerts.pressures().is_empty());
}

#[tokio::test(start_paused = true)]
async fn soft_thresholds_wait_for_their_grace_period() {
    let soft = Threshold {
        signal: Signal::MemoryAvailable,
        value: Amount::Absolute(200 * MI),
        grace_period: Duration::from_secs(60),
        min_reclaim: Some(Amount::Absolute(100 * MI)),
    };
    let mut f = fixture(
        "soft",
        EvictionConfig {
            thresholds: vec![soft],
            max_pod_grace_period_seconds: 20,
            ..EvictionConfig::default()
        },
    );
    let mut patient = container("");
    patient["terminationGracePeriodSeconds"] = json!(30);
    f.pod("patient", 10 * MI, patient);
    let mut quick = container("");
    quick["terminationGracePeriodSeconds"] = json!(5);
    f.pod("quick", 5 * MI, quick);

    f.node_memory(900 * MI);
    assert!(f.manager.synchronize().await.is_empty());
    assert_eq!(
        f.alerts.pressures(),
        [Pressure::Memory],
        "pressure shows at once"
    );
    tokio::time::sleep(Duration::from_secs(59)).await;
    assert!(f.manager.synchronize().await.is_empty());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let evicted = f.manager.synchronize().await;
    assert_eq!(evicted, ["patient"]);
    assert_eq!(f.pods.take_order("patient").unwrap().grace_seconds, 20);

    // The next look waits for the pod: half as long again as its grace, and half a minute
    // for what it leaves behind.
    let began = Instant::now();
    f.manager.wait_for_cleanup(&evicted).await;
    assert_eq!(began.elapsed().as_secs(), 60);
    let began = Instant::now();
    tokio::join!(f.manager.wait_for_cleanup(&evicted), async {
        tokio::time::sleep(Duration::from_secs(45)).await;
        f.pods.settle("patient");
    });
    assert_eq!(began.elapsed().as_secs(), 45);

    // 250Mi free again is above the threshold but not by the minimum to reclaim.
    f.node_memory(774 * MI);
    assert_eq!(f.manager.synchronize().await, ["quick"]);
    assert_eq!(f.pods.take_order("quick").unwrap().grace_seconds, 5);
}

#[tokio::test(start_paused = true)]
async fn disk_pressure_clears_unused_images_and_dead_containers_before_pods() {
    let mut f = fixture("disk", disk_only());
    f.runtime.add_local_image("unused");
    f.pod("writer", 0, container(""));
    write(
        &f.root.join("logs/default_writer_writer/c/0.log"),
        &"x".repeat(50_000),
    );
    f.pod("quiet", 0, container(""));
    let (_, writer) = f.runtime.add_running("writer", "c");
    let (_, quiet) = f.runtime.add_running("quiet", "c");
    f.layers(&[(&writer, 0, true), (&quiet, 0, true)]);

    assert_eq!(f.manager.synchronize().await, ["writer"]);
    assert_eq!(f.alerts.pressures(), [Pressure::Disk]);
    assert!(f.runtime.list_images().await.unwrap().is_empty());
    let message = f.pods.take_order("writer").unwrap().message;
    assert!(
        message
            .starts_with("The node was low on resource: ephemeral-storage. Threshold quantity: "),
        "{message}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_pod_that_fills_the_disk_goes_and_no_other() {
    let mut f = fixture("hog", disk_only());
    for (name, bytes) in [("web", 40_000), ("db", 200_000), ("hog", 0)] {
        f.pod(name, 0, with_volume());
        f.volume_file(name, "0", bytes);
    }
    let active = f.pods.active();
    f.manager.stats.summary(&active).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    f.volume_file("hog", "1", 2_000_000);

    let before = f.manager.stats.summary(&active).await;
    let known = before.pod("hog").unwrap().volumes[0].fs.used_bytes.unwrap();
    assert!(known < 40_000, "measured before it began: {known}");
    let evicted = f.manager.synchronize().await;
    assert_eq!(evicted, ["hog"]);
    f.pods.settle("hog");
    f.manager.wait_for_cleanup(&evicted).await;

    let enough = Threshold::hard(Signal::NodeFsAvailable, Amount::Absolute(0));
    f.manager.config.thresholds = vec![enough];
    f.manager.unresolved.clear();
    assert!(f.manager.synchronize().await.is_empty());
    assert!(f.pods.take_order("db").is_none());
    assert!(f.pods.take_order("web").is_none());
}

#[tokio::test(start_paused = true)]
async fn nobody_is_evicted_for_what_is_not_measured() {
    let mut f = fixture("unsure", disk_only());
    f.runtime.add_local_image("unused");
    f.pod("db", 0, with_volume());
    f.volume_file("db", "0", 200_000);
    f.pod("hog", 0, container(""));
    let (_, db) = f.runtime.add_running("db", "c");
    let (_, hog) = f.runtime.add_running("hog", "c");

    // The runtime has not looked at the layer of the hog since the disk got short.
    f.layers(&[(&db, 0, true), (&hog, 0, false)]);
    let began = Instant::now();
    assert!(f.manager.synchronize().await.is_empty());
    assert_eq!(began.elapsed(), MEASURING_TIMEOUT);
    assert!(f.runtime.list_images().await.unwrap().is_empty());
    assert_eq!(f.alerts.pressures(), [Pressure::Disk]);
    let since = f.manager.undecided.unwrap().since.at;

    // It does not answer at all: what can be cleared away still is.
    f.runtime.add_local_image("unused");
    for _ in 0..3 {
        f.runtime.fail_next(
            "ListContainerStats",
            RuntimeError::new(ErrorKind::Other, "connection refused"),
        );
    }
    f.layers(&[(&db, 0, true), (&hog, 9_000_000, true)]);
    assert!(f.manager.synchronize().await.is_empty());
    assert!(f.runtime.list_images().await.unwrap().is_empty());
    assert_eq!(f.manager.undecided.unwrap().since.at, since);

    assert_eq!(f.manager.synchronize().await, ["hog"]);
    assert!(f.manager.undecided.is_none());
}

#[tokio::test(start_paused = true)]
async fn containers_that_restart_all_the_time_do_not_save_the_hog() {
    let mut f = fixture("restarts", disk_only());
    f.pod("db", 0, with_volume());
    f.volume_file("db", "0", 200_000);
    f.pod("loops", 0, container(""));
    f.pod("hog", 0, with_volume());
    f.volume_file("hog", "0", 2_000_000);
    let restart = || {
        for number in 0..30 {
            let name = format!("c{number}");
            f.runtime.exit_container(&name, 1);
            f.runtime.add_running("loops", &name);
        }
    };

    // The runtime never gets to measure the newest ones.
    let began = Instant::now();
    let evicted = loop {
        restart();
        let evicted = f.manager.synchronize().await;
        if !evicted.is_empty() {
            break evicted;
        }
        assert!(began.elapsed() < DECIDE_AFTER + MONITORING_INTERVAL * 2);
        tokio::time::sleep(MONITORING_INTERVAL).await;
    };
    assert_eq!(evicted, ["hog"]);
    assert!(began.elapsed() >= DECIDE_AFTER);

    // The time in which the runtime does not answer is no time to decide.
    assert!(f.manager.synchronize().await.is_empty());
    tokio::time::sleep(DECIDE_AFTER).await;
    for _ in 0..3 {
        let error = RuntimeError::new(ErrorKind::Other, "connection refused");
        f.runtime.fail_next("ListContainerStats", error);
    }
    assert!(f.manager.synchronize().await.is_empty());
    assert!(f.manager.synchronize().await.is_empty());
    tokio::time::sleep(DECIDE_AFTER).await;
    assert_eq!(f.manager.synchronize().await, ["db"]);
}

#[tokio::test(start_paused = true)]
async fn a_pod_whose_container_stopped_on_the_full_disk_is_found() {
    let mut f = fixture("crashed", disk_only());
    f.pod("db", 0, with_volume());
    f.volume_file("db", "0", 200_000);
    f.pod("layer", 0, container(""));
    f.pod("logs", 0, container(""));
    let (_, layer) = f.runtime.add_running("layer", "full");
    let (_, logs) = f.runtime.add_running("logs", "loud");
    f.layers(&[(&layer, 5_000_000, true), (&logs, 0, true)]);
    let log = f.root.join("logs/default_logs_logs/loud/0.log");
    write(&log, &"x".repeat(2_000_000));
    f.runtime.exit_container("full", 1);
    f.runtime.exit_container("loud", 1);

    let evicted = f.manager.synchronize().await;
    assert_eq!(evicted, ["layer"]);
    f.pods.settle("layer");
    f.manager.wait_for_cleanup(&evicted).await;
    assert!(
        f.runtime.containers_named("full").is_empty(),
        "its layer is gone before the next look"
    );
    assert_eq!(f.runtime.containers_named("loud").len(), 1);
    assert_eq!(f.manager.synchronize().await, ["logs"]);
}

#[tokio::test(start_paused = true)]
async fn a_volume_that_cannot_be_measured_is_over_every_limit() {
    const REASON: &str =
        "EmptyDir volume \"data\" cannot be measured: too many or too deep directories. ";
    let mut f = fixture("unmeasurable", disk_only());
    let mut sized = with_volume();
    sized["volumes"][0]["emptyDir"]["sizeLimit"] = json!("1Gi");
    let mut limited = with_volume();
    limited["containers"][0]["resources"] = json!({"limits": {"ephemeral-storage": "1Gi"}});
    f.pod("db", 0, with_volume());
    f.volume_file("db", "0", 200_000);
    for (name, spec) in [
        ("sized", sized),
        ("limited", limited),
        ("free", with_volume()),
    ] {
        f.pod(name, 0, spec);
        let volume = format!("state/pods/{name}/volumes/kubernetes.io~empty-dir/data");
        crate::stats::disk::tests::make_too_long(&f.root.join(volume));
    }

    let mut over = f.manager.synchronize().await;
    over.sort_unstable();
    assert_eq!(over, ["limited", "sized"]);
    for pod in over {
        assert_eq!(f.pods.take_order(&pod).unwrap().message, REASON);
    }
    assert_eq!(f.manager.synchronize().await, ["free"]);
    let message = f.pods.take_order("free").unwrap().message;
    assert!(message.ends_with(REASON), "{message}");
}

#[tokio::test(start_paused = true)]
async fn pods_over_their_local_storage_limits_are_evicted() {
    let mut f = fixture("limits", memory_only());
    f.node_memory(100 * MI);
    f.pod(
        "scratch",
        0,
        json!({
            "containers": [{"name": "c", "image": "i"}],
            "volumes": [{"name": "work", "emptyDir": {"sizeLimit": "64Ki"}}],
        }),
    );
    let volume = f
        .root
        .join("state/pods/scratch/volumes/kubernetes.io~empty-dir/work");
    write(&volume.join("data"), "small");
    assert!(f.manager.synchronize().await.is_empty());

    f.pod(
        "logger",
        0,
        json!({"containers": [{"name": "c", "image": "i",
            "resources": {"limits": {"ephemeral-storage": "16Ki"}}}]}),
    );
    write(
        &f.root.join("logs/default_logger_logger/c/0.log"),
        &"x".repeat(100_000),
    );
    f.runs(&["logger"]);
    // The logs count although the runtime does not say what its containers use.
    f.runtime.fail_next(
        "ListContainerStats",
        RuntimeError::new(ErrorKind::Other, "cgroups: invalid group path"),
    );
    assert_eq!(f.manager.synchronize().await, ["logger"]);
    let order = f.pods.take_order("logger").unwrap();
    assert_eq!(
        order.message,
        "Pod ephemeral local storage usage exceeds the total limit of containers 16Ki. "
    );
    assert_eq!(order.disruption, None);

    write(&volume.join("big"), &"y".repeat(100_000));
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(f.manager.synchronize().await, ["scratch"]);
    assert_eq!(
        f.pods.take_order("scratch").unwrap().message,
        "Usage of EmptyDir volume \"work\" exceeds the limit \"64Ki\". "
    );
}

#[test]
fn messages_name_the_containers_above_their_requests() {
    use crate::stats::{ContainerStats, MemoryStats, PodReference};

    let pod: Pod = serde_json::from_value(json!({
        "metadata": {"name": "p", "namespace": "default", "uid": "u"},
        "spec": {
            "resources": {"requests": {"memory": "100Mi"}},
            "containers": [
                {"name": "big", "image": "i", "resources": {"requests": {"memory": "50Mi"}}},
                {"name": "small", "image": "i", "resources": {"requests": {"memory": "50Mi"}}},
            ],
        },
    }))
    .unwrap();
    let memory = |working_set: u64| {
        Some(MemoryStats {
            time: crate::api::time(0),
            available_bytes: None,
            usage_bytes: None,
            working_set_bytes: Some(working_set),
            rss_bytes: None,
            page_faults: None,
            major_page_faults: None,
            psi: None,
        })
    };
    let stats = PodStats {
        pod_ref: PodReference::default(),
        memory: memory(130 * MI),
        containers: vec![
            ContainerStats {
                name: "big".to_owned(),
                memory: memory(120 * MI),
                ..ContainerStats::default()
            },
            ContainerStats {
                name: "small".to_owned(),
                memory: memory(10 * MI),
                ..ContainerStats::default()
            },
        ],
        ..PodStats::default()
    };
    let (message, annotations) = eviction_message(
        Resource::Memory,
        &pod,
        Some(&stats),
        &[],
        &Observations::new(),
    );
    assert_eq!(
        message,
        "The node was low on resource: memory. Pod p was using 130Mi, request is 100Mi, has larger consumption of memory. Container big was using 120Mi, request is 50Mi, has larger consumption of memory. "
    );
    assert_eq!(annotations["offending_pod"], "p");
    assert_eq!(annotations["offending_pod_usage"], "130Mi");
    assert_eq!(annotations["offending_containers"], "big");
    assert_eq!(annotations["offending_containers_usage"], "120Mi");
    assert_eq!(annotations["starved_resource"], "memory");
}

#[tokio::test(start_paused = true)]
async fn a_look_that_panics_is_followed_by_another() {
    let mut f = fixture("panic", memory_only());
    f.pod("greedy", 300 * MI, container(""));
    f.node_memory(950 * MI);
    f.runtime.panic_next("ListContainerStats", 1);
    assert!(f.manager.look().await.is_empty());
    tokio::time::sleep(MONITORING_INTERVAL).await;
    assert_eq!(f.manager.look().await, ["greedy"]);
}
