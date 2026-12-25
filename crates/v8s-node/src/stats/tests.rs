use std::net::IpAddr;

use serde_json::json;

use super::*;
use crate::cri::fake::FakeRuntime;

const MIB: u64 = 1024 * 1024;

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("v8s-stats-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn machine() -> Machine {
    Machine {
        cpus: 4,
        memory_bytes: 1024 * MIB,
        ephemeral_storage_bytes: 0,
        machine_id: String::new(),
        system_uuid: String::new(),
        boot_id: String::new(),
        kernel_version: String::new(),
        os_image: String::new(),
        hugepages: Vec::new(),
        swap_bytes: 0,
    }
}

fn pod(value: serde_json::Value) -> Arc<Pod> {
    Arc::new(serde_json::from_value(value).unwrap())
}

fn wrapped(value: u64) -> Option<v1::UInt64Value> {
    Some(v1::UInt64Value { value })
}

struct Fixture {
    root: PathBuf,
    runtime: Arc<FakeRuntime>,
    provider: StatsProvider<FakeRuntime>,
}

fn fixture(name: &str) -> Fixture {
    let root = temp(name);
    let clock = Clock::starting_at(1_000);
    let runtime = FakeRuntime::new(clock);
    let ip: IpAddr = "192.168.1.7".parse().unwrap();
    let mut config = Config::new("n1", vec![ip]);
    config.cgroup_root = root.join("cgroup");
    config.root_dir = root.join("state");
    config.pod_logs_dir = root.join("logs");
    std::fs::create_dir_all(&config.root_dir).unwrap();
    let mut provider = StatsProvider::new(runtime.clone(), clock, &config, &machine());
    provider.proc = root.join("proc");
    Fixture {
        root,
        runtime,
        provider,
    }
}

#[tokio::test]
async fn memory_set_aside_as_huge_pages_is_not_available() {
    let mut f = fixture("huge-pages");
    write(
        &f.root.join("cgroup/memory.stat"),
        &format!("anon {}\nfile 0\ninactive_file 0\n", 300 * MIB),
    );
    for (huge_pages, available) in [(0, 724), (200, 524), (800, 0)] {
        f.provider.huge_page_bytes = huge_pages * MIB;
        let memory = f.provider.summary(&[]).await.node.memory.unwrap();
        assert_eq!(memory.available_bytes, Some(available * MIB));
        assert_eq!(memory.working_set_bytes, Some(300 * MIB));
    }
}

#[tokio::test(start_paused = true)]
async fn node_memory_and_cpu_come_from_the_root_cgroup() {
    let f = fixture("node");
    let cgroup = f.root.join("cgroup");
    write(
        &cgroup.join("memory.stat"),
        &format!(
            "anon {}\nfile {}\ninactive_file {}\npgfault 7\npgmajfault 2\n",
            300 * MIB,
            200 * MIB,
            150 * MIB
        ),
    );
    write(
        &cgroup.join("cpu.stat"),
        "usage_usec 2000000\nuser_usec 1\n",
    );
    let pods = cgroup.join(PODS_CGROUP);
    write(&pods.join("memory.current"), &(100 * MIB).to_string());
    write(
        &pods.join("memory.stat"),
        &format!("anon 5\ninactive_file {}\n", 40 * MIB),
    );
    write(&pods.join("memory.max"), &(512 * MIB).to_string());
    write(&f.root.join("proc/sys/kernel/pid_max"), "4194304\n");
    write(&f.root.join("proc/sys/kernel/threads-max"), "7000\n");
    write(&f.root.join("proc/loadavg"), "0.10 0.20 0.30 2/345 6789\n");

    let first = f.provider.summary(&[]).await.node;
    let memory = first.memory.clone().unwrap();
    assert_eq!(memory.usage_bytes, Some(500 * MIB));
    assert_eq!(memory.working_set_bytes, Some(350 * MIB));
    assert_eq!(memory.available_bytes, Some(674 * MIB));
    assert_eq!(memory.rss_bytes, Some(300 * MIB));
    assert_eq!(memory.page_faults, Some(7));
    assert_eq!(memory.major_page_faults, Some(2));
    let cpu = first.cpu.clone().unwrap();
    assert_eq!(cpu.usage_core_nano_seconds, Some(2_000_000_000));
    assert_eq!(cpu.usage_nano_cores, None);
    let all_pods = first.system_container(PODS_CONTAINER).unwrap();
    let memory = all_pods.memory.clone().unwrap();
    assert_eq!(memory.working_set_bytes, Some(60 * MIB));
    assert_eq!(memory.available_bytes, Some(452 * MIB));
    let rlimit = first.rlimit.clone().unwrap();
    assert_eq!(rlimit.max_pid, Some(7000));
    assert_eq!(rlimit.running_processes, Some(345));
    let fs = first.fs.unwrap();
    assert!(fs.capacity_bytes.unwrap() >= fs.available_bytes.unwrap());
    assert!(fs.inodes.unwrap() >= fs.inodes_free.unwrap());

    // Half a core for ten seconds.
    tokio::time::sleep(Duration::from_secs(10)).await;
    write(&cgroup.join("cpu.stat"), "usage_usec 7000000\n");
    let second = f.provider.summary(&[]).await.node;
    assert_eq!(second.cpu.unwrap().usage_nano_cores, Some(500_000_000));
}

#[tokio::test(start_paused = true)]
async fn pods_combine_their_cgroup_the_runtime_and_the_disk() {
    let f = fixture("pod");
    let pod = pod(json!({
        "metadata": {"name": "p", "namespace": "ns", "uid": "u1"},
        "spec": {
            "containers": [{"name": "c", "image": "i",
                "resources": {"requests": {"memory": "10Mi"}}}],
            "volumes": [
                {"name": "scratch", "emptyDir": {}},
                {"name": "ram", "emptyDir": {"medium": "Memory"}},
            ],
        },
    }));
    let cgroup = f.root.join("cgroup").join(pod_cgroup_path(&pod));
    write(&cgroup.join("memory.current"), &(50 * MIB).to_string());
    write(
        &cgroup.join("memory.stat"),
        &format!("anon {}\ninactive_file {}\n", 20 * MIB, 10 * MIB),
    );
    write(&cgroup.join("memory.max"), "max\n");
    write(&cgroup.join("cpu.stat"), "usage_usec 5\n");
    write(&cgroup.join("pids.current"), "12\n");
    write(&f.root.join("logs/ns_p_u1/c/0.log"), &"x".repeat(20_000));
    let volumes = f.root.join("state/pods/u1/volumes").join(EMPTY_DIR_PLUGIN);
    write(&volumes.join("scratch/data"), &"y".repeat(100_000));
    write(&volumes.join("ram/data"), "z");
    f.runtime.set_sandbox_stats(vec![v1::PodSandboxStats {
        attributes: Some(v1::PodSandboxAttributes {
            metadata: Some(v1::PodSandboxMetadata {
                uid: "u1".to_owned(),
                ..v1::PodSandboxMetadata::default()
            }),
            ..v1::PodSandboxAttributes::default()
        }),
        linux: Some(v1::LinuxPodSandboxStats {
            network: Some(v1::NetworkUsage {
                default_interface: Some(v1::NetworkInterfaceUsage {
                    name: "eth0".to_owned(),
                    rx_bytes: wrapped(11),
                    tx_bytes: wrapped(22),
                    ..v1::NetworkInterfaceUsage::default()
                }),
                ..v1::NetworkUsage::default()
            }),
            containers: vec![v1::ContainerStats {
                attributes: Some(v1::ContainerAttributes {
                    metadata: Some(v1::ContainerMetadata {
                        name: "c".to_owned(),
                        attempt: 0,
                    }),
                    ..v1::ContainerAttributes::default()
                }),
                memory: Some(v1::MemoryUsage {
                    working_set_bytes: wrapped(30 * MIB),
                    ..v1::MemoryUsage::default()
                }),
                writable_layer: Some(v1::FilesystemUsage {
                    used_bytes: wrapped(4096),
                    inodes_used: wrapped(3),
                    ..v1::FilesystemUsage::default()
                }),
                ..v1::ContainerStats::default()
            }],
            ..v1::LinuxPodSandboxStats::default()
        }),
        ..v1::PodSandboxStats::default()
    }]);

    let summary = f.provider.summary(std::slice::from_ref(&pod)).await;
    let stats = summary.pod("u1").unwrap();
    let memory = stats.memory.clone().unwrap();
    assert_eq!(memory.working_set_bytes, Some(40 * MIB));
    assert_eq!(
        memory.available_bytes,
        Some(984 * MIB),
        "no limit: the machine's memory"
    );
    assert_eq!(stats.process.clone().unwrap().process_count, Some(12));
    let network = stats.network.clone().unwrap();
    assert_eq!(
        (network.default.rx_bytes, network.default.tx_bytes),
        (Some(11), Some(22))
    );
    let container = &stats.containers[0];
    assert_eq!(
        container.memory.clone().unwrap().working_set_bytes,
        Some(30 * MIB)
    );
    assert_eq!(container.rootfs.clone().unwrap().used_bytes, Some(4096));
    let logs = container.logs.clone().unwrap().used_bytes.unwrap();
    assert!(logs >= 20_000, "{logs}");
    assert_eq!(stats.volumes.len(), 1, "memory-backed volumes hold no disk");
    let scratch = stats.volumes[0].fs.used_bytes.unwrap();
    assert!(scratch >= 100_000, "{scratch}");
    assert_eq!(stats.volumes[0].fs.inodes_used, Some(2));
    assert_eq!(
        stats.ephemeral_storage.clone().unwrap().used_bytes,
        Some(4096 + logs + scratch)
    );

    // Sizes on disk are measured again only once they are old.
    write(&volumes.join("scratch/more"), &"y".repeat(100_000));
    let again = f.provider.summary(std::slice::from_ref(&pod)).await;
    assert_eq!(
        again.pod("u1").unwrap().volumes[0].fs.used_bytes,
        Some(scratch)
    );
    tokio::time::sleep(DISK_USAGE_MAX_AGE).await;
    let later = f.provider.summary(std::slice::from_ref(&pod)).await;
    assert!(later.pod("u1").unwrap().volumes[0].fs.used_bytes.unwrap() > scratch + 90_000);

    let wire = serde_json::to_value(&later).unwrap();
    assert_eq!(wire["pods"][0]["podRef"]["uid"], "u1");
    assert_eq!(wire["pods"][0]["network"]["rxBytes"], 11);
    assert_eq!(wire["pods"][0]["volume"][0]["name"], "scratch");
    assert!(wire["pods"][0]["ephemeral-storage"]["usedBytes"].is_u64());
    assert_eq!(wire["pods"][0]["process_stats"]["process_count"], 12);
    assert_eq!(wire["node"]["nodeName"], "n1");
}

#[tokio::test]
async fn volumes_of_claims_are_named_and_do_not_count_as_ephemeral_storage() {
    use crate::volume::{Figures, Measured};
    let mut f = fixture("claims");
    let usage = Arc::new(VolumeUsage::default());
    usage.record(
        "u1",
        "data",
        Some(Measured {
            claim: Some("data-web-0".to_owned()),
            unix_nanos: 1_000_000_000_000,
            figures: Figures {
                available_bytes: 60 * MIB,
                capacity_bytes: 100 * MIB,
                used_bytes: 40 * MIB,
                inodes_free: 90,
                inodes: 100,
                inodes_used: 10,
            },
        }),
    );
    f.provider = f.provider.with_volume_usage(usage);
    let pod = pod(json!({
        "metadata": {"name": "p", "namespace": "ns", "uid": "u1"},
        "spec": {"containers": [],
            "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "data-web-0"}}]},
    }));

    let summary = f.provider.summary(std::slice::from_ref(&pod)).await;
    let wire = serde_json::to_value(&summary).unwrap();
    assert_eq!(
        wire["pods"][0]["volume"],
        json!([{
            "name": "data",
            "pvcRef": {"name": "data-web-0", "namespace": "ns"},
            "time": "1970-01-01T00:16:40Z",
            "availableBytes": 60 * MIB,
            "capacityBytes": 100 * MIB,
            "usedBytes": 40 * MIB,
            "inodesFree": 90,
            "inodes": 100,
            "inodesUsed": 10,
        }])
    );
    assert_eq!(wire["pods"][0]["ephemeral-storage"]["usedBytes"], 0);
}

#[tokio::test]
async fn image_filesystem_is_the_one_the_runtime_names() {
    let f = fixture("imagefs");
    assert_eq!(f.provider.image_fs().await, None);
    f.runtime.set_image_fs(v1::ImageFsInfoResponse {
        image_filesystems: vec![v1::FilesystemUsage {
            fs_id: Some(v1::FilesystemIdentifier {
                mountpoint: f.root.to_string_lossy().into_owned(),
            }),
            used_bytes: wrapped(123),
            inodes_used: wrapped(4),
            ..v1::FilesystemUsage::default()
        }],
        ..v1::ImageFsInfoResponse::default()
    });
    let stats = f.provider.image_fs().await.unwrap();
    assert_eq!(stats.used_bytes, Some(123));
    assert_eq!(stats.inodes_used, Some(4));
    assert!(stats.capacity_bytes.unwrap() > 0);
    assert_eq!(f.provider.has_dedicated_image_fs().await, Some(false));
}

#[tokio::test(start_paused = true)]
async fn a_container_started_when_the_runtime_created_it() {
    let f = fixture("start-time");
    let pod = pod(json!({
        "metadata": {"name": "p", "namespace": "ns", "uid": "u1"},
        "spec": {"containers": [{"name": "c", "image": "i"}]},
    }));
    let metadata = |name: &str| {
        Some(v1::ContainerMetadata {
            name: name.to_owned(),
            attempt: 0,
        })
    };
    f.runtime.add_local_image("i");
    let sandbox = v1::PodSandboxConfig::default();
    let sandbox_id = f
        .runtime
        .run_pod_sandbox(sandbox.clone(), String::new())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let config = v1::ContainerConfig {
        metadata: metadata("c"),
        image: Some(v1::ImageSpec {
            image: "i".to_owned(),
            ..v1::ImageSpec::default()
        }),
        ..v1::ContainerConfig::default()
    };
    let id = f
        .runtime
        .create_container(&sandbox_id, config, sandbox)
        .await
        .unwrap();
    f.runtime.set_sandbox_stats(vec![v1::PodSandboxStats {
        attributes: Some(v1::PodSandboxAttributes {
            metadata: Some(v1::PodSandboxMetadata {
                uid: "u1".to_owned(),
                ..v1::PodSandboxMetadata::default()
            }),
            ..v1::PodSandboxAttributes::default()
        }),
        linux: Some(v1::LinuxPodSandboxStats {
            containers: vec![v1::ContainerStats {
                attributes: Some(v1::ContainerAttributes {
                    id: id.clone(),
                    metadata: metadata("c"),
                    ..v1::ContainerAttributes::default()
                }),
                ..v1::ContainerStats::default()
            }],
            ..v1::LinuxPodSandboxStats::default()
        }),
        ..v1::PodSandboxStats::default()
    }]);
    let created = f.runtime.list_containers(None).await.unwrap()[0].created_at;
    let summary = f.provider.summary(&[pod]).await;
    let container = &summary.pod("u1").unwrap().containers[0];
    assert_eq!(container.start_time, Some(api::time_from_nanos(created)));
}

#[tokio::test(start_paused = true)]
async fn swap_and_stalls_are_reported_at_every_level() {
    let f = fixture("stalls");
    let pod = pod(json!({
        "metadata": {"name": "p", "namespace": "ns", "uid": "u1"},
        "spec": {"containers": [{"name": "c", "image": "i"}]},
    }));
    let cgroup = f.root.join("cgroup");
    let of_pod = cgroup.join(pod_cgroup_path(&pod));
    let agent = "system.slice/agent.service";
    let stall = "some avg10=1.50 avg60=0.25 avg300=0.00 total=2500\n\
                 full avg10=0.00 avg60=0.00 avg300=0.00 total=40\n";
    for dir in [
        cgroup.clone(),
        cgroup.join(agent),
        cgroup.join(RUNTIME_CGROUP),
        of_pod.clone(),
        of_pod.join("cri-containerd-abc.scope"),
    ] {
        write(&dir.join("cpu.stat"), "usage_usec 5\n");
        write(&dir.join("memory.stat"), "anon 5\n");
        write(&dir.join("memory.swap.current"), "30\n");
        write(&dir.join("memory.swap.max"), "max\n");
        for resource in ["cpu", "memory", "io"] {
            write(&dir.join(format!("{resource}.pressure")), stall);
        }
    }
    let limit = of_pod.join("cri-containerd-abc.scope/memory.swap.max");
    write(&limit, "100\n");
    let proc = f.root.join("proc");
    write(&proc.join("self/cgroup"), &format!("0::/{agent}\n"));
    write(&proc.join("stat"), "cpu 1\nbtime 700\n");
    write(&proc.join("meminfo"), "SwapTotal: 9 kB\nSwapFree: 5 kB\n");
    write(
        &proc.join("1/net/dev"),
        "Inter-|\n face |\n lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n\
         eth0: 10 2 1 3 0 0 0 0 20 4 5 6 0 0 0 0\n",
    );
    f.runtime.set_sandbox_stats(vec![v1::PodSandboxStats {
        attributes: Some(v1::PodSandboxAttributes {
            metadata: Some(v1::PodSandboxMetadata {
                uid: "u1".to_owned(),
                ..v1::PodSandboxMetadata::default()
            }),
            ..v1::PodSandboxAttributes::default()
        }),
        linux: Some(v1::LinuxPodSandboxStats {
            containers: vec![v1::ContainerStats {
                attributes: Some(v1::ContainerAttributes {
                    id: "abc".to_owned(),
                    metadata: Some(v1::ContainerMetadata {
                        name: "c".to_owned(),
                        attempt: 0,
                    }),
                    ..v1::ContainerAttributes::default()
                }),
                cpu: Some(v1::CpuUsage::default()),
                memory: Some(v1::MemoryUsage::default()),
                ..v1::ContainerStats::default()
            }],
            ..v1::LinuxPodSandboxStats::default()
        }),
        ..v1::PodSandboxStats::default()
    }]);

    let wire = serde_json::to_value(f.provider.summary(&[pod]).await).unwrap();
    let expected = json!({
        "full": {"total": 40, "avg10": 0.0, "avg60": 0.0, "avg300": 0.0},
        "some": {"total": 2500, "avg10": 1.5, "avg60": 0.25, "avg300": 0.0},
    });
    let node = &wire["node"];
    let stats = &wire["pods"][0];
    let container = &stats["containers"][0];
    for level in [node, stats, container] {
        for resource in ["cpu", "memory", "io"] {
            assert_eq!(level[resource]["psi"], expected, "{resource} of {level}");
        }
    }
    assert_eq!(node["swap"]["swapUsageBytes"], 4096);
    assert_eq!(node["startTime"], "1970-01-01T00:11:40Z");
    assert_eq!(node["network"]["name"], "eth0");
    assert_eq!(node["network"]["rxErrors"], 1);
    assert_eq!(node["network"]["interfaces"][0]["txBytes"], 20);
    assert_eq!(stats["swap"]["swapUsageBytes"], 30);
    assert_eq!(stats["swap"]["swapAvailableBytes"], json!(null));
    assert_eq!(container["swap"]["swapAvailableBytes"], 70);
    let system: Vec<_> = node["systemContainers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(system, ["kubelet", "runtime", "pods"]);
    assert_eq!(
        node["systemContainers"][0]["startTime"],
        "1970-01-01T00:16:40Z"
    );
}
