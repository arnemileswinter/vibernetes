//! The managers together, on a machine made of files: two sockets that are NUMA nodes
//! of their own, each with two cores of two threads and 8 GiB.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

use super::*;

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

struct Machine {
    dir: PathBuf,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Machine {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "v8s-managers-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let system = dir.join("sys/devices/system");
        let write = |path: String, content: String| {
            let path = system.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        };
        write("cpu/online".to_owned(), "0-7\n".to_owned());
        for cpu in 0..8 {
            let topology = format!("cpu/cpu{cpu}/topology");
            write(format!("{topology}/core_id"), ((cpu % 4) / 2).to_string());
            write(
                format!("{topology}/physical_package_id"),
                (cpu / 4).to_string(),
            );
        }
        for node in 0..2 {
            let first = node * 4;
            write(
                format!("node/node{node}/cpulist"),
                format!("{first}-{}\n", first + 3),
            );
            write(
                format!("node/node{node}/meminfo"),
                format!("Node {node} MemTotal:       8388608 kB\n"),
            );
        }
        Self { dir }
    }

    fn managers(&self, policies: &Policies) -> ResourceManagers {
        let root = self.dir.join("root");
        let devices = DeviceManager::new(&root);
        let reserved = NodeReserved {
            cpu_millis: 0,
            memory_bytes: 1 << 30,
        };
        let sys = self.dir.join("sys");
        ResourceManagers::new(policies, &sys, 16 << 30, reserved, &root, devices)
    }
}

fn pinning(topology: TopologyPolicy) -> Policies {
    Policies {
        cpu: CpuPolicy::Static,
        memory: MemoryPolicy::Static,
        topology,
        reserved_cpus: Some("0".to_owned()),
        reserved_memory: vec![(0, MEMORY.to_owned(), 1 << 30)],
        ..Policies::default()
    }
}

fn pod(uid: &str, containers: &Value) -> Pod {
    serde_json::from_value(json!({
        "metadata": {"name": uid, "namespace": "ns", "uid": uid},
        "spec": {"containers": containers},
    }))
    .unwrap()
}

fn guaranteed(name: &str, cpu: &str, memory: &str) -> Value {
    let amounts = json!({"cpu": cpu, "memory": memory});
    json!({"name": name, "resources": {"requests": amounts, "limits": amounts}})
}

fn cpuset(managers: &ResourceManagers, pod: &Pod, name: &str) -> (Option<String>, Option<String>) {
    let (container, _) = containers(pod)
        .into_iter()
        .find(|(container, _)| container.name == name)
        .unwrap();
    managers.cpuset(pod, container)
}

#[tokio::test]
async fn nothing_is_pinned_unless_configured() {
    let machine = Machine::new();
    let managers = machine.managers(&Policies::default());
    let the_pod = pod("a", &json!([guaranteed("main", "2", "1Gi")]));
    managers.admit(&the_pod, &[]).await.unwrap();
    assert_eq!(cpuset(&managers, &the_pod, "main"), (None, None));
    assert!(managers.allocatable_cpus().is_empty());
    assert!(managers.allocatable_memory().is_empty());
}

#[tokio::test]
async fn whole_cpus_of_guaranteed_pods_are_their_own() {
    let machine = Machine::new();
    let managers = machine.managers(&pinning(TopologyPolicy::None));
    let exclusive = pod("a", &json!([guaranteed("main", "2", "1Gi")]));
    managers.admit(&exclusive, &[]).await.unwrap();
    assert_eq!(
        cpuset(&managers, &exclusive, "main"),
        (Some("2-3".to_owned()), Some("0".to_owned()))
    );
    assert_eq!(managers.container_cpus("a", "main"), [2, 3]);
    assert_eq!(managers.container_memory("a", "main")[0].size, 1 << 30);

    // Part of a CPU, or a pod that is not Guaranteed: the shared pool, memory anywhere.
    let fraction = pod("b", &json!([guaranteed("main", "1500m", "1Gi")]));
    managers.admit(&fraction, &["a"]).await.unwrap();
    assert_eq!(
        cpuset(&managers, &fraction, "main").0,
        Some("0-1,4-7".to_owned())
    );
    let burstable = pod(
        "c",
        &json!([{"name": "main", "resources": {"requests": {"cpu": "2"}}}]),
    );
    managers.admit(&burstable, &["a", "b"]).await.unwrap();
    assert_eq!(
        cpuset(&managers, &burstable, "main"),
        (Some("0-1,4-7".to_owned()), None)
    );

    let greedy = pod("d", &json!([guaranteed("main", "6", "1Gi")]));
    let refused = managers.admit(&greedy, &["a", "b", "c"]).await.unwrap_err();
    assert_eq!(refused.reason, "OutOfcpu");
    assert_eq!(
        refused.message,
        "not enough cpus available to satisfy request: requested=6, available=5"
    );
    // Once the first pod is gone its CPUs are in the pool again.
    managers.admit(&burstable, &["b"]).await.unwrap();
    assert_eq!(
        cpuset(&managers, &burstable, "main").0,
        Some("0-7".to_owned())
    );
}

#[tokio::test]
async fn a_pod_that_cannot_be_aligned_is_refused_as_the_policy_says() {
    let machine = Machine::new();
    // Six CPUs are on no single node.
    let wide = pod("a", &json!([guaranteed("main", "6", "1Gi")]));
    let strict = machine.managers(&pinning(TopologyPolicy::SingleNumaNode));
    let refused = strict.admit(&wide, &[]).await.unwrap_err();
    assert_eq!(refused.reason, "TopologyAffinityError");
    assert_eq!(
        refused.message,
        "Resources cannot be allocated with Topology locality"
    );
    assert!(strict.container_cpus("a", "main").is_empty());

    let lenient = Machine::new();
    let lenient = lenient.managers(&pinning(TopologyPolicy::BestEffort));
    lenient.admit(&wide, &[]).await.unwrap();
    assert_eq!(lenient.container_cpus("a", "main").len(), 6);
}

#[tokio::test]
async fn with_the_pod_as_scope_its_containers_share_their_nodes() {
    let machine = Machine::new();
    let policies = Policies {
        topology_scope: TopologyScope::Pod,
        ..pinning(TopologyPolicy::SingleNumaNode)
    };
    let managers = machine.managers(&policies);
    let the_pod = pod(
        "a",
        &json!([guaranteed("one", "2", "1Gi"), guaranteed("two", "2", "1Gi")]),
    );
    managers.admit(&the_pod, &[]).await.unwrap();
    let nodes = |name| cpuset(&managers, &the_pod, name).1;
    assert_eq!(nodes("one"), nodes("two"));
    assert!(nodes("one").is_some());
}

#[tokio::test]
async fn policies_the_machine_cannot_honour_keep_every_pod_out() {
    let machine = Machine::new();
    let unreserved = Policies {
        cpu: CpuPolicy::Static,
        ..Policies::default()
    };
    let managers = machine.managers(&unreserved);
    let plain = pod("a", &json!([{"name": "main"}]));
    let refused = managers.admit(&plain, &[]).await.unwrap_err();
    assert_eq!(refused.reason, "UnexpectedAdmissionError");
    assert!(refused.message.contains("reserved"), "{}", refused.message);
}

#[tokio::test]
async fn reserved_memory_that_does_not_add_up_keeps_every_pod_out() {
    let machine = Machine::new();
    let short = Policies {
        reserved_memory: vec![(0, MEMORY.to_owned(), 512 << 20)],
        ..pinning(TopologyPolicy::None)
    };
    let managers = machine.managers(&short);
    let plain = pod("a", &json!([{"name": "main"}]));
    let refused = managers.admit(&plain, &[]).await.unwrap_err();
    assert_eq!(refused.reason, "UnexpectedAdmissionError");
    assert!(
        refused.message.contains("determined by Node Allocatable"),
        "{}",
        refused.message
    );
}

#[tokio::test]
async fn more_numa_nodes_than_allowed_keep_every_pod_out() {
    let machine = Machine::new();
    let mut policies = pinning(TopologyPolicy::BestEffort);
    policies.topology_options.max_allowable_numa_nodes = 1;
    let plain = pod("a", &json!([{"name": "main"}]));
    let refused = machine.managers(&policies).admit(&plain, &[]).await;
    let message = refused.unwrap_err().message;
    assert!(message.contains("more than 1 NUMA Nodes"), "{message}");
}

#[test]
fn the_kubelets_flags_set_the_policies() {
    let mut policies = Policies::default();
    for (name, value) in [
        ("cpu-manager-policy", "static"),
        ("cpu-manager-policy-options", "full-pcpus-only=true"),
        ("memory-manager-policy", "Static"),
        ("topology-manager-policy", "single-numa-node"),
        (
            "topology-manager-policy-options",
            "max-allowable-numa-nodes=16",
        ),
        ("topology-manager-scope", "pod"),
        ("reserved-cpus", "0-1"),
        (
            "reserved-memory",
            "0:memory=1Gi,hugepages-2Mi=64Mi;1:memory=512Mi",
        ),
        ("reserved-memory", "2:memory=1Gi"),
    ] {
        assert!(Policies::FLAGS.contains(&name));
        policies.set(name, value).unwrap();
    }
    let expected = Policies {
        cpu: CpuPolicy::Static,
        memory: MemoryPolicy::Static,
        topology: TopologyPolicy::SingleNumaNode,
        topology_scope: TopologyScope::Pod,
        reserved_cpus: Some("0-1".to_owned()),
        reserved_memory: vec![
            (0, MEMORY.to_owned(), 1 << 30),
            (0, "hugepages-2Mi".to_owned(), 64 << 20),
            (1, MEMORY.to_owned(), 512 << 20),
            (2, MEMORY.to_owned(), 1 << 30),
        ],
        cpu_options: CpuOptions {
            full_pcpus_only: true,
            ..CpuOptions::default()
        },
        topology_options: TopologyOptions {
            max_allowable_numa_nodes: 16,
            ..TopologyOptions::default()
        },
    };
    assert_eq!(policies, expected);
    assert!(
        policies
            .set("cpu-manager-policy-options", "align-by-socket=true")
            .is_err()
    );
    assert!(policies.set("reserved-memory", "0:cpu=1").is_err());
    assert!(policies.set("reserved-memory", "0=1Gi").is_err());
    assert!(policies.set("reserved-memory", "x:memory=1Gi").is_err());
    assert!(policies.set("cpu-manager-policy", "dynamic").is_err());
    assert!(policies.set("reserved-cpus", "3-1").is_err());
    assert!(policies.set("max-pods", "10").is_err());
}
