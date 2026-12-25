//! The API as a client sees its answers, on a machine made of files: four CPUs and
//! 4 GiB that are one NUMA node.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};
use tokio::sync::Notify;
use v8s_api::client::fake::FakeClient;

use super::*;
use crate::Clock;
use crate::resource_managers::{CpuPolicy, MemoryPolicy, NodeReserved, Policies};

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

struct Node {
    dir: PathBuf,
    api: PodResources,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    fn new(policies: &Policies) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "v8s-pod-resources-{}-{}",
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
        write("cpu/online".to_owned(), "0-3\n".to_owned());
        for cpu in 0..4 {
            let topology = format!("cpu/cpu{cpu}/topology");
            write(format!("{topology}/core_id"), (cpu / 2).to_string());
            write(format!("{topology}/physical_package_id"), "0".to_owned());
        }
        let root = dir.join("root");
        let devices = DeviceManager::new(&root);
        let resources = Arc::new(ResourceManagers::new(
            policies,
            &dir.join("sys"),
            4 << 30,
            NodeReserved {
                cpu_millis: 0,
                memory_bytes: 1 << 30,
            },
            &root,
            devices.clone(),
        ));
        let client = Arc::new(FakeClient::new());
        let dra = Dra::new(client, Clock::starting_at(1_700_000_000), &root, "node");
        let api = PodResources::new(Arc::new(PodDirectory::default()), devices, resources, dra);
        Self { dir, api }
    }

    async fn run(&self, name: &str, spec: Value) {
        let pod: Pod = serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "ns", "uid": name},
            "spec": spec,
        }))
        .unwrap();
        self.api.resources.admit(&pod, &[]).await.unwrap();
        self.api
            .pods
            .put(name, Arc::new(pod), &Arc::new(Notify::new()));
    }
}

fn guaranteed(name: &str, cpu: &str) -> Value {
    let amounts = json!({"cpu": cpu, "memory": "1Gi"});
    json!({"name": name, "resources": {"requests": amounts, "limits": amounts}})
}

fn pinning() -> Policies {
    Policies {
        cpu: CpuPolicy::Static,
        memory: MemoryPolicy::Static,
        reserved_cpus: Some("0".to_owned()),
        reserved_memory: vec![(0, "memory".to_owned(), 1 << 30)],
        ..Policies::default()
    }
}

#[tokio::test]
async fn a_pods_containers_are_listed_with_what_is_their_own() {
    let node = Node::new(&pinning());
    // Part of a CPU is taken from what all containers share.
    let part = json!({"cpu": "500m", "memory": "256Mi"});
    let spec = json!({
        "initContainers": [
            guaranteed("setup", "1"),
            {
                "name": "sidecar", "restartPolicy": "Always",
                "resources": {"requests": part, "limits": part},
            },
        ],
        "containers": [guaranteed("main", "2")],
    });
    node.run("a", spec).await;

    let listed = node.api.list(Request::new(v1::ListPodResourcesRequest {}));
    let listed = listed.await.unwrap().into_inner().pod_resources;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (listed[0].name.as_str(), listed[0].namespace.as_str()),
        ("a", "ns")
    );
    let containers = &listed[0].containers;
    let names: Vec<&str> = containers.iter().map(|c| c.name.as_str()).collect();
    // The init container that ends is not among them.
    assert_eq!(names, ["sidecar", "main"]);
    assert!(containers[0].cpu_ids.is_empty());
    // Which two is the CPU manager's matter; the system's CPU is not among them.
    assert_eq!(containers[1].cpu_ids.len(), 2);
    assert!(
        containers[1]
            .cpu_ids
            .iter()
            .all(|cpu| (1..=3).contains(cpu))
    );
    assert_eq!(containers[1].memory.len(), 1);
    assert_eq!(containers[1].memory[0].memory_type, "memory");
    assert_eq!(containers[1].memory[0].size, 1 << 30);
    let nodes = containers[1].memory[0].topology.as_ref().unwrap();
    assert_eq!(nodes.nodes, [v1::NumaNode { id: 0 }]);
    assert!(containers[1].devices.is_empty());
    assert!(containers[1].dynamic_resources.is_empty());

    let get = |name: &str| {
        node.api.get(Request::new(v1::GetPodResourcesRequest {
            pod_name: name.to_owned(),
            pod_namespace: "ns".to_owned(),
        }))
    };
    let one = get("a").await.unwrap().into_inner().pod_resources.unwrap();
    assert_eq!(one, listed[0]);
    let missing = get("b").await.unwrap_err();
    assert_eq!(missing.code(), tonic::Code::Unknown);
    assert_eq!(missing.message(), "pod b in namespace ns not found");
}

#[tokio::test]
async fn what_there_is_to_give_leaves_out_the_systems_share() {
    let node = Node::new(&pinning());
    let request = || Request::new(v1::AllocatableResourcesRequest {});
    let all = node.api.get_allocatable_resources(request()).await;
    let all = all.unwrap().into_inner();
    assert_eq!(all.cpu_ids, [1, 2, 3]);
    assert_eq!(all.memory.len(), 1);
    assert_eq!(all.memory[0].size, 3 << 30);
    assert!(all.devices.is_empty());

    let unpinned = Node::new(&Policies::default());
    let all = unpinned.api.get_allocatable_resources(request()).await;
    let all = all.unwrap().into_inner();
    assert!(all.cpu_ids.is_empty() && all.memory.is_empty());
}

#[test]
fn a_device_is_listed_once_for_each_numa_node_it_is_on() {
    let anywhere = device_entries("vendor.example/gpu", "gpu-0", &[]);
    assert_eq!(anywhere.len(), 1);
    assert_eq!(anywhere[0].device_ids, ["gpu-0"]);
    assert_eq!(anywhere[0].topology, None);
    let on_two = device_entries("vendor.example/gpu", "gpu-1", &[0, 1]);
    let nodes: Vec<i64> = on_two
        .iter()
        .map(|entry| entry.topology.as_ref().unwrap().nodes[0].id)
        .collect();
    assert_eq!(nodes, [0, 1]);
}
