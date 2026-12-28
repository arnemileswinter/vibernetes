use std::net::IpAddr;

use bytes::Bytes;
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::Event;
use serde_json::json;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{
    BoxFuture, DeleteOptions, ListOptions, Object, ObjectList, Patch, WatchOptions, WatchStream,
    WriteOptions, answer_limit,
};
use v8s_api::time::Time;

use super::*;
use crate::api::{EVENTS, LEASES};
use crate::config::{Reserved, Taint as ConfigTaint};
use crate::cri::fake::FakeRuntime;
use crate::slices::Limits;
use crate::systemd::fake::FakeSystemd;

fn machine() -> Machine {
    Machine {
        cpus: 4,
        memory_bytes: 1_014_532 * 1024,
        ephemeral_storage_bytes: 16 * 1024 * 1024 * 1024,
        machine_id: "mid".to_owned(),
        system_uuid: "uuid".to_owned(),
        boot_id: "boot".to_owned(),
        kernel_version: "6.12.1".to_owned(),
        os_image: "NixOS".to_owned(),
        hugepages: Vec::new(),
        swap_bytes: 0,
    }
}

struct Fixture {
    client: Arc<FakeClient>,
    runtime: Arc<FakeRuntime>,
    alerts: Arc<Alerts>,
    lease: NodeLease,
    lifecycle: NodeLifecycle<FakeRuntime>,
}

impl Fixture {
    async fn register(&mut self) -> Result<()> {
        self.lifecycle.check.check().await;
        self.lifecycle.register().await
    }
}

fn fixture(configure: impl FnOnce(&mut Config)) -> Fixture {
    let client = Arc::new(FakeClient::new());
    fixture_with(client.clone(), client, configure)
}

/// The agent reaches the API of `client` through `reached`.
fn fixture_with(
    client: Arc<FakeClient>,
    reached: Arc<dyn Client>,
    configure: impl FnOnce(&mut Config),
) -> Fixture {
    let clock = Clock::starting_at(1_000_000);
    client.set_now(Time::from_unix(1_000_000));
    let runtime = FakeRuntime::new(clock);
    let ip: IpAddr = "192.168.1.7".parse().unwrap();
    let mut config = Config::new("n1", vec![ip]);
    configure(&mut config);
    let (events, task) = EventRecorder::new(client.clone(), clock, "n1");
    tokio::spawn(task);
    let alerts = Arc::new(Alerts::default());
    let lifecycle = NodeLifecycle::new(
        reached.clone(),
        runtime.clone(),
        clock,
        Arc::new(config),
        machine(),
        Arc::new(RuntimeHealth::default()),
        alerts.clone(),
        events,
    );
    Fixture {
        client,
        runtime,
        alerts,
        lease: NodeLease::new(reached, clock, "n1"),
        lifecycle,
    }
}

async fn node(client: &FakeClient) -> Node {
    client
        .get(&ResourceRef::cluster(NODES, "n1"))
        .await
        .unwrap()
        .decode()
        .unwrap()
}

fn condition<'a>(node: &'a Node, type_: &str) -> &'a NodeCondition {
    node.status
        .as_ref()
        .unwrap()
        .conditions
        .as_ref()
        .unwrap()
        .iter()
        .find(|c| c.type_ == type_)
        .unwrap()
}

#[test]
fn quantities_are_canonical() {
    assert_eq!(binary_quantity(1_014_532 * 1024).0, "1014532Ki");
    assert_eq!(binary_quantity(1 << 30).0, "1Gi");
    assert_eq!(binary_quantity(1000).0, "1000");
    assert_eq!(binary_quantity(0).0, "0");
    assert_eq!(cpu_quantity(4000).0, "4");
    assert_eq!(cpu_quantity(3800).0, "3800m");
}

#[tokio::test(start_paused = true)]
async fn registers_with_labels_capacity_and_conditions() {
    let mut f = fixture(|config| {
        config.system_reserved = Reserved {
            cpu_millis: 200,
            memory_bytes: 50 * 1024 * 1024,
            ephemeral_storage_bytes: 1024 * 1024 * 1024,
            pids: 0,
        };
        config
            .node_labels
            .insert("role".to_owned(), "edge".to_owned());
        config.register_with_taints.push(ConfigTaint {
            key: "dedicated".to_owned(),
            value: "x".to_owned(),
            effect: "NoSchedule".to_owned(),
        });
    });
    f.register().await.unwrap();
    let node = node(&f.client).await;
    let labels = node.metadata.labels.as_ref().unwrap();
    assert_eq!(labels["kubernetes.io/hostname"], "n1");
    assert_eq!(labels["kubernetes.io/os"], "linux");
    assert_eq!(labels["kubernetes.io/arch"], architecture());
    assert_eq!(labels["role"], "edge");
    let taints = node.spec.as_ref().unwrap().taints.as_ref().unwrap();
    assert_eq!(taints[0].key, "dedicated");

    let status = node.status.as_ref().unwrap();
    let capacity = status.capacity.as_ref().unwrap();
    assert_eq!(capacity["cpu"].0, "4");
    assert_eq!(capacity["memory"].0, "1014532Ki");
    assert_eq!(capacity["pods"].0, "110");
    assert_eq!(capacity["ephemeral-storage"].0, "16Gi");
    let allocatable = status.allocatable.as_ref().unwrap();
    assert_eq!(allocatable["cpu"].0, "3800m");
    // 1014532Ki - 50Mi reserved - 100Mi eviction threshold.
    assert_eq!(allocatable["memory"].0, "860932Ki");
    // 16Gi - 1Gi reserved - the tenth the eviction threshold keeps free.
    assert_eq!(allocatable["ephemeral-storage"].0, "15247133901");
    let addresses = status.addresses.as_ref().unwrap();
    assert_eq!(addresses[0].type_, "InternalIP");
    assert_eq!(addresses[0].address, "192.168.1.7");
    assert_eq!(addresses[1].type_, "Hostname");
    let info = status.node_info.as_ref().unwrap();
    assert_eq!(info.container_runtime_version, "fake://1.2.3");
    assert_eq!(info.kubelet_version, "v1.38.0");
    assert_eq!(info.kernel_version, "6.12.1");
    let in_user_namespace = machine::in_user_namespace(Path::new("/proc"));
    assert_eq!(info.running_in_user_namespace, Some(in_user_namespace));
    assert_eq!(
        status
            .daemon_endpoints
            .as_ref()
            .unwrap()
            .kubelet_endpoint
            .as_ref()
            .unwrap()
            .port,
        10250
    );
    let types: Vec<&str> = status
        .conditions
        .as_ref()
        .unwrap()
        .iter()
        .map(|c| c.type_.as_str())
        .collect();
    assert_eq!(
        types,
        ["MemoryPressure", "DiskPressure", "PIDPressure", "Ready"]
    );
    assert_eq!(condition(&node, "Ready").status, "True");
    assert_eq!(condition(&node, "MemoryPressure").status, "False");
    assert_eq!(
        condition(&node, "Ready").message.as_deref(),
        Some("kubelet is posting ready status")
    );
}

fn addresses(node: &Node) -> Vec<String> {
    let addresses = node.status.as_ref().unwrap().addresses.as_ref().unwrap();
    addresses
        .iter()
        .map(|a| format!("{}={}", a.type_, a.address))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn external_addresses_follow_the_configuration_of_each_start() {
    let client = Arc::new(FakeClient::new());
    let started = async |external: &[&str]| {
        let external: Vec<IpAddr> = external.iter().map(|ip| ip.parse().unwrap()).collect();
        let mut f = fixture_with(client.clone(), client.clone(), |config| {
            config.node_external_ips = external;
        });
        f.register().await.unwrap();
        f.lifecycle.sync_status().await.unwrap();
        addresses(&node(&client).await)
    };
    let both = ["203.0.113.7", "2001:db8::7"];
    let reported = [
        "InternalIP=192.168.1.7",
        "ExternalIP=203.0.113.7",
        "ExternalIP=2001:db8::7",
        "Hostname=n1",
    ];
    assert_eq!(started(&both).await, reported);
    assert_eq!(started(&both).await, reported);
    assert_eq!(
        started(&["198.51.100.7"]).await,
        [
            "InternalIP=192.168.1.7",
            "ExternalIP=198.51.100.7",
            "Hostname=n1"
        ]
    );
    assert_eq!(
        started(&[]).await,
        ["InternalIP=192.168.1.7", "Hostname=n1"]
    );
}

#[tokio::test(start_paused = true)]
async fn adopts_an_existing_node_and_restores_its_labels() {
    let mut f = fixture(|config| {
        for (key, value) in [("topology.kubernetes.io/zone", "a"), ("role", "edge")] {
            config.node_labels.insert(key.to_owned(), value.to_owned());
        }
    });
    let existing = serde_json::json!({
        "apiVersion": "v1", "kind": "Node",
        "metadata": {"name": "n1", "labels": {"kubernetes.io/hostname": "old", "keep": "me"}},
        "spec": {"podCIDR": "10.1.0.0/24"},
    });
    api::create(&*f.lifecycle.client, &ResourceScope::all(NODES), &existing)
        .await
        .unwrap();
    f.register().await.unwrap();
    let node = node(&f.client).await;
    let labels = node.metadata.labels.as_ref().unwrap();
    assert_eq!(labels["kubernetes.io/hostname"], "n1");
    assert_eq!(labels["keep"], "me");
    assert_eq!(labels["topology.kubernetes.io/zone"], "a");
    assert!(!labels.contains_key("role"), "set at registration only");
    let annotations = node.metadata.annotations.as_ref().unwrap();
    assert_eq!(annotations[CONTROLLER_ATTACHES], "true");
    assert_eq!(node.spec.unwrap().pod_cidr.as_deref(), Some("10.1.0.0/24"));
}

#[tokio::test(start_paused = true)]
async fn readiness_follows_the_runtime() {
    let mut f = fixture(|_| {});
    f.runtime.set_ready(true, false);
    f.register().await.unwrap();
    let ready = condition(&node(&f.client).await, "Ready").clone();
    assert_eq!(ready.status, "False");
    assert_eq!(ready.reason.as_deref(), Some("KubeletNotReady"));
    assert_eq!(
        ready.message.as_deref(),
        Some(
            "container runtime network not ready: NetworkReady=false reason:NotReady message:not ready"
        )
    );

    tokio::time::advance(Duration::from_secs(20)).await;
    f.runtime.set_ready(true, true);
    f.lifecycle.check.check().await;
    f.lifecycle.sync_status().await.unwrap();
    let after = node(&f.client).await;
    let now_ready = condition(&after, "Ready");
    assert_eq!(now_ready.status, "True");
    assert_ne!(now_ready.last_transition_time, ready.last_transition_time);
    assert_eq!(
        condition(&after, "MemoryPressure").last_transition_time,
        ready.last_transition_time
    );

    // The runtime stops answering: down once the threshold has passed.
    for _ in 0..8 {
        f.runtime.fail_next(
            "Status",
            cri::RuntimeError::new(cri::ErrorKind::Unavailable, "gone"),
        );
    }
    tokio::time::advance(Duration::from_secs(31)).await;
    f.lifecycle.check.check().await;
    f.lifecycle.sync_status().await.unwrap();
    assert_eq!(
        condition(&node(&f.client).await, "Ready")
            .message
            .as_deref(),
        Some("container runtime is down")
    );
}

#[tokio::test(start_paused = true)]
async fn unchanged_status_is_posted_only_at_the_report_period() {
    let mut f = fixture(|_| {});
    f.register().await.unwrap();
    let registered = f.client.revision();
    tokio::time::advance(Duration::from_secs(10)).await;
    f.lifecycle.check.check().await;
    f.lifecycle.sync_status().await.unwrap();
    assert_eq!(f.client.revision(), registered);

    tokio::time::advance(Duration::from_secs(300)).await;
    f.lifecycle.check.check().await;
    f.lifecycle.sync_status().await.unwrap();
    assert_eq!(f.client.revision(), registered + 1);
    let node = node(&f.client).await;
    assert_ne!(
        condition(&node, "Ready").last_heartbeat_time,
        condition(&node, "Ready").last_transition_time
    );
}

#[tokio::test(start_paused = true)]
async fn a_reboot_and_a_cordon_are_told_once() {
    let mut f = fixture(|_| {});
    f.register().await.unwrap();
    f.lifecycle.sync_status().await.unwrap();
    let told = async |f: &Fixture| {
        // Lets the task that writes the events catch up.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let scope = ResourceScope::all(EVENTS);
        let list = f.client.list(&scope, &ListOptions::default()).await;
        let events = list.unwrap().items;
        let events = events.iter().map(|event| event.decode::<Event>().unwrap());
        let mut told: Vec<(String, String, Option<i32>)> = events
            .map(|e| (e.reason.unwrap(), e.message.unwrap(), e.count))
            .collect();
        told.sort();
        told
    };
    assert!(told(&f).await.is_empty());

    let target = ResourceRef::cluster(NODES, "n1");
    let status = target.clone().subresource("status");
    let mut value: Value = f.client.get(&target).await.unwrap().decode().unwrap();
    value["status"]["nodeInfo"]["bootID"] = json!("earlier");
    api::update(&*f.client, &status, &value).await.unwrap();
    f.lifecycle.sync_status().await.unwrap();
    f.lifecycle.sync_status().await.unwrap();
    let reboot = (
        "Rebooted".to_owned(),
        "Node n1 has been rebooted, boot id: boot".to_owned(),
        Some(1),
    );
    assert_eq!(told(&f).await, std::slice::from_ref(&reboot));

    let status_is = |reason: &str| {
        let message = format!("Node n1 status is now: {reason}");
        (reason.to_owned(), message, Some(1))
    };
    let (closed, open) = (
        status_is("NodeNotSchedulable"),
        status_is("NodeSchedulable"),
    );
    for (unschedulable, expected) in [
        (true, vec![closed.clone(), reboot.clone()]),
        (false, vec![closed, open, reboot]),
    ] {
        let mut value: Value = f.client.get(&target).await.unwrap().decode().unwrap();
        value["spec"]["unschedulable"] = json!(unschedulable);
        api::update(&*f.client, &target, &value).await.unwrap();
        f.lifecycle.sync_status().await.unwrap();
        f.lifecycle.sync_status().await.unwrap();
        assert_eq!(told(&f).await, expected);
    }
}

#[tokio::test(start_paused = true)]
async fn foreign_status_fields_and_conditions_survive() {
    let mut f = fixture(|_| {});
    f.register().await.unwrap();
    let target = ResourceRef::cluster(NODES, "n1");
    let mut value: Value = f.client.get(&target).await.unwrap().decode().unwrap();
    value["status"]["volumesAttached"] = serde_json::json!([{"name": "v", "devicePath": "/d"}]);
    value["status"]["conditions"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"type": "NetworkUnavailable", "status": "False"}));
    api::update(&*f.lifecycle.client, &target.subresource("status"), &value)
        .await
        .unwrap();
    f.runtime.set_ready(false, true);
    f.lifecycle.check.check().await;
    f.lifecycle.sync_status().await.unwrap();
    let node = node(&f.client).await;
    assert_eq!(condition(&node, "Ready").status, "False");
    assert_eq!(condition(&node, "NetworkUnavailable").status, "False");
    assert_eq!(node.status.unwrap().volumes_attached.unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn extended_resources_of_other_writers_survive() {
    let mut f = fixture(|_| {});
    f.register().await.unwrap();
    let target = ResourceRef::cluster(NODES, "n1");
    let mut value: Value = f.client.get(&target).await.unwrap().decode().unwrap();
    value["status"]["capacity"]["example.com/device"] = "5".into();
    value["status"]["allocatable"]["example.com/device"] = "5".into();
    api::update(
        &*f.lifecycle.client,
        &target.clone().subresource("status"),
        &value,
    )
    .await
    .unwrap();
    f.lifecycle.sync_status().await.unwrap();
    let status = node(&f.client).await.status.unwrap();
    for list in [status.capacity.unwrap(), status.allocatable.unwrap()] {
        assert_eq!(list["example.com/device"], Quantity("5".to_owned()));
        assert!(list.contains_key("pods"));
    }

    // Taken out of the capacity, it is no longer allocatable either.
    let mut value: Value = f.client.get(&target).await.unwrap().decode().unwrap();
    value["status"]["capacity"]
        .as_object_mut()
        .unwrap()
        .remove("example.com/device");
    api::update(&*f.lifecycle.client, &target.subresource("status"), &value)
        .await
        .unwrap();
    f.lifecycle.sync_status().await.unwrap();
    let status = node(&f.client).await.status.unwrap();
    let allocatable = status.allocatable.unwrap();
    assert!(!allocatable.contains_key("example.com/device"));
}

#[tokio::test(start_paused = true)]
async fn lease_is_created_then_renewed() {
    let mut f = fixture(|_| {});
    f.register().await.unwrap();
    f.lease.renew().await;
    let target = ResourceRef::namespaced(LEASES, "kube-node-lease", "n1");
    let lease: Lease = f.client.get(&target).await.unwrap().decode().unwrap();
    let spec = lease.spec.unwrap();
    assert_eq!(spec.holder_identity.as_deref(), Some("n1"));
    assert_eq!(spec.lease_duration_seconds, Some(40));
    let owner = &lease.metadata.owner_references.unwrap()[0];
    assert_eq!(owner.kind, "Node");
    assert!(!owner.uid.is_empty());
    assert_eq!(
        Some(&owner.uid),
        node(&f.client).await.metadata.uid.as_ref()
    );

    let mut others: Value = f.client.get(&target).await.unwrap().decode().unwrap();
    others["metadata"]["labels"] = json!({"of": "others"});
    others["spec"]["leaseTransitions"] = json!(3);
    others["spec"]["fieldOfALaterVersion"] = json!("kept");
    api::update(&*f.client, &target, &others).await.unwrap();

    tokio::time::advance(Duration::from_secs(10)).await;
    f.lease.renew().await;
    let kept: Value = f.client.get(&target).await.unwrap().decode().unwrap();
    assert_eq!(kept["metadata"]["labels"], json!({"of": "others"}));
    assert_eq!(kept["spec"]["leaseTransitions"], 3);
    assert_eq!(kept["spec"]["fieldOfALaterVersion"], "kept");
    let renewed: Lease = f.client.get(&target).await.unwrap().decode().unwrap();
    assert_eq!(
        renewed
            .spec
            .unwrap()
            .renew_time
            .unwrap()
            .0
            .duration_since(spec.renew_time.unwrap().0)
            .as_secs(),
        10
    );
}

#[tokio::test(start_paused = true)]
async fn run_registers_heartbeats_and_reports_readiness_changes() {
    let f = fixture(|_| {});
    let (client, runtime, alerts) = (f.client.clone(), f.runtime.clone(), f.alerts.clone());
    let task = tokio::spawn(f.lifecycle.run());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(condition(&node(&client).await, "Ready").status, "True");
    let lease = ResourceRef::namespaced(LEASES, "kube-node-lease", "n1");
    let first: Lease = client.get(&lease).await.unwrap().decode().unwrap();

    runtime.set_ready(false, true);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(condition(&node(&client).await, "Ready").status, "False");

    tokio::time::sleep(Duration::from_secs(30)).await;
    let later: Lease = client.get(&lease).await.unwrap().decode().unwrap();
    assert_ne!(
        later.spec.unwrap().renew_time,
        first.spec.unwrap().renew_time
    );

    runtime.set_ready(true, true);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(condition(&node(&client).await, "Ready").status, "True");
    alerts.set_shutting_down();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(condition(&node(&client).await, "Ready").status, "False");
    let scope = ResourceScope::all(EVENTS);
    let events = client.list(&scope, &ListOptions::default()).await.unwrap();
    let mut events = events.items.iter().map(|e| e.decode::<Event>().unwrap());
    assert!(events.any(|e| e.reason.as_deref() == Some("NodeShutdown")));
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn pressures_and_shutdown_show_in_the_conditions() {
    use crate::eviction::Pressure;

    let mut f = fixture(|_| {});
    f.register().await.unwrap();
    let before = node(&f.client).await;
    let calm = condition(&before, "DiskPressure");
    assert_eq!(calm.status, "False");
    assert_eq!(calm.reason.as_deref(), Some("KubeletHasNoDiskPressure"));
    assert_eq!(
        calm.message.as_deref(),
        Some("kubelet has no disk pressure")
    );

    tokio::time::advance(Duration::from_secs(20)).await;
    f.alerts.set_pressures(&[Pressure::Memory, Pressure::Pid]);
    f.lifecycle.sync_status().await.unwrap();
    let pressed = node(&f.client).await;
    let memory = condition(&pressed, "MemoryPressure");
    assert_eq!(memory.status, "True");
    assert_eq!(
        memory.reason.as_deref(),
        Some("KubeletHasInsufficientMemory")
    );
    assert_eq!(
        memory.message.as_deref(),
        Some("kubelet has insufficient memory available")
    );
    assert_ne!(
        memory.last_transition_time,
        condition(&before, "MemoryPressure").last_transition_time
    );
    let pid = condition(&pressed, "PIDPressure");
    assert_eq!(pid.status, "True");
    assert_eq!(pid.reason.as_deref(), Some("KubeletHasInsufficientPID"));
    assert_eq!(condition(&pressed, "DiskPressure").status, "False");
    assert_eq!(condition(&pressed, "Ready").status, "True");

    f.alerts.set_pressures(&[]);
    f.alerts.set_shutting_down();
    f.lifecycle.sync_status().await.unwrap();
    let leaving = node(&f.client).await;
    assert_eq!(condition(&leaving, "MemoryPressure").status, "False");
    let ready = condition(&leaving, "Ready");
    assert_eq!(ready.status, "False");
    assert_eq!(ready.message.as_deref(), Some("node is shutting down"));
}

#[tokio::test(start_paused = true)]
async fn status_lists_images_runtime_handlers_and_huge_pages() {
    let mut f = fixture(|_| {});
    f.lifecycle.machine.hugepages = vec![(2 * 1024 * 1024, 16), (1024 * 1024 * 1024, 0)];
    let image = |id: &str, size: u64| v1::Image {
        id: id.to_owned(),
        repo_tags: vec![format!("registry.example/{id}:1")],
        repo_digests: vec![format!("registry.example/{id}@sha256:aa")],
        size,
        ..v1::Image::default()
    };
    f.runtime.set_image("small", image("small", 10));
    f.runtime.set_image("large", image("large", 2000));
    f.runtime.set_runtime_handlers(vec![v1::RuntimeHandler {
        name: String::new(),
        features: Some(v1::RuntimeHandlerFeatures {
            recursive_read_only_mounts: true,
            user_namespaces: true,
            ..Default::default()
        }),
    }]);
    f.register().await.unwrap();
    // A runtime that does not tell what it supports is not reported to support it.
    assert_eq!(node(&f.client).await.status.unwrap().features, None);
    f.runtime.set_runtime_features(v1::RuntimeFeatures {
        supplemental_groups_policy: true,
        ..Default::default()
    });
    f.lifecycle.check.check().await;
    f.lifecycle.sync_status().await.unwrap();
    let status = node(&f.client).await.status.unwrap();
    assert_eq!(
        status.features.unwrap().supplemental_groups_policy,
        Some(true)
    );

    let declared = status.declared_features.clone().unwrap();
    assert!(declared.is_sorted());
    assert!(declared.contains(&"RestartAllContainersOnContainerExits".to_owned()));

    let images = status.images.unwrap();
    assert_eq!(
        images[0].names.as_deref().unwrap(),
        [
            "registry.example/large@sha256:aa".to_owned(),
            "registry.example/large:1".to_owned()
        ]
    );
    assert_eq!(
        images.iter().map(|i| i.size_bytes).collect::<Vec<_>>(),
        [Some(2000), Some(10)]
    );

    let handlers = status.runtime_handlers.unwrap();
    assert_eq!(handlers[0].name.as_deref(), Some(""));
    let features = handlers[0].features.as_ref().unwrap();
    assert_eq!(features.user_namespaces, Some(true));
    assert_eq!(features.recursive_read_only_mounts, Some(true));

    let (capacity, allocatable) = (status.capacity.unwrap(), status.allocatable.unwrap());
    for list in [&capacity, &allocatable] {
        assert_eq!(list["hugepages-2Mi"].0, "32Mi");
        assert_eq!(list["hugepages-1Gi"].0, "0");
    }
    // The memory behind the pages is not offered a second time.
    let plain = Allocatable::of(&Config::new("n1", Vec::new()), &machine());
    let with_pages = Allocatable::of(&Config::new("n1", Vec::new()), &f.lifecycle.machine);
    assert_eq!(
        plain.memory_bytes - with_pages.memory_bytes,
        32 * 1024 * 1024
    );
}

#[test]
fn only_the_largest_images_are_reported_with_few_names() {
    let images = (0..60u64)
        .map(|n| v1::Image {
            id: format!("i{n}"),
            repo_tags: (0..7).map(|t| format!("r/i{n}:{t}")).collect(),
            size: n,
            ..v1::Image::default()
        })
        .collect();
    let reported = reported_images(images);
    assert_eq!(reported.len(), 50);
    assert_eq!(reported[0].size_bytes, Some(59));
    assert_eq!(reported[49].size_bytes, Some(10));
    assert_eq!(reported[0].names.as_ref().unwrap().len(), 5);
}

#[test]
fn what_keeps_the_node_from_being_fit_for_pods_is_named() {
    let health = RuntimeHealth::default();
    health.observe(&Err(cri::RuntimeError::new(
        cri::ErrorKind::Unavailable,
        "no such file or directory",
    )));
    let reason = health.not_ready().unwrap();
    assert!(
        reason.starts_with("container runtime status check may not have completed yet: ")
            && reason.contains("no such file or directory"),
        "{reason}"
    );
    let condition = |name: &str, status: bool, reason: &str| v1::RuntimeCondition {
        r#type: name.to_owned(),
        status,
        reason: reason.to_owned(),
        message: "told".to_owned(),
    };
    let answer = |runtime: bool, network: bool| {
        Ok(v1::RuntimeStatus {
            conditions: vec![
                condition("RuntimeReady", runtime, "Starting"),
                condition("NetworkReady", network, "NoConfig"),
            ],
        })
    };
    health.observe(&answer(false, false));
    assert_eq!(
        health.not_ready().unwrap(),
        "container runtime not ready: RuntimeReady=false reason:Starting message:told; \
         container runtime network not ready: NetworkReady=false reason:NoConfig message:told"
    );
    health.observe(&answer(true, true));
    health.await_cgroup_check();
    assert!(health.not_ready().unwrap().contains("cgroup driver"));
    health.cgroups_checked();
    assert_eq!(health.not_ready(), None);
}

#[tokio::test(start_paused = true)]
async fn only_a_systemd_that_stays_silent_makes_the_node_not_ready() {
    let root = std::env::temp_dir().join(format!("v8s-node-silent-{}", std::process::id()));
    let systemd = FakeSystemd::new(root.clone());
    let slices = Arc::new(Slices::managed_by(
        root.clone(),
        root.join("units"),
        systemd.clone(),
    ));
    let health = RuntimeHealth::default();
    health.depend_on(slices.clone());
    let limits = Limits {
        cpu_weight: Some(4),
        ..Limits::default()
    };
    // What keeps the node from being ready `seconds` later, after one more call.
    let after = async |seconds: u64| {
        tokio::time::advance(Duration::from_secs(seconds)).await;
        let _ = slices.apply(Path::new("kubepods.slice"), &limits).await;
        let ready = ["RuntimeReady", "NetworkReady"].map(|name| v1::RuntimeCondition {
            r#type: name.to_owned(),
            status: true,
            ..v1::RuntimeCondition::default()
        });
        health.observe(&Ok(v1::RuntimeStatus {
            conditions: ready.into(),
        }));
        health.not_ready()
    };
    assert_eq!(after(0).await, None);

    // Two short interruptions.
    for _ in 0..2 {
        systemd.silence(true);
        assert_eq!(after(20).await, None);
        assert_eq!(after(20).await, None);
        systemd.silence(false);
        assert_eq!(after(5).await, None);
    }

    systemd.silence(true);
    assert_eq!(after(1).await, None);
    let why = after(30).await.unwrap();
    assert!(why.starts_with("pods cannot be limited: systemd did not answer"));

    // A refusal is an answer, however long it goes on.
    systemd.silence(false);
    systemd.refuse(true);
    for _ in 0..3 {
        assert_eq!(after(60).await, None);
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_panics_the_look_at_the_runtime_costs_neither_node_nor_lease() {
    let f = fixture(|_| {});
    f.runtime.panic_next("ListImages", u32::MAX);
    let running = tokio::spawn(f.lifecycle.run());
    tokio::time::sleep(Duration::from_secs(1)).await;
    node(&f.client).await;
    let target = ResourceRef::namespaced(LEASES, "kube-node-lease", "n1");
    let renewed = async || {
        let lease = f.client.get(&target).await.unwrap();
        lease
            .decode::<Lease>()
            .unwrap()
            .spec
            .unwrap()
            .renew_time
            .unwrap()
            .0
    };
    let before = renewed().await;
    tokio::time::sleep(UPDATE_PERIOD * 2).await;
    assert!(renewed().await > before);
    assert!(!running.is_finished());
    running.abort();
}

/// An API in front of whose writes something waits. A write whose client has gone is
/// carried out all the same.
struct SlowWrites {
    api: Arc<FakeClient>,
    /// How long the writes of a resource take, by its name.
    delays: Mutex<BTreeMap<&'static str, Vec<Duration>>>,
}

impl SlowWrites {
    /// Each write of `resource` takes the next of these times, and the last one from then on.
    fn new(delays: &[(&'static str, &[f32])]) -> Arc<Self> {
        let times = |times: &[f32]| times.iter().copied().map(Duration::from_secs_f32).collect();
        let delays = delays.iter().map(|(name, delays)| (*name, times(delays)));
        Arc::new(Self {
            api: Arc::new(FakeClient::new()),
            delays: Mutex::new(delays.collect()),
        })
    }

    async fn write<F>(&self, resource: &str, write: F) -> Result<Object>
    where
        F: Future<Output = Result<Object>> + Send + 'static,
    {
        let delay = match self.delays.lock().unwrap().get_mut(resource) {
            Some(delays) if delays.len() > 1 => delays.remove(0),
            Some(delays) => delays[0],
            None => Duration::ZERO,
        };
        let written = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            write.await
        });
        let limit = answer_limit().unwrap_or(Duration::MAX);
        match tokio::time::timeout(limit, written).await {
            Ok(written) => written.unwrap(),
            Err(_) => Err(Status::timeout("no answer", 0)),
        }
    }
}

impl Client for SlowWrites {
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
        self.api.get(target)
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        self.api.list(scope, options)
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        self.api.watch(scope, options)
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        let (api, scope, options) = (self.api.clone(), scope.clone(), options.clone());
        let resource = scope.gvr.resource.to_string();
        let write = async move { api.create(&scope, body, &options).await };
        Box::pin(async move { self.write(&resource, write).await })
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes>> {
        self.api.create_subresource(target, body, options)
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        let (api, target, options) = (self.api.clone(), target.clone(), options.clone());
        let resource = target.gvr.resource.to_string();
        let write = async move { api.update(&target, body, &options).await };
        Box::pin(async move { self.write(&resource, write).await })
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        self.api.patch(target, patch, options)
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>>> {
        self.api.delete(target, options)
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<()>> {
        self.api.delete_collection(scope, selection, options)
    }
}

/// Seconds since the renewal the API knows of was begun.
async fn lease_age(client: &FakeClient, clock: Clock) -> f64 {
    let target = ResourceRef::namespaced(LEASES, "kube-node-lease", "n1");
    let lease: Lease = client.get(&target).await.unwrap().decode().unwrap();
    let renewed = lease.spec.unwrap().renew_time.unwrap().0;
    let now = api::micro_time(clock.unix_nanos()).0;
    now.duration_since(renewed).as_secs_f64()
}

#[tokio::test(start_paused = true)]
async fn an_api_that_takes_ten_seconds_to_write_costs_neither_readiness_nor_lease() {
    let slow = SlowWrites::new(&[("leases", &[10.5]), ("nodes", &[10.5])]);
    let f = fixture_with(slow.api.clone(), slow, |_| {});
    let clock = f.lifecycle.clock;
    let running = tokio::spawn(f.lifecycle.run());
    // The node is created first, and the lease is the node's.
    tokio::time::sleep(Duration::from_secs(30)).await;
    let mut oldest = 0.0f64;
    for second in 0..600 {
        let node = node(&f.client).await;
        assert_eq!(condition(&node, "Ready").status, "True", "after {second} s");
        oldest = oldest.max(lease_age(&f.client, clock).await);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(oldest < 25.0, "{oldest}");
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_renewal_whose_answer_never_came_is_followed_by_the_next_at_once() {
    // The third write arrives after its client gave up, and after a later one.
    let slow = SlowWrites::new(&[("leases", &[0.0, 0.0, 20.0, 0.0])]);
    let f = fixture_with(slow.api.clone(), slow, |_| {});
    let clock = f.lifecycle.clock;
    let running = tokio::spawn(f.lifecycle.run());
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut oldest = 0.0f64;
    for _ in 0..120 {
        oldest = oldest.max(lease_age(&f.client, clock).await);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let one_lost = (UPDATE_PERIOD + HEARTBEAT_ANSWER).as_secs_f64();
    assert!(oldest <= one_lost + 1.0, "{oldest}");
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_status_that_is_never_written_holds_up_neither_lease_nor_runtime_checks() {
    let slow = SlowWrites::new(&[("nodes", &[0.0, 3600.0])]);
    let f = fixture_with(slow.api.clone(), slow, |_| {});
    let (clock, health) = (f.lifecycle.clock, f.lifecycle.health.clone());
    let running = tokio::spawn(f.lifecycle.run());
    tokio::time::sleep(Duration::from_secs(1)).await;
    f.runtime.set_ready(false, true);
    tokio::time::sleep(Duration::from_secs(6)).await;
    // This status is on its way for the rest of the test.
    f.runtime.set_ready(true, true);
    tokio::time::sleep(Duration::from_secs(6)).await;
    for _ in 0..600 {
        assert!(health.is_ready(), "{:?}", health.not_ready());
        let age = lease_age(&f.client, clock).await;
        assert!(age < 11.0, "{age}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn a_runtime_that_does_not_answer_makes_the_node_not_ready_and_keeps_its_lease() {
    let f = fixture(|_| {});
    let clock = f.lifecycle.clock;
    let running = tokio::spawn(f.lifecycle.run());
    tokio::time::sleep(Duration::from_secs(1)).await;
    for _ in 0..100 {
        let gone = cri::RuntimeError::new(cri::ErrorKind::Unavailable, "gone");
        f.runtime.fail_next("Status", gone);
    }
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert_eq!(condition(&node(&f.client).await, "Ready").status, "True");
    tokio::time::sleep(Duration::from_secs(10)).await;
    let down = node(&f.client).await;
    let ready = condition(&down, "Ready");
    assert_eq!(ready.status, "False");
    assert_eq!(ready.message.as_deref(), Some("container runtime is down"));
    assert!(lease_age(&f.client, clock).await < 11.0);
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn only_a_runtime_that_was_asked_can_fail_to_answer() {
    let health = RuntimeHealth::default();
    let ready = ["RuntimeReady", "NetworkReady"].map(|name| v1::RuntimeCondition {
        r#type: name.to_owned(),
        status: true,
        ..v1::RuntimeCondition::default()
    });
    let answer = Ok(v1::RuntimeStatus {
        conditions: ready.into(),
    });
    health.asked();
    health.observe(&answer);
    tokio::time::advance(Duration::from_secs(600)).await;
    assert_eq!(health.runtime_error(), None);

    // One that hangs is down after a while, one that is slow is not.
    health.asked();
    tokio::time::advance(Duration::from_secs(29)).await;
    assert_eq!(health.runtime_error(), None);
    tokio::time::advance(Duration::from_secs(1)).await;
    let down = Some("container runtime is down".to_owned());
    assert_eq!(health.runtime_error(), down);
    health.observe(&answer);
    assert_eq!(health.runtime_error(), None);
}

#[tokio::test(start_paused = true)]
async fn a_node_whose_pods_the_runtime_does_not_list_is_not_ready_after_a_while() {
    let f = fixture(|_| {});
    let health = f.lifecycle.health.clone();
    let running = tokio::spawn(f.lifecycle.run());
    let ready = async || {
        let node = node(&f.client).await;
        let ready = condition(&node, "Ready");
        (ready.status.clone(), ready.message.clone().unwrap())
    };
    let seconds = |seconds| tokio::time::sleep(Duration::from_secs(seconds));
    // Nobody asks for a long time, and then the answer takes long.
    seconds(600).await;
    health.comparing();
    seconds(170).await;
    assert_eq!(ready().await.0, "True");
    health.compared(&Ok(()));

    // It fails and hangs by turns.
    for _ in 0..2 {
        health.comparing();
        seconds(85).await;
        let silent = cri::RuntimeError::new(cri::ErrorKind::Unavailable, "no list");
        health.compared::<()>(&Err(silent));
    }
    assert_eq!(ready().await.0, "True");
    health.comparing();
    seconds(25).await;
    let (status, message) = ready().await;
    assert_eq!(status, "False");
    assert!(
        message.starts_with("PLEG is not healthy: pleg was last seen active 3m")
            && message.ends_with("s ago; threshold is 3m0s"),
        "{message}"
    );
    assert!(health.not_ready().unwrap().contains("no list"));

    health.compared(&Ok(()));
    seconds(6).await;
    assert_eq!(ready().await.0, "True");
    running.abort();
}

#[tokio::test(start_paused = true)]
async fn the_node_is_registered_with_what_the_first_check_found() {
    let f = fixture(|_| {});
    f.runtime.set_ready(false, true);
    let running = tokio::spawn(f.lifecycle.run());
    tokio::time::sleep(Duration::from_millis(1)).await;
    let node = node(&f.client).await;
    let ready = condition(&node, "Ready");
    assert!(
        ready
            .message
            .as_ref()
            .unwrap()
            .contains("RuntimeReady=false")
    );
    let info = node.status.as_ref().unwrap().node_info.as_ref().unwrap();
    assert_eq!(info.container_runtime_version, "fake://1.2.3");
    let asked = f.runtime.calls();
    assert_eq!(asked.iter().filter(|call| *call == "Status").count(), 1);
    running.abort();
}

#[tokio::test]
async fn an_agent_that_holds_its_thread_still_renews_the_lease() {
    let mut f = fixture(|_| {});
    f.register().await.unwrap();
    let clock = f.lifecycle.clock;
    let (_moving, moved) = watch::channel(Instant::now());
    let mut lease = f.lease.while_moving(moved);
    lease.set_period(Duration::from_millis(20));
    let keeping = tokio::spawn(lease.keep_apart());
    tokio::task::yield_now().await;
    std::thread::sleep(Duration::from_secs(1));
    let age = lease_age(&f.client, clock).await;
    assert!(age < 0.5, "{age}");

    keeping.abort();
    let _ = keeping.await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let age = lease_age(&f.client, clock).await;
    assert!(age > 0.2, "renewed after the end: {age}");
}

#[tokio::test(start_paused = true)]
async fn an_agent_that_is_stuck_is_not_vouched_for() {
    let mut f = fixture(|_| {});
    f.register().await.unwrap();
    let clock = f.lifecycle.clock;
    let (moving, moved) = watch::channel(Instant::now());
    let mut lease = f.lease.while_moving(moved);
    let keeping = tokio::spawn(async move { lease.keep().await });
    tokio::time::sleep(Duration::from_secs(175)).await;
    assert!(lease_age(&f.client, clock).await < 11.0);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(lease_age(&f.client, clock).await > 50.0);
    moving.send_replace(Instant::now());
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(lease_age(&f.client, clock).await < 11.0);
    keeping.abort();
}

#[tokio::test(start_paused = true)]
async fn the_lease_of_an_agent_that_works_is_renewed_for_as_long_as_it_does() {
    let f = fixture(|_| {});
    let clock = f.lifecycle.clock;
    let running = tokio::spawn(f.lifecycle.run());
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert!(lease_age(&f.client, clock).await < 11.0);
    running.abort();
}
