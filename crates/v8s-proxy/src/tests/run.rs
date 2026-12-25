//! The loop end to end: a fake API on one side, a model kernel on the other.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{Client, DeleteOptions, ListOptions, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};

use super::*;
use crate::conntrack::fake::FakeConntrack;
use crate::conntrack::{Flow, Tuple};
use crate::kernel::{FakeNft, Kernel};
use crate::listeners::{At, Listeners};
use crate::nft::Nft;
use crate::proxy::{ConfigError, NodePortAddresses, ProxyConfig, run_with};
use crate::ruleset::{Name, Op};
use crate::status::Status;
use crate::tables::{Stage, TableId, Tables};

struct Harness {
    client: Arc<FakeClient>,
    kernel: Arc<Mutex<Kernel>>,
    conntrack: Arc<FakeConntrack>,
    status: Arc<Status>,
    tables: Arc<Tables>,
    listeners: Arc<Listeners>,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<(), ConfigError>>,
}

fn scope(object: &Object) -> ResourceScope {
    let (group, resource) = match &*object.meta.kind {
        "Service" => ("", "services"),
        "EndpointSlice" => ("discovery.k8s.io", "endpointslices"),
        "Node" => ("", "nodes"),
        "ServiceCIDR" => ("networking.k8s.io", "servicecidrs"),
        kind => panic!("no resource for {kind}"),
    };
    let gvr = GroupVersionResource::new(group, "v1", resource);
    if object.meta.namespace.is_empty() {
        ResourceScope::all(gvr)
    } else {
        ResourceScope::namespaced(gvr, &*object.meta.namespace)
    }
}

impl Harness {
    async fn start(objects: &[Object]) -> Self {
        let harness = Self::start_without_node(objects).await;
        harness.create(&node(&["10.0.0.0/8"], None)).await;
        harness
    }

    async fn start_without_node(objects: &[Object]) -> Self {
        Self::start_with(objects, Listeners::default()).await
    }

    async fn start_with(objects: &[Object], listeners: Listeners) -> Self {
        let client = Arc::new(FakeClient::new());
        let kernel = Arc::new(Mutex::new(Kernel::default()));
        let conntrack = Arc::new(FakeConntrack::default());
        let mut config = ProxyConfig::new(NODE, vec![ip(NODE_IP)]);
        config.node_port_addresses = vec![NodePortAddresses::Primary];
        let status = Arc::clone(&config.status);
        let tables = Arc::clone(&config.tables);
        config.listeners = Arc::new(listeners);
        let listeners = Arc::clone(&config.listeners);
        let (stop, shutdown) = watch::channel(false);
        let harness_client = Arc::clone(&client);
        for object in objects {
            client
                .create(
                    &scope(object),
                    object.bytes.clone(),
                    &WriteOptions::default(),
                )
                .await
                .unwrap();
        }
        let task = tokio::spawn(run_with(
            client,
            config,
            shutdown,
            Box::new(FakeNft(Arc::clone(&kernel))),
            Arc::clone(&conntrack) as _,
        ));
        Self {
            client: harness_client,
            kernel,
            conntrack,
            status,
            tables,
            listeners,
            stop,
            task,
        }
    }

    async fn create(&self, object: &Object) {
        self.client
            .create(
                &scope(object),
                object.bytes.clone(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
    }

    async fn update(&self, object: &Object) {
        let target = scope(object).object(&*object.meta.name);
        self.client
            .update(&target, object.bytes.clone(), &WriteOptions::default())
            .await
            .unwrap();
    }

    async fn delete(&self, object: &Object) {
        let target = scope(object).object(&*object.meta.name);
        self.client
            .delete(&target, &DeleteOptions::default())
            .await
            .unwrap();
    }

    fn scripts(&self) -> Vec<String> {
        self.kernel.lock().unwrap().scripts.clone()
    }

    #[track_caller]
    fn flows(&self, cases: &[(&str, &str, &str, u16, &str, bool)]) {
        let table = self.kernel.lock().unwrap().table(Family::V4);
        for (name, src, dst, port, output, masquerade) in cases {
            let got = trace(
                &table,
                &[ip(NODE_IP)],
                ip(src),
                Protocol::Tcp,
                std::net::SocketAddr::new(ip(dst), *port),
            );
            assert_eq!(got, ((*output).to_owned(), *masquerade), "{name}");
        }
    }

    async fn events(&self) -> Vec<Value> {
        let events = GroupVersionResource::new("events.k8s.io", "v1", "events");
        let events = self
            .client
            .list(&ResourceScope::all(events), &ListOptions::default())
            .await
            .unwrap();
        let parse = |event: &Object| serde_json::from_slice(&event.bytes).unwrap();
        events.items.iter().map(parse).collect()
    }

    /// What `nft flush ruleset` does to the kernel and has the kernel report.
    fn flush_ruleset(&self) {
        self.kernel.lock().unwrap().flush();
        self.tables.ask();
    }

    async fn stop(self) {
        self.stop.send(true).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

/// Long enough for the minimum sync period to pass and a sync to run.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1500)).await;
}

#[expect(clippy::needless_pass_by_value, reason = "callers pass literals")]
fn svc(extra: Value) -> Object {
    let mut spec = json!({
        "type": "NodePort",
        "clusterIP": "172.30.0.41",
        "ports": [tcp("p80", 80, 3001)],
    });
    for (key, value) in extra.as_object().unwrap() {
        spec[key] = value.clone();
    }
    service("ns1", "svc1", spec, &[])
}

fn eps(ips: &[&str]) -> Object {
    let endpoints: Vec<Value> = ips.iter().map(|ip| endpoint(ip, "remote")).collect();
    slice("ns1", "svc1", "p80", 80, json!(endpoints))
}

#[tokio::test(start_paused = true)]
async fn follows_services_and_endpoints() {
    let harness = Harness::start(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    settle().await;
    let scripts = harness.scripts();
    assert_eq!(scripts.len(), 1, "one transaction for the initial state");
    assert!(scripts[0].starts_with(
        "add table ip v8s-proxy\ndelete table ip v8s-proxy\nadd table ip v8s-proxy\n"
    ));
    harness.flows(&[
        ("cluster IP", POD, "172.30.0.41", 80, "10.180.0.1:80", false),
        (
            "node port",
            EXTERNAL_CLIENT,
            NODE_IP,
            3001,
            "10.180.0.1:80",
            true,
        ),
    ]);
    let health = harness.status.health();
    assert!(health.healthy && health.last_updated.is_some());
    let metrics = harness.status.metrics();
    assert!(metrics.sync_proxy_rules_last_timestamp_seconds > 0.0);

    // The first change is written at once; those that follow within the minimum sync
    // period wait for it to pass and land in one transaction.
    harness.update(&eps(&["10.180.0.1", "10.180.0.2"])).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(harness.scripts().len(), 2);
    harness
        .update(&eps(&["10.180.0.1", "10.180.0.2", "10.180.0.3"]))
        .await;
    harness
        .update(&svc(json!({ "ports": [tcp("p80", 80, 3009)] })))
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(harness.scripts().len(), 2);
    settle().await;
    let scripts = harness.scripts();
    assert_eq!(scripts.len(), 3, "{scripts:#?}");
    assert!(!scripts[2].contains("table"), "{}", scripts[2]);
    assert!(scripts[2].contains("mod 3 map") && scripts[2].contains("tcp . 3009"));
    let all = "10.180.0.1:80, 10.180.0.2:80, 10.180.0.3:80";
    harness.flows(&[
        ("cluster IP", POD, "172.30.0.41", 80, all, false),
        ("old node port", EXTERNAL_CLIENT, NODE_IP, 3001, "", false),
        ("new node port", EXTERNAL_CLIENT, NODE_IP, 3009, all, true),
    ]);

    // Changes that mean nothing to the dataplane cost no transaction.
    let mut relabelled: Value =
        serde_json::from_slice(&svc(json!({ "ports": [tcp("p80", 80, 3009)] })).bytes).unwrap();
    relabelled["metadata"]["annotations"] = json!({ "a": "b" });
    relabelled["spec"]["selector"] = json!({ "app": "x" });
    harness.update(&object(&relabelled)).await;
    settle().await;
    assert_eq!(harness.scripts().len(), 3);

    harness.delete(&eps(&[])).await;
    settle().await;
    harness.flows(&[
        ("cluster IP", POD, "172.30.0.41", 80, "REJECT", false),
        ("node port", EXTERNAL_CLIENT, NODE_IP, 3009, "REJECT", false),
    ]);

    // The chains that sync emptied are deleted by the next one, the kernel having let
    // go of them by then.
    let before = harness.scripts().len();
    harness.delete(&svc(json!({}))).await;
    settle().await;
    harness.flows(&[("cluster IP", POD, "172.30.0.41", 80, "", false)]);
    let scripts = harness.scripts();
    assert_eq!(
        scripts[before],
        "delete chain ip v8s-proxy external-ns1/svc1/tcp/p80\n\
         delete chain ip v8s-proxy service-ns1/svc1/tcp/p80\n"
    );
    assert!(
        !harness.kernel.lock().unwrap().tables[&Family::V4]
            .chains
            .keys()
            .any(|name| name.as_str().contains("svc1"))
    );

    let metrics = harness.status.metrics();
    assert_eq!(metrics.sync_proxy_rules_duration_seconds.count(), 5);
    assert_eq!(metrics.sync_full_proxy_rules_duration_seconds.count(), 1);
    assert_eq!(metrics.sync_partial_proxy_rules_duration_seconds.count(), 4);
    assert_eq!(metrics.sync_proxy_rules_nftables_sync_failures_total, 0);
    assert_eq!(metrics.sync_proxy_rules_service_changes_total, 3);
    assert_eq!(metrics.sync_proxy_rules_endpoint_changes_total, 4);
    assert!(metrics.sync_proxy_rules_last_timestamp_seconds > 0.0);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn writes_nothing_until_everything_has_been_listed() {
    let harness = Harness::start_without_node(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    // Services and slices are listed; the node list is empty but complete.
    settle().await;
    assert_eq!(harness.scripts().len(), 1);
    // Without a pod network nothing is local, so nothing is masqueraded on that ground.
    harness.flows(&[(
        "node to cluster IP",
        NODE_IP,
        "172.30.0.41",
        80,
        "10.180.0.1:80",
        false,
    )]);

    harness.create(&node(&["10.0.0.0/8"], None)).await;
    settle().await;
    assert_eq!(
        harness.scripts()[1],
        "flush chain ip v8s-proxy services\n\
         add rule ip v8s-proxy services ip daddr @cluster-ips ip saddr != 10.0.0.0/8 mark set \
         mark or 0x4000 comment \"masquerade clusterIP traffic from outside cluster\"\n\
         add rule ip v8s-proxy services ip daddr . meta l4proto . th dport vmap @service-ips\n\
         add rule ip v8s-proxy services fib daddr type local ip daddr != 127.0.0.0/8 ip daddr \
         { 192.168.0.2 } meta l4proto . th dport vmap @service-nodeports\n"
    );
    harness.flows(&[(
        "node to cluster IP",
        NODE_IP,
        "172.30.0.41",
        80,
        "10.180.0.1:80",
        true,
    )]);

    harness
        .create(&service_cidr("kubernetes", &["172.30.0.0/16"]))
        .await;
    settle().await;
    harness.flows(&[("unallocated", POD, "172.30.0.77", 80, "DROP", false)]);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn session_affinity_toggles_on_a_live_service() {
    let endpoints = ["10.180.0.1", "10.180.0.2"];
    let harness = Harness::start(&[svc(json!({})), eps(&endpoints)]).await;
    settle().await;
    let affinity_sets = |harness: &Harness| -> Vec<String> {
        let kernel = harness.kernel.lock().unwrap();
        kernel.tables[&Family::V4]
            .sets
            .iter()
            .filter(|(name, _)| name.as_str().starts_with("affinity-"))
            .map(|(name, set)| format!("{name} {:?}", set.kind))
            .collect()
    };
    assert!(affinity_sets(&harness).is_empty());

    harness
        .update(&svc(json!({ "sessionAffinity": "ClientIP" })))
        .await;
    settle().await;
    assert_eq!(
        affinity_sets(&harness),
        [
            "affinity-ns1/svc1/tcp/p80__10.180.0.1/80 Affinity { timeout_seconds: 10800 }",
            "affinity-ns1/svc1/tcp/p80__10.180.0.2/80 Affinity { timeout_seconds: 10800 }",
        ]
    );
    let script = harness.scripts().pop().unwrap();
    assert!(script.contains("update @affinity-ns1/svc1/tcp/p80__10.180.0.1/80 { ip saddr }"));
    harness.flows(&[(
        "cluster IP",
        POD,
        "172.30.0.41",
        80,
        "10.180.0.1:80, 10.180.0.2:80",
        false,
    )]);

    harness
        .update(&svc(json!({
            "sessionAffinity": "ClientIP",
            "sessionAffinityConfig": { "clientIP": { "timeoutSeconds": 5 } },
        })))
        .await;
    settle().await;
    assert!(
        affinity_sets(&harness)
            .iter()
            .all(|set| set.ends_with("timeout_seconds: 5 }"))
    );

    harness
        .update(&svc(json!({ "sessionAffinity": "None" })))
        .await;
    settle().await;
    assert!(affinity_sets(&harness).is_empty());
    let script = harness.scripts().pop().unwrap();
    assert!(
        script.contains("dnat ip addr . port to numgen random mod 2 map"),
        "{script}"
    );
    harness.flows(&[(
        "cluster IP",
        POD,
        "172.30.0.41",
        80,
        "10.180.0.1:80, 10.180.0.2:80",
        false,
    )]);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_change_is_timed_once_its_rules_are_written() {
    let harness = Harness::start(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    settle().await;
    let timed = || {
        let metrics = harness.status.metrics();
        metrics.network_programming_duration_seconds.count()
    };
    assert_eq!(timed(), 0);
    let mut changed: Value =
        serde_json::from_slice(&eps(&["10.180.0.1", "10.180.0.2"]).bytes).unwrap();
    changed["metadata"]["annotations"] =
        json!({ "endpoints.kubernetes.io/last-change-trigger-time": "2100-01-01T00:00:00Z" });
    harness.kernel.lock().unwrap().failures = 1;
    harness.update(&object(&changed)).await;
    settle().await;
    assert_eq!(timed(), 0, "the kernel has refused the rules");
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(timed(), 1);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_about_to_go_away_is_not_eligible_and_its_rules_stay() {
    let harness = Harness::start_without_node(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    settle().await;
    assert!(!harness.status.node_eligible(), "the node is not there yet");
    let there = node(&["10.0.0.0/8"], None);
    harness.create(&there).await;
    settle().await;
    assert!(harness.status.node_eligible());
    let scripts = harness.scripts().len();

    let with = |field: &str, value: Value| {
        let mut changed: Value = serde_json::from_slice(&there.bytes).unwrap();
        changed[field] = value;
        object(&changed)
    };
    let taint = |key: &str| {
        let taints = json!([{ "key": key, "value": "1", "effect": "NoSchedule" }]);
        with(
            "spec",
            json!({ "podCIDRs": ["10.0.0.0/8"], "taints": taints }),
        )
    };
    for (change, eligible) in [
        (taint("ToBeDeletedByClusterAutoscaler"), false),
        (taint("node.kubernetes.io/unschedulable"), true),
    ] {
        harness.update(&change).await;
        settle().await;
        assert_eq!(harness.status.node_eligible(), eligible);
    }
    assert_eq!(harness.scripts().len(), scripts, "no rule depends on it");

    harness.delete(&there).await;
    settle().await;
    assert!(!harness.status.node_eligible());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failures_escalate_from_differences_to_rewrite_to_replacement() {
    let harness = Harness::start(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    settle().await;

    harness.kernel.lock().unwrap().failures = 3;
    harness.update(&eps(&["10.180.0.2"])).await;
    settle().await;
    let metrics = harness.status.metrics();
    assert_eq!(metrics.sync_proxy_rules_nftables_sync_failures_total, 1);
    harness.flows(&[("stale", POD, "172.30.0.41", 80, "10.180.0.1:80", false)]);
    assert!(harness.status.health().healthy, "not late yet");

    // Retries come at the sync period: a rewrite of everything, then a new table.
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        harness
            .scripts()
            .pop()
            .unwrap()
            .starts_with("add table ip v8s-proxy\nadd chain")
    );
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(harness.scripts().pop().unwrap().contains("delete table"));
    assert_eq!(
        harness
            .status
            .metrics()
            .sync_proxy_rules_nftables_sync_failures_total,
        3
    );
    assert!(
        !harness.status.health().healthy,
        "a change has waited a minute"
    );

    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(harness.scripts().pop().unwrap().contains("delete table"));
    harness.flows(&[("current", POD, "172.30.0.41", 80, "10.180.0.2:80", false)]);
    assert!(harness.status.health().healthy);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_sync_that_panics_is_followed_by_a_rewrite_in_place() {
    let harness = Harness::start(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    settle().await;

    harness.kernel.lock().unwrap().panics = true;
    harness.update(&eps(&["10.180.0.2"])).await;
    settle().await;
    let broken_off = harness.scripts().len();
    harness.update(&eps(&["10.180.0.3"])).await;
    settle().await;
    let scripts = harness.scripts();
    assert!(scripts.len() > broken_off);
    let rewritten = scripts[broken_off].as_str();
    assert!(rewritten.starts_with("add table ip v8s-proxy\nadd chain"));
    harness.flows(&[("current", POD, "172.30.0.41", 80, "10.180.0.3:80", false)]);
    assert!(harness.status.health().healthy);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_flushed_chain_is_back_after_five_minutes() {
    let harness = Harness::start(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    settle().await;
    assert_eq!(harness.scripts().len(), 1);
    {
        let mut kernel = harness.kernel.lock().unwrap();
        let chains: Vec<Name> = kernel.table(Family::V4).chains.into_keys().collect();
        let of_the_service = chains
            .iter()
            .filter(|name| name.to_string().contains("svc1"));
        let flushes: Vec<Op<'_>> = of_the_service.map(Op::FlushChain).collect();
        assert!(!flushes.is_empty());
        kernel.run(Family::V4, 0, &flushes).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(301)).await;
    let scripts = harness.scripts();
    assert_eq!(scripts.len(), 3);
    assert!(scripts[2].starts_with("add table ip v8s-proxy\nadd chain ip v8s-proxy "));
    harness.flows(&[("cluster IP", POD, "172.30.0.41", 80, "10.180.0.1:80", false)]);
    assert_eq!(
        harness
            .status
            .metrics()
            .sync_full_proxy_rules_duration_seconds
            .count(),
        2
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_table_that_something_else_deleted_is_back_at_once() {
    let harness = Harness::start(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    settle().await;
    // The proxy's own write is reported like any other and leads to no write.
    harness.tables.ask();
    settle().await;
    assert_eq!(harness.scripts().len(), 1);

    harness.flush_ruleset();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(harness.scripts().len(), 2);
    harness.flows(&[("cluster IP", POD, "172.30.0.41", 80, "10.180.0.1:80", false)]);
    settle().await;
    assert_eq!(harness.scripts().len(), 2);

    // Something that deletes the table again and again does not make the proxy write as
    // often.
    for _ in 0..100 {
        harness.flush_ruleset();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let writes = harness.scripts().len() - 2;
    assert!((4..=6).contains(&writes), "{writes} writes in five seconds");
    settle().await;
    harness.flows(&[("cluster IP", POD, "172.30.0.41", 80, "10.180.0.1:80", false)]);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_port_of_the_runtime_is_given_free_when_it_becomes_known() {
    let harness = Harness::start(&[svc(json!({}))]).await;
    settle().await;
    harness.flows(&[("before", EXTERNAL_CLIENT, NODE_IP, 3001, "REJECT", false)]);
    harness
        .listeners
        .set_runtime_streams("127.0.0.1:3001".parse().unwrap());
    settle().await;
    harness.flows(&[("after", EXTERNAL_CLIENT, NODE_IP, 3001, "", false)]);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_health_check_on_the_host_port_of_a_pod_is_reported_once() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .unwrap()
        .port();
    let checked = svc(json!({
        "type": "LoadBalancer",
        "externalTrafficPolicy": "Local",
        "healthCheckNodePort": port,
    }));
    let harness = Harness::start(&[checked]).await;
    settle().await;
    let address = At::Address("192.0.2.1".parse().unwrap());
    let every = At::Every(v8s_api::cidr::Family::V4);
    harness.listeners.set_host_ports([(1, every)].into());
    settle().await;
    assert!(harness.events().await.is_empty());
    for host_ports in [vec![(port, address)], vec![(1, every), (port, address)]] {
        harness
            .listeners
            .set_host_ports(BTreeSet::from_iter(host_ports));
        settle().await;
        let events = harness.events().await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["reason"], "HealthCheckPortTaken");
        assert_eq!(events[0]["regarding"]["name"], "svc1");
        assert_eq!(
            events[0]["note"],
            format!(
                "health check node port {port} is not answered at 192.0.2.1 of node test-node: \
                 it is the host port of a pod there"
            )
        );
    }
    harness.listeners.set_host_ports([(port, every)].into());
    settle().await;
    let events = harness.events().await;
    assert_eq!(events.len(), 2);
    let note = format!(
        "health check node port {port} is not answered at any IPv4 address of node test-node: \
         it is the host port of a pod there"
    );
    assert!(events.iter().any(|event| event["note"] == note));
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_node_port_the_node_itself_has_is_refused_once() {
    let own = Listeners::new([3001].into());
    let harness = Harness::start_with(&[svc(json!({})), eps(&["10.180.0.1"])], own).await;
    harness.create(&node(&["10.0.0.0/8"], None)).await;
    settle().await;
    harness.flows(&[
        ("node port", EXTERNAL_CLIENT, NODE_IP, 3001, "", false),
        ("cluster IP", POD, "172.30.0.41", 80, "10.180.0.1:80", false),
    ]);
    harness.update(&eps(&["10.180.0.2"])).await;
    settle().await;
    let events = harness.events().await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["reason"], "NodePortRefused");
    assert_eq!(
        events[0]["note"],
        "node port 3001 is not served on node test-node: it belongs to the node itself"
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn services_come_back_after_the_policies() {
    let harness = Harness::start(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    let policies = harness.tables.owner(Stage::Policy);
    settle().await;
    harness.flush_ruleset();
    // A change of a service in between opens nothing either.
    harness.update(&eps(&["10.180.0.2"])).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(harness.scripts().len(), 1);

    policies.finish(policies.look());
    settle().await;
    harness.flows(&[("cluster IP", POD, "172.30.0.41", 80, "10.180.0.2:80", false)]);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn flows_that_began_without_the_table_are_ended() {
    let udp = json!({ "name": "p53", "protocol": "UDP", "port": 53, "nodePort": 0 });
    let harness = Harness::start(&[
        svc(json!({ "ports": [udp] })),
        slice_named(
            "ns1",
            "svc1",
            "svc1-1",
            "IPv4",
            json!([{ "name": "p53", "protocol": "UDP", "port": 53 }]),
            json!([endpoint("10.180.0.1", "remote")]),
        ),
    ])
    .await;
    settle().await;
    let client = "10.0.0.2:1000".parse().unwrap();
    let service = "172.30.0.41:53".parse().unwrap();
    harness.conntrack.flows.lock().unwrap().push(Flow {
        protocol: Protocol::Udp,
        original: Tuple {
            src: client,
            dst: service,
        },
        reply: Tuple {
            src: service,
            dst: client,
        },
    });
    harness.flush_ruleset();
    settle().await;
    assert!(harness.conntrack.flows.lock().unwrap().is_empty());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn udp_flows_to_removed_endpoints_are_deleted() {
    let dns = |ips: &[&str]| {
        let endpoints: Vec<Value> = ips.iter().map(|ip| endpoint(ip, "remote")).collect();
        slice_named(
            "kube-system",
            "kube-dns",
            "kube-dns-1",
            "IPv4",
            json!([{ "name": "dns", "protocol": "UDP", "port": 53 }]),
            json!(endpoints),
        )
    };
    let flow = |client: &str, endpoint: &str| {
        let client = client.parse().unwrap();
        Flow {
            protocol: Protocol::Udp,
            original: Tuple {
                src: client,
                dst: "172.30.0.10:53".parse().unwrap(),
            },
            reply: Tuple {
                src: endpoint.parse().unwrap(),
                dst: client,
            },
        }
    };
    let harness = Harness::start(&[
        service(
            "kube-system",
            "kube-dns",
            json!({ "clusterIP": "172.30.0.10", "ports": [{ "name": "dns", "protocol": "UDP", "port": 53 }] }),
            &[],
        ),
        dns(&["10.180.0.1", "10.180.0.2"]),
    ])
    .await;
    // Left over from before the proxy started.
    let leftover = flow("10.0.0.2:999", "10.180.0.9:53");
    let kept = flow("10.0.0.2:1000", "10.180.0.1:53");
    let doomed = flow("10.0.0.2:1001", "10.180.0.2:53");
    harness
        .conntrack
        .flows
        .lock()
        .unwrap()
        .extend([leftover, kept, doomed]);
    settle().await;
    assert_eq!(*harness.conntrack.flows.lock().unwrap(), [kept, doomed]);

    harness.update(&dns(&["10.180.0.1"])).await;
    settle().await;
    assert_eq!(*harness.conntrack.flows.lock().unwrap(), [kept]);
    let metrics = harness.status.metrics();
    assert_eq!(metrics.conntrack_reconciler_deleted_entries_total, 2);
    assert_eq!(
        metrics.conntrack_reconciler_sync_duration_seconds.count(),
        2
    );

    // A TCP-only change does not look at the connection table.
    harness.create(&svc(json!({}))).await;
    settle().await;
    assert_eq!(
        harness
            .status
            .metrics()
            .conntrack_reconciler_sync_duration_seconds
            .count(),
        2
    );

    harness
        .delete(&service("kube-system", "kube-dns", json!({}), &[]))
        .await;
    settle().await;
    assert!(harness.conntrack.flows.lock().unwrap().is_empty());
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn survives_watches_that_end_and_histories_that_are_gone() {
    let harness = Harness::start(&[svc(json!({})), eps(&["10.180.0.1"])]).await;
    settle().await;
    harness.client.close_watches();
    harness.update(&eps(&["10.180.0.2"])).await;
    harness.client.compact();
    settle().await;
    harness.flows(&[(
        "after relist",
        POD,
        "172.30.0.41",
        80,
        "10.180.0.2:80",
        false,
    )]);
    assert!(
        !harness.scripts().pop().unwrap().contains("table"),
        "a relist is no reason to rewrite"
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_table_of_a_family_that_is_no_longer_served_is_deleted() {
    let mut nft = FakeNft::default();
    for family in [Family::V4, Family::V6] {
        nft.run(family, 1, &[Op::AddTable]).await.unwrap();
    }
    let (stop, shutdown) = watch::channel(false);
    let task = tokio::spawn(run_with(
        Arc::new(FakeClient::new()),
        ProxyConfig::new(NODE, vec![ip(NODE_IP)]),
        shutdown,
        Box::new(nft.clone()),
        Arc::new(FakeConntrack::default()),
    ));
    settle().await;
    assert_eq!(nft.table(Family::V6), TableId::Absent);
    assert_ne!(nft.table(Family::V4), TableId::Absent);
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn rejects_configurations_it_cannot_serve() {
    let check = |edit: fn(&mut ProxyConfig)| async move {
        let mut config = ProxyConfig::new(NODE, vec![ip(NODE_IP)]);
        edit(&mut config);
        let (_stop, shutdown) = watch::channel(false);
        run_with(
            Arc::new(FakeClient::new()),
            config,
            shutdown,
            Box::new(FakeNft::default()),
            Arc::new(FakeConntrack::default()),
        )
        .await
    };
    assert_eq!(
        check(|c| c.node_name.clear()).await,
        Err(ConfigError::NoNodeName)
    );
    assert_eq!(
        check(|c| c.node_ips.clear()).await,
        Err(ConfigError::NodeIps)
    );
    assert_eq!(
        check(|c| c.node_ips.push(ip(NODE_IP_ALT))).await,
        Err(ConfigError::NodeIps)
    );
    assert_eq!(
        check(|c| c.masquerade_bit = 32).await,
        Err(ConfigError::MasqueradeBit(32))
    );
    assert_eq!(
        check(|c| c.min_sync_period = Duration::from_secs(31)).await,
        Err(ConfigError::SyncPeriods)
    );
    assert_eq!(
        check(|c| {
            c.node_port_addresses =
                vec![NodePortAddresses::Cidr(Cidr::parse("127.0.0.0/8").unwrap())];
        })
        .await,
        Err(ConfigError::LoopbackNodePorts)
    );
}
