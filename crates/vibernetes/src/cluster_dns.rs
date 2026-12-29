//! Cluster DNS: CoreDNS as an addon the server applies at every start, and the settings
//! every node resolves pods' names with, published where nodes read them.

use std::convert::Infallible;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tokio::sync::watch;
use tracing::{info, warn};
use v8s_api::client::{Client, Patch, PatchType, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::status::Reason;
use v8s_apiserver::pki::write_private;
use v8s_controllers::cidr::Cidr;
use v8s_node::{ClusterDns, SharedClusterDns};

use crate::Error;

pub const DEFAULT_IMAGE: &str = "registry.k8s.io/coredns/coredns:v1.15.0";
/// Owner of the fields the server applies; what operators set beside them stays theirs.
const MANAGER: &str = "vibernetes-addons";
const NAMESPACE: &str = "kube-system";
const NODE_SETTINGS: &str = "kubelet-config";
const NODE_SETTINGS_KEY: &str = "kubelet";
/// How soon a node that waits for the settings asks again.
const ASK_AGAIN: Duration = Duration::from_secs(2);
/// How often a running node asks for the settings, and how soon again when the cluster
/// did not answer.
const FOLLOW: Duration = Duration::from_secs(60);
const FOLLOW_RETRY: Duration = Duration::from_secs(10);

/// What pods are told about name resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// `None` when the cluster has no DNS: its pods resolve as their node does.
    pub address: Option<IpAddr>,
    pub domain: String,
}

/// The CoreDNS the server deploys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addon<'a> {
    pub image: &'a str,
    /// `None` leaves the number to whoever scales the Deployment.
    pub replicas: Option<NonZeroU32>,
}

/// What `--cluster-dns` takes: an address, or `none` for a cluster without DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address(pub Option<IpAddr>);

impl FromStr for Address {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "none" {
            return Ok(Self(None));
        }
        let address = text
            .parse::<IpAddr>()
            .map_err(|_| "neither an IP address nor none")?;
        Ok(Self(Some(address)))
    }
}

/// Where cluster DNS answers: the tenth address of the Service range.
#[must_use]
pub fn address(service_cidr: &Cidr) -> Option<IpAddr> {
    service_cidr.nth(10)
}

fn corefile(domain: &str) -> String {
    format!(
        ".:53 {{
    errors
    health {{
       lameduck 5s
    }}
    ready
    kubernetes {domain} in-addr.arpa ip6.arpa {{
       pods insecure
       fallthrough in-addr.arpa ip6.arpa
       ttl 30
    }}
    prometheus :9153
    forward . /etc/resolv.conf {{
       max_concurrent 1000
    }}
    cache 30 {{
       disable success {domain}
       disable denial {domain}
    }}
    loop
    reload
    loadbalance
}}
"
    )
}

fn core(resource: &'static str) -> GroupVersionResource {
    GroupVersionResource::from_static("", "v1", resource)
}

fn in_namespace(gvr: GroupVersionResource, name: &str) -> ResourceRef {
    ResourceRef::namespaced(gvr, NAMESPACE, name)
}

/// The priority classes every cluster has; the addon is cluster critical.
fn priority_classes() -> Vec<(ResourceRef, Value)> {
    [
        ("system-node-critical", 2_000_001_000_i64, "node"),
        ("system-cluster-critical", 2_000_000_000, "cluster"),
    ]
    .into_iter()
    .map(|(name, value, scope)| {
        let gvr = GroupVersionResource::from_static("scheduling.k8s.io", "v1", "priorityclasses");
        let object = json!({
            "apiVersion": "scheduling.k8s.io/v1",
            "kind": "PriorityClass",
            "metadata": {"name": name},
            "value": value,
            "description": format!("Used for system critical pods that must not be moved from their current {scope}."),
        });
        (ResourceRef::cluster(gvr, name), object)
    })
    .collect()
}

/// The settings in the terms of a kubelet configuration, where an empty list is none.
fn configuration(settings: &Settings) -> Value {
    json!({
        "apiVersion": "kubelet.config.k8s.io/v1beta1",
        "kind": "KubeletConfiguration",
        "clusterDNS": settings.address.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "clusterDomain": settings.domain,
    })
}

/// The settings as nodes read them. The default policy lets every node do so.
fn node_settings(settings: &Settings) -> Vec<(ResourceRef, Value)> {
    vec![(
        in_namespace(core("configmaps"), NODE_SETTINGS),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": NODE_SETTINGS, "namespace": NAMESPACE},
            "data": {NODE_SETTINGS_KEY: configuration(settings).to_string()},
        }),
    )]
}

/// CoreDNS as kubeadm deploys it, but with its replicas spread evenly over the nodes, and
/// over the zones where that is possible. Without a number of replicas it is left to
/// whoever scales the Deployment, and one at first.
fn coredns(settings: &Settings, addon: Addon<'_>) -> Vec<(ResourceRef, Value)> {
    let image = addon.image;
    let labels = json!({"k8s-app": "kube-dns"});
    let mut deployment = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "coredns", "namespace": NAMESPACE, "labels": labels},
        "spec": {
            "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1}},
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "priorityClassName": "system-cluster-critical",
                    "serviceAccountName": "coredns",
                    "topologySpreadConstraints": [
                        {
                            "maxSkew": 1,
                            "topologyKey": "kubernetes.io/hostname",
                            "whenUnsatisfiable": "DoNotSchedule",
                            "labelSelector": {"matchLabels": labels},
                        },
                        {
                            "maxSkew": 1,
                            "topologyKey": "topology.kubernetes.io/zone",
                            "whenUnsatisfiable": "ScheduleAnyway",
                            "labelSelector": {"matchLabels": labels},
                        },
                    ],
                    "tolerations": [
                        {"key": "CriticalAddonsOnly", "operator": "Exists"},
                        {"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"},
                    ],
                    "nodeSelector": {"kubernetes.io/os": "linux"},
                    "dnsPolicy": "Default",
                    "containers": [{
                        "name": "coredns",
                        "image": image,
                        "imagePullPolicy": "IfNotPresent",
                        "args": ["-conf", "/etc/coredns/Corefile"],
                        "resources": {
                            "limits": {"memory": "170Mi"},
                            "requests": {"cpu": "100m", "memory": "70Mi"},
                        },
                        "volumeMounts": [{
                            "name": "config-volume",
                            "mountPath": "/etc/coredns",
                            "readOnly": true,
                        }],
                        "ports": [
                            {"containerPort": 53, "name": "dns", "protocol": "UDP"},
                            {"containerPort": 53, "name": "dns-tcp", "protocol": "TCP"},
                            {"containerPort": 9153, "name": "metrics", "protocol": "TCP"},
                            {"containerPort": 8080, "name": "liveness-probe", "protocol": "TCP"},
                            {"containerPort": 8181, "name": "readiness-probe", "protocol": "TCP"},
                        ],
                        "livenessProbe": {
                            "httpGet": {"path": "/health", "port": "liveness-probe", "scheme": "HTTP"},
                            "initialDelaySeconds": 60,
                            "timeoutSeconds": 5,
                            "successThreshold": 1,
                            "failureThreshold": 5,
                        },
                        "readinessProbe": {
                            "httpGet": {"path": "/ready", "port": "readiness-probe", "scheme": "HTTP"},
                        },
                        "securityContext": {
                            "allowPrivilegeEscalation": false,
                            "capabilities": {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]},
                            "readOnlyRootFilesystem": true,
                        },
                    }],
                    "volumes": [{
                        "name": "config-volume",
                        "configMap": {
                            "name": "coredns",
                            "items": [{"key": "Corefile", "path": "Corefile"}],
                        },
                    }],
                },
            },
        },
    });
    if let Some(replicas) = addon.replicas {
        deployment["spec"]["replicas"] = json!(replicas);
    }
    let service = json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": "kube-dns",
            "namespace": NAMESPACE,
            "labels": {
                "k8s-app": "kube-dns",
                "kubernetes.io/cluster-service": "true",
                "kubernetes.io/name": "CoreDNS",
            },
            "annotations": {"prometheus.io/port": "9153", "prometheus.io/scrape": "true"},
        },
        "spec": {
            "clusterIP": settings.address.map(|address| address.to_string()),
            "selector": labels,
            "ports": [
                {"name": "dns", "port": 53, "protocol": "UDP", "targetPort": 53},
                {"name": "dns-tcp", "port": 53, "protocol": "TCP", "targetPort": 53},
                {"name": "metrics", "port": 9153, "protocol": "TCP", "targetPort": 9153},
            ],
        },
    });
    vec![
        (
            in_namespace(core("serviceaccounts"), "coredns"),
            json!({
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {"name": "coredns", "namespace": NAMESPACE},
            }),
        ),
        (
            in_namespace(core("configmaps"), "coredns"),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "coredns", "namespace": NAMESPACE},
                "data": {"Corefile": corefile(&settings.domain)},
            }),
        ),
        (
            in_namespace(
                GroupVersionResource::from_static("apps", "v1", "deployments"),
                "coredns",
            ),
            deployment,
        ),
        (in_namespace(core("services"), "kube-dns"), service),
    ]
}

/// Applies the node settings and, with an `addon`, CoreDNS. Safe to repeat: every start
/// brings the applied fields back and leaves all others alone.
///
/// # Errors
/// When the API refuses an object.
pub async fn deploy(
    client: &dyn Client,
    settings: &Settings,
    addon: Option<Addon<'_>>,
) -> Result<(), Error> {
    let mut objects = node_settings(settings);
    if let Some(addon) = addon {
        objects.extend(priority_classes());
        objects.extend(coredns(settings, addon));
    }
    let options = WriteOptions {
        field_manager: Some(MANAGER.to_owned()),
        ..WriteOptions::default()
    };
    for (target, object) in objects {
        let patch = Patch {
            patch_type: PatchType::Apply,
            body: Bytes::from(object.to_string()),
            force: true,
        };
        client
            .patch(&target, patch, &options)
            .await
            .map_err(|status| {
                format!(
                    "cluster DNS, {} {}: {status}",
                    target.gvr.resource, target.name
                )
            })?;
    }
    Ok(())
}

/// What a kubelet configuration says; `None` when it leaves open whether there is a
/// cluster DNS.
fn settings_of(configuration: &Value) -> Option<Settings> {
    let address: Option<IpAddr> = match configuration["clusterDNS"].as_array()?.first() {
        Some(address) => Some(address.as_str()?.parse().ok()?),
        None => None,
    };
    Some(Settings {
        address,
        domain: configuration["clusterDomain"].as_str()?.to_owned(),
    })
}

fn parse(config_map: &Value) -> Option<Settings> {
    let text = config_map.pointer("/data/kubelet")?.as_str()?;
    settings_of(&serde_json::from_str(text).ok()?)
}

/// The settings the cluster publishes for its nodes, asked once.
///
/// # Errors
/// Why they are not known: the cluster does not answer, or has not published any yet.
async fn asked(client: &dyn Client) -> Result<Settings, String> {
    let target = in_namespace(core("configmaps"), NODE_SETTINGS);
    match client.get(&target).await {
        Ok(object) => object
            .decode::<Value>()
            .ok()
            .and_then(|map| parse(&map))
            .ok_or_else(|| {
                format!(
                    "the ConfigMap {NAMESPACE}/{NODE_SETTINGS} of the cluster does not say \
                     whether there is a cluster DNS; give --cluster-dns"
                )
            }),
        Err(status) if status.reason == Reason::NotFound => Err(format!(
            "the cluster has not published its DNS settings yet (ConfigMap \
             {NAMESPACE}/{NODE_SETTINGS})"
        )),
        Err(status) => Err(format!(
            "the cluster's DNS settings cannot be read: {status}"
        )),
    }
}

/// What a node starts with that the cluster has never told: what it tells once it does,
/// kept in `file`. `waiting` gets the reason for as long as it does not.
///
/// # Errors
/// When the file cannot be written.
pub async fn first_told(
    client: &dyn Client,
    file: &Path,
    waiting: &watch::Sender<String>,
) -> Result<Settings, Error> {
    loop {
        match asked(client).await {
            Ok(told) => {
                remember(file, &told)?;
                return Ok(told);
            }
            Err(reason) => {
                if *waiting.borrow() != reason {
                    warn!("only pods in the host's network are run yet: {reason}");
                    waiting.send_replace(reason);
                }
            }
        }
        tokio::time::sleep(ASK_AGAIN).await;
    }
}

/// What pods are made with under `settings`.
#[must_use]
pub fn for_pods(settings: &Settings) -> ClusterDns {
    ClusterDns {
        servers: settings.address.into_iter().collect(),
        domain: settings.domain.clone(),
    }
}

/// Keeps what new pods are made with, `used`, at what the cluster tells, and in `file`
/// for the next start. Pods that are there keep theirs, and new ones get what was told
/// last while the cluster tells nothing.
pub async fn follow(client: &dyn Client, file: &Path, used: &SharedClusterDns) -> Infallible {
    let mut untold = None;
    loop {
        let told = match asked(client).await {
            Ok(told) => told,
            Err(reason) => {
                if untold.as_ref() != Some(&reason) {
                    warn!("new pods get the DNS settings told last: {reason}");
                    untold = Some(reason);
                }
                tokio::time::sleep(FOLLOW_RETRY).await;
                continue;
            }
        };
        untold = None;
        let current = for_pods(&told);
        if used.get() != current {
            info!(settings = ?told, "the cluster's DNS settings changed; new pods get them");
            used.set(current);
        }
        if remembered(file).as_ref() != Some(&told)
            && let Err(error) = remember(file, &told)
        {
            warn!(%error, "the cluster's DNS settings are not kept for the next start");
        }
        tokio::time::sleep(FOLLOW).await;
    }
}

/// What the cluster last told this node, kept in `file` for a start without the
/// cluster. `None` when it never told.
#[must_use]
pub fn remembered(file: &Path) -> Option<Settings> {
    let text = std::fs::read_to_string(file).ok()?;
    settings_of(&serde_json::from_str(&text).ok()?)
}

/// Keeps what the cluster told for [`remembered`], also through a loss of power.
///
/// # Errors
/// When the file cannot be written.
pub fn remember(file: &Path, told: &Settings) -> Result<(), Error> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    Ok(write_private(
        file,
        configuration(told).to_string().as_bytes(),
    )?)
}

#[cfg(test)]
mod tests {
    use v8s_api::client::DeleteOptions;
    use v8s_api::client::fake::FakeClient;
    use v8s_api::ident::ResourceScope;
    use v8s_apiserver::inprocess::InProcess;
    use v8s_apiserver::registry::{Registry, ServiceNetwork};
    use v8s_store::{Config, Memory, Store};

    use super::*;

    fn addon(image: &str, replicas: Option<NonZeroU32>) -> Addon<'_> {
        Addon { image, replicas }
    }

    fn settings() -> Settings {
        Settings {
            address: Some("10.43.0.10".parse().unwrap()),
            domain: "cluster.local".to_owned(),
        }
    }

    fn no_dns() -> Settings {
        Settings {
            address: None,
            ..settings()
        }
    }

    async fn publish(client: &FakeClient, told: &Settings) {
        let config_maps = ResourceScope::namespaced(core("configmaps"), NAMESPACE);
        let (target, object) = node_settings(told).remove(0);
        let _ = client.delete(&target, &DeleteOptions::default()).await;
        let body = Bytes::from(object.to_string());
        client
            .create(&config_maps, body, &WriteOptions::default())
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_was_never_told_waits_and_says_for_what() {
        let dir = std::env::temp_dir().join(format!("v8s-first-dns-{}", std::process::id()));
        for told in [settings(), no_dns()] {
            let file = dir.join("agent/cluster-dns.json");
            let client = FakeClient::new();
            let (waiting, reason) = watch::channel(String::new());
            let first = first_told(&client, &file, &waiting);
            let published = async {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                assert!(reason.borrow().contains("not published"), "{reason:?}");
                assert_eq!(remembered(&file), None);
                publish(&client, &told).await;
            };
            let (first, ()) = tokio::join!(first, published);
            assert_eq!(first.unwrap(), told);
            assert_eq!(remembered(&file), Some(told));
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[test]
    fn the_flag_takes_an_address_or_none() {
        assert_eq!("none".parse::<Address>(), Ok(Address(None)));
        let address = "fd00::a".parse().unwrap();
        assert_eq!("fd00::a".parse::<Address>(), Ok(Address(Some(address))));
        for bad in ["", "None", "10.43.0", "dns.example"] {
            assert!(bad.parse::<Address>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn what_the_cluster_told_is_remembered_across_starts() {
        let dir = std::env::temp_dir().join(format!("v8s-cluster-dns-{}", std::process::id()));
        let file = dir.join("agent/cluster-dns.json");
        assert_eq!(remembered(&file), None);
        remember(&file, &settings()).unwrap();
        assert_eq!(remembered(&file), Some(settings()));
        // That there is no cluster DNS is known, not missing.
        remember(&file, &no_dns()).unwrap();
        assert_eq!(remembered(&file), Some(no_dns()));
        std::fs::write(&file, "{}").unwrap();
        assert_eq!(remembered(&file), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_running_node_follows_the_settings_of_the_cluster() {
        let dir = std::env::temp_dir().join(format!("v8s-follow-dns-{}", std::process::id()));
        let file = dir.join("agent/cluster-dns.json");
        let client = FakeClient::new();
        let used = SharedClusterDns::from(for_pods(&settings()));
        let steps = async {
            // What was told last holds while the cluster tells nothing.
            tokio::time::sleep(FOLLOW * 2).await;
            assert_eq!(used.get(), for_pods(&settings()));
            let mut moved = settings();
            moved.address = Some("10.43.0.11".parse().unwrap());
            for told in [settings(), moved, no_dns()] {
                publish(&client, &told).await;
                tokio::time::sleep(FOLLOW * 2).await;
                assert_eq!(used.get(), for_pods(&told));
                assert_eq!(remembered(&file), Some(told));
            }
            assert!(used.get().servers.is_empty());
        };
        tokio::select! {
            never = follow(&client, &file, &used) => match never {},
            () = steps => {}
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_address_is_the_tenth_of_the_service_range() {
        let v4: Cidr = "10.43.0.0/16".parse().unwrap();
        assert_eq!(address(&v4), Some("10.43.0.10".parse().unwrap()));
        let other: Cidr = "10.96.0.0/12".parse().unwrap();
        assert_eq!(address(&other), Some("10.96.0.10".parse().unwrap()));
        let v6: Cidr = "fd00:1::/112".parse().unwrap();
        assert_eq!(address(&v6), Some("fd00:1::a".parse().unwrap()));
        let tiny: Cidr = "10.0.0.0/30".parse().unwrap();
        assert_eq!(address(&tiny), None);
    }

    #[test]
    fn nodes_read_back_what_the_server_publishes() {
        let objects = node_settings(&settings());
        let (target, config_map) = &objects[0];
        assert_eq!(target.name.as_str(), "kubelet-config");
        assert_eq!(parse(config_map), Some(settings()));
        assert_eq!(objects.len(), 1);
        assert_eq!(parse(&node_settings(&no_dns())[0].1), Some(no_dns()));
        assert_eq!(parse(&json!({"data": {"kubelet": "{}"}})), None);
        let unreadable = json!({"clusterDNS": ["x"], "clusterDomain": "cluster.local"});
        let unreadable = json!({"data": {"kubelet": unreadable.to_string()}});
        assert_eq!(parse(&unreadable), None);
    }

    #[test]
    fn coredns_serves_the_cluster_domain_at_the_fixed_address() {
        let mut settings = settings();
        settings.domain = "example.internal".to_owned();
        let objects = coredns(&settings, addon("registry.example/coredns:v9", None));
        let find = |resource: &str| {
            let found = objects
                .iter()
                .find(|(target, _)| target.gvr.resource.as_str() == resource);
            &found.unwrap().1
        };
        let corefile = find("configmaps")["data"]["Corefile"].as_str().unwrap();
        assert!(corefile.contains("kubernetes example.internal in-addr.arpa ip6.arpa {"));
        assert!(corefile.contains("disable denial example.internal"));
        assert!(corefile.contains("forward . /etc/resolv.conf"));

        let service = find("services");
        assert_eq!(service["metadata"]["name"], "kube-dns");
        assert_eq!(service["spec"]["clusterIP"], "10.43.0.10");
        assert_eq!(service["spec"]["selector"], json!({"k8s-app": "kube-dns"}));
        let ports: Vec<_> = service["spec"]["ports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|port| {
                (
                    port["port"].as_i64().unwrap(),
                    port["protocol"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(ports, [(53, "UDP"), (53, "TCP"), (9153, "TCP")]);

        let deployment = find("deployments");
        assert!(deployment["spec"].get("replicas").is_none());
        let pod = &deployment["spec"]["template"]["spec"];
        assert_eq!(pod["priorityClassName"], "system-cluster-critical");
        assert_eq!(pod["dnsPolicy"], "Default");
        let spread = |key: &str| {
            let constraints = pod["topologySpreadConstraints"].as_array().unwrap();
            let found = constraints
                .iter()
                .find(|c| c["topologyKey"] == key)
                .unwrap();
            assert_eq!(
                found["labelSelector"]["matchLabels"],
                deployment["spec"]["template"]["metadata"]["labels"]
            );
            found["whenUnsatisfiable"].clone()
        };
        assert_eq!(spread("kubernetes.io/hostname"), "DoNotSchedule");
        assert_eq!(spread("topology.kubernetes.io/zone"), "ScheduleAnyway");
        let container = &pod["containers"][0];
        assert_eq!(container["image"], "registry.example/coredns:v9");
        assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(
            container["securityContext"]["capabilities"]["drop"],
            json!(["ALL"])
        );
    }

    #[tokio::test]
    async fn the_number_of_replicas_belongs_to_whoever_scales() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let network = ServiceNetwork::new(&["10.43.0.0/16"], 30000..=32767).unwrap();
        registry.set_service_network(network);
        registry.bootstrap().await.unwrap();
        registry.bootstrap_cluster_dns(true).await.unwrap();
        let client = InProcess::new(registry.clone(), "system:test");
        let deployments = GroupVersionResource::from_static("apps", "v1", "deployments");
        let target = ResourceRef::namespaced(deployments, NAMESPACE, "coredns");
        let read = async || -> Value { client.get(&target).await.unwrap().decode().unwrap() };

        let first = addon("registry.example/coredns:v1", None);
        deploy(&client, &settings(), Some(first)).await.unwrap();
        assert_eq!(read().await["spec"]["replicas"], 1);

        let scaled = Patch {
            patch_type: PatchType::Merge,
            body: Bytes::from_static(br#"{"spec": {"replicas": 3}}"#),
            force: false,
        };
        client
            .patch(
                &target.clone().subresource("scale"),
                scaled,
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        let second = addon("registry.example/coredns:v2", None);
        deploy(&client, &settings(), Some(second)).await.unwrap();
        let upgraded = read().await;
        assert_eq!(upgraded["spec"]["replicas"], 3);
        assert_eq!(
            upgraded["spec"]["template"]["spec"]["containers"][0]["image"],
            "registry.example/coredns:v2"
        );
    }

    #[tokio::test]
    async fn a_given_number_of_replicas_is_set_back_and_other_fields_stay_their_owners() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let network = ServiceNetwork::new(&["10.43.0.0/16"], 30000..=32767).unwrap();
        registry.set_service_network(network);
        registry.bootstrap().await.unwrap();
        registry.bootstrap_cluster_dns(true).await.unwrap();
        let client = InProcess::new(registry.clone(), "system:test");
        let deployments = GroupVersionResource::from_static("apps", "v1", "deployments");
        let target = ResourceRef::namespaced(deployments, NAMESPACE, "coredns");
        let read = async || -> Value { client.get(&target).await.unwrap().decode().unwrap() };
        let two = addon("registry.example/coredns:v1", NonZeroU32::new(2));

        deploy(&client, &settings(), Some(two)).await.unwrap();
        assert_eq!(read().await["spec"]["replicas"], 2);

        // What a file in the manifests directory sets beside the server's fields.
        let theirs = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "coredns", "namespace": NAMESPACE},
            "spec": {
                "replicas": 5,
                "minReadySeconds": 7,
                "template": {"spec": {"nodeSelector": {"example.org/dns": "yes"}}},
            },
        });
        let options = WriteOptions {
            field_manager: Some("vibernetes-manifests".to_owned()),
            ..WriteOptions::default()
        };
        let patch = Patch::apply(Bytes::from(theirs.to_string()), true);
        client.patch(&target, patch, &options).await.unwrap();
        assert_eq!(read().await["spec"]["replicas"], 5);

        deploy(&client, &settings(), Some(two)).await.unwrap();
        let again = read().await;
        assert_eq!(again["spec"]["replicas"], 2);
        assert_eq!(again["spec"]["minReadySeconds"], 7);
        assert_eq!(
            again["spec"]["template"]["spec"]["nodeSelector"],
            json!({"example.org/dns": "yes", "kubernetes.io/os": "linux"})
        );

        // Without a number the field is nobody's the server speaks for.
        let none = addon("registry.example/coredns:v1", None);
        deploy(&client, &settings(), Some(none)).await.unwrap();
        let managers = read().await["metadata"]["managedFields"].clone();
        let ours = managers
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["manager"] == MANAGER)
            .unwrap();
        assert!(ours["fieldsV1"]["f:spec"].get("f:replicas").is_none());
    }

    #[test]
    fn the_system_priority_classes_have_their_upstream_values() {
        let classes = priority_classes();
        assert_eq!(classes[0].1["value"], 2_000_001_000_i64);
        assert_eq!(classes[1].1["metadata"]["name"], "system-cluster-critical");
        assert_eq!(classes[1].1["value"], 2_000_000_000_i64);
    }
}
