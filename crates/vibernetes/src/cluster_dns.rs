//! Cluster DNS: CoreDNS as an addon the server applies at every start, and the settings
//! every node resolves pods' names with, published where nodes read them.

use std::convert::Infallible;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tracing::{info, warn};
use v8s_api::client::{Client, Patch, PatchType, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::status::Reason;
use v8s_controllers::cidr::Cidr;
use v8s_node::{ClusterDns, SharedClusterDns};

use crate::Error;

pub const DEFAULT_IMAGE: &str = "registry.k8s.io/coredns/coredns:v1.15.0";
/// Owner of the fields the server applies; what operators set beside them stays theirs.
const MANAGER: &str = "vibernetes-addons";
const NAMESPACE: &str = "kube-system";
const NODE_SETTINGS: &str = "kubelet-config";
const NODE_SETTINGS_KEY: &str = "kubelet";
const READ_ATTEMPTS: u32 = 5;
/// How often a running node asks for the settings, and how soon again when the cluster
/// did not answer.
const FOLLOW: Duration = Duration::from_secs(60);
const FOLLOW_RETRY: Duration = Duration::from_secs(10);

/// What pods are told about name resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub address: IpAddr,
    pub domain: String,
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

/// The settings as nodes read them. The default policy lets every node do so.
fn node_settings(settings: &Settings) -> Vec<(ResourceRef, Value)> {
    let configuration = json!({
        "apiVersion": "kubelet.config.k8s.io/v1beta1",
        "kind": "KubeletConfiguration",
        "clusterDNS": [settings.address.to_string()],
        "clusterDomain": settings.domain,
    });
    vec![(
        in_namespace(core("configmaps"), NODE_SETTINGS),
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": NODE_SETTINGS, "namespace": NAMESPACE},
            "data": {NODE_SETTINGS_KEY: configuration.to_string()},
        }),
    )]
}

/// CoreDNS as kubeadm deploys it, but with its replicas spread evenly over the nodes, and
/// over the zones where that is possible. The number of replicas is left to whoever
/// scales the Deployment: without that it is one.
fn coredns(settings: &Settings, image: &str) -> Vec<(ResourceRef, Value)> {
    let labels = json!({"k8s-app": "kube-dns"});
    let deployment = json!({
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
            "clusterIP": settings.address.to_string(),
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

/// Applies the node settings and, with an `image`, CoreDNS. Safe to repeat: every start
/// brings the applied fields back and leaves all others alone.
///
/// # Errors
/// When the API refuses an object.
pub async fn deploy(
    client: &dyn Client,
    settings: &Settings,
    image: Option<&str>,
) -> Result<(), Error> {
    let mut objects = node_settings(settings);
    if let Some(image) = image {
        objects.extend(priority_classes());
        objects.extend(coredns(settings, image));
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

fn settings_of(configuration: &Value) -> Option<Settings> {
    Some(Settings {
        address: configuration["clusterDNS"][0].as_str()?.parse().ok()?,
        domain: configuration["clusterDomain"].as_str()?.to_owned(),
    })
}

fn parse(config_map: &Value) -> Option<Settings> {
    let text = config_map.pointer("/data/kubelet")?.as_str()?;
    settings_of(&serde_json::from_str(text).ok()?)
}

/// The cluster cannot be asked now.
#[derive(Debug, PartialEq, Eq)]
struct Unanswered;

/// The settings the cluster publishes for its nodes, asked once; `Ok(None)` when it
/// publishes none.
async fn asked(client: &dyn Client) -> Result<Option<Settings>, Unanswered> {
    let target = in_namespace(core("configmaps"), NODE_SETTINGS);
    match client.get(&target).await {
        Ok(object) => Ok(object.decode::<Value>().ok().and_then(|map| parse(&map))),
        Err(status) if status.reason == Reason::NotFound => Ok(None),
        Err(status) => {
            warn!(%status, "the cluster's DNS settings are not readable yet");
            Err(Unanswered)
        }
    }
}

/// What a node starts with that the cluster has never told: what it tells now, kept in
/// `file`. After some seconds without an answer the node starts without settings.
///
/// # Errors
/// When the file cannot be written.
pub async fn first_told(client: &dyn Client, file: &Path) -> std::io::Result<Option<Settings>> {
    for attempt in 1..=READ_ATTEMPTS {
        if let Ok(told) = asked(client).await {
            remember(file, told.as_ref())?;
            return Ok(told);
        }
        if attempt < READ_ATTEMPTS {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    Ok(None)
}

/// What pods are made with when the cluster told `settings`.
#[must_use]
pub fn for_pods(settings: Option<&Settings>) -> ClusterDns {
    settings.map_or_else(ClusterDns::default, |settings| ClusterDns {
        servers: vec![settings.address],
        domain: settings.domain.clone(),
    })
}

/// Keeps what new pods are made with, `used`, at what the cluster tells, and in `file`
/// for the next start. Pods that are there keep theirs.
pub async fn follow(client: &dyn Client, file: &Path, used: &SharedClusterDns) -> Infallible {
    loop {
        let Ok(told) = asked(client).await else {
            tokio::time::sleep(FOLLOW_RETRY).await;
            continue;
        };
        let current = for_pods(told.as_ref());
        if used.get() != current {
            info!(settings = ?told, "the cluster's DNS settings changed; new pods get them");
            used.set(current);
        }
        if remembered(file).as_ref() != Some(&told)
            && let Err(error) = remember(file, told.as_ref())
        {
            warn!(%error, "the cluster's DNS settings are not kept for the next start");
        }
        tokio::time::sleep(FOLLOW).await;
    }
}

/// What the cluster last told this node, kept in `file` for a start without the
/// cluster: its settings, or that it has none. `None` when it never told.
#[must_use]
pub fn remembered(file: &Path) -> Option<Option<Settings>> {
    let text = std::fs::read_to_string(file).ok()?;
    let configuration: Value = serde_json::from_str(&text).ok()?;
    Some(settings_of(&configuration))
}

/// Keeps what the cluster told for [`remembered`].
///
/// # Errors
/// When the file cannot be written.
pub fn remember(file: &Path, told: Option<&Settings>) -> std::io::Result<()> {
    let configuration = match told {
        Some(settings) => json!({
            "clusterDNS": [settings.address.to_string()],
            "clusterDomain": settings.domain,
        }),
        None => json!({}),
    };
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let staged = file.with_extension("tmp");
    std::fs::write(&staged, configuration.to_string())?;
    std::fs::rename(staged, file)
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

    fn settings() -> Settings {
        Settings {
            address: "10.43.0.10".parse().unwrap(),
            domain: "cluster.local".to_owned(),
        }
    }

    #[test]
    fn what_the_cluster_told_is_remembered_across_starts() {
        let dir = std::env::temp_dir().join(format!("v8s-cluster-dns-{}", std::process::id()));
        let file = dir.join("agent/cluster-dns.json");
        assert_eq!(remembered(&file), None);
        remember(&file, Some(&settings())).unwrap();
        assert_eq!(remembered(&file), Some(Some(settings())));
        remember(&file, None).unwrap();
        assert_eq!(remembered(&file), Some(None));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_running_node_follows_the_settings_of_the_cluster() {
        let dir = std::env::temp_dir().join(format!("v8s-follow-dns-{}", std::process::id()));
        let file = dir.join("agent/cluster-dns.json");
        let client = FakeClient::new();
        assert_eq!(first_told(&client, &file).await.unwrap(), None);
        let used = SharedClusterDns::from(for_pods(None));
        let config_maps = ResourceScope::namespaced(core("configmaps"), NAMESPACE);
        let steps = async {
            for address in ["10.43.0.10", "10.43.0.11"] {
                let mut told = settings();
                told.address = address.parse().unwrap();
                let (target, object) = node_settings(&told).remove(0);
                let _ = client.delete(&target, &DeleteOptions::default()).await;
                client
                    .create(
                        &config_maps,
                        Bytes::from(object.to_string()),
                        &WriteOptions::default(),
                    )
                    .await
                    .unwrap();
                tokio::time::sleep(FOLLOW * 2).await;
                assert_eq!(used.get(), for_pods(Some(&told)));
                assert_eq!(remembered(&file), Some(Some(told)));
            }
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
        assert_eq!(parse(&json!({"data": {"kubelet": "{}"}})), None);
    }

    #[test]
    fn coredns_serves_the_cluster_domain_at_the_fixed_address() {
        let mut settings = settings();
        settings.domain = "example.internal".to_owned();
        let objects = coredns(&settings, "registry.example/coredns:v9");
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

        deploy(&client, &settings(), Some("registry.example/coredns:v1"))
            .await
            .unwrap();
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
        deploy(&client, &settings(), Some("registry.example/coredns:v2"))
            .await
            .unwrap();
        let upgraded = read().await;
        assert_eq!(upgraded["spec"]["replicas"], 3);
        assert_eq!(
            upgraded["spec"]["template"]["spec"]["containers"][0]["image"],
            "registry.example/coredns:v2"
        );
    }

    #[test]
    fn the_system_priority_classes_have_their_upstream_values() {
        let classes = priority_classes();
        assert_eq!(classes[0].1["value"], 2_000_001_000_i64);
        assert_eq!(classes[1].1["metadata"]["name"], "system-cluster-critical");
        assert_eq!(classes[1].1["value"], 2_000_000_000_i64);
    }
}
