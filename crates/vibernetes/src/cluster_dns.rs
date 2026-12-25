//! Cluster DNS: CoreDNS as an addon the server applies at every start, and the settings
//! every node resolves pods' names with, published where nodes read them.

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use tracing::warn;
use v8s_api::client::{Client, Patch, PatchType, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef};
use v8s_api::status::Reason;
use v8s_controllers::cidr::Cidr;

use crate::Error;

pub const DEFAULT_IMAGE: &str = "registry.k8s.io/coredns/coredns:v1.15.0";
/// Owner of the fields the server applies; what operators set beside them stays theirs.
const MANAGER: &str = "vibernetes-addons";
const NAMESPACE: &str = "kube-system";
const NODE_SETTINGS: &str = "kubelet-config";
const NODE_SETTINGS_KEY: &str = "kubelet";
const READ_ATTEMPTS: u32 = 5;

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

fn rbac(resource: &'static str) -> GroupVersionResource {
    GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", resource)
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

/// The settings as nodes read them, and the right of every node to do so.
fn node_settings(settings: &Settings) -> Vec<(ResourceRef, Value)> {
    let configuration = json!({
        "apiVersion": "kubelet.config.k8s.io/v1beta1",
        "kind": "KubeletConfiguration",
        "clusterDNS": [settings.address.to_string()],
        "clusterDomain": settings.domain,
    });
    let role = "vibernetes:kubelet-config";
    vec![
        (
            in_namespace(core("configmaps"), NODE_SETTINGS),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": NODE_SETTINGS, "namespace": NAMESPACE},
                "data": {NODE_SETTINGS_KEY: configuration.to_string()},
            }),
        ),
        (
            in_namespace(rbac("roles"), role),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": role, "namespace": NAMESPACE},
                "rules": [{
                    "apiGroups": [""],
                    "resources": ["configmaps"],
                    "resourceNames": [NODE_SETTINGS],
                    "verbs": ["get"],
                }],
            }),
        ),
        (
            in_namespace(rbac("rolebindings"), role),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": role, "namespace": NAMESPACE},
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "Role",
                    "name": role,
                },
                "subjects": [{
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "Group",
                    "name": "system:nodes",
                }],
            }),
        ),
    ]
}

/// CoreDNS as kubeadm deploys it. The number of replicas is left to whoever scales the
/// Deployment.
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
                    "affinity": {"podAntiAffinity": {
                        "preferredDuringSchedulingIgnoredDuringExecution": [{
                            "weight": 100,
                            "podAffinityTerm": {
                                "labelSelector": {"matchExpressions": [{
                                    "key": "k8s-app",
                                    "operator": "In",
                                    "values": ["kube-dns"],
                                }]},
                                "topologyKey": "kubernetes.io/hostname",
                            },
                        }],
                    }},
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
    let role = "system:coredns";
    let cluster = |resource, name: &str| ResourceRef::cluster(rbac(resource), name);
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
            cluster("clusterroles", role),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": role},
                "rules": [
                    {
                        "apiGroups": [""],
                        "resources": ["endpoints", "services", "pods", "namespaces"],
                        "verbs": ["list", "watch"],
                    },
                    {
                        "apiGroups": ["discovery.k8s.io"],
                        "resources": ["endpointslices"],
                        "verbs": ["list", "watch"],
                    },
                ],
            }),
        ),
        (
            cluster("clusterrolebindings", role),
            json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBinding",
                "metadata": {"name": role},
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "ClusterRole",
                    "name": role,
                },
                "subjects": [{"kind": "ServiceAccount", "name": "coredns", "namespace": NAMESPACE}],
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
pub struct Unanswered;

/// The settings the cluster publishes for its nodes, asked once; `Ok(None)` when it
/// publishes none.
pub async fn asked(client: &dyn Client) -> Result<Option<Settings>, Unanswered> {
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

/// [`asked`], a few times over some seconds.
pub async fn published(client: &dyn Client) -> Result<Option<Settings>, Unanswered> {
    for attempt in 1..=READ_ATTEMPTS {
        if let Ok(told) = asked(client).await {
            return Ok(told);
        }
        if attempt < READ_ATTEMPTS {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
    Err(Unanswered)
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
        assert_eq!(
            objects[1].1["rules"][0]["resourceNames"],
            json!(["kubelet-config"])
        );
        assert_eq!(objects[2].1["subjects"][0]["name"], "system:nodes");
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
        let container = &pod["containers"][0];
        assert_eq!(container["image"], "registry.example/coredns:v9");
        assert_eq!(container["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(
            container["securityContext"]["capabilities"]["drop"],
            json!(["ALL"])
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
