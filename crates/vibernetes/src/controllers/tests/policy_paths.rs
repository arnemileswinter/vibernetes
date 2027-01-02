//! What makes the control loops go down the paths that plain workloads do not: volumes,
//! nodes in trouble, devices and custom resources, and the parts of the server that write
//! to the API without being a control loop.

use v8s_apiserver::authz::{Attributes, Authorizer};
use v8s_apiserver::crd::CustomResources;
use v8s_controllers::framework::Clock;
use v8s_controllers::kubernetes_service::{
    ControlPorts, KubernetesService, KubernetesServiceConfig,
};

use super::*;
use crate::{cluster_dns, token};

const NAMESPACE: &str = "paths";
const NODE: &str = "well";
const OWN_NODE: &str = "own";
const CSI_DRIVER: &str = "csi.example.com";
const DEVICE_DRIVER: &str = "dra.example.com";

/// An object of a `v1` API; the empty namespace stands for none.
fn v1(group: &str, resource: &str, namespace: &str, name: &str) -> ResourceRef {
    let gvr = GroupVersionResource::new(group, "v1", resource);
    if namespace.is_empty() {
        ResourceRef::cluster(gvr, name)
    } else {
        ResourceRef::namespaced(gvr, namespace, name)
    }
}

fn condition<'a>(object: &'a Value, type_: &str) -> &'a str {
    let conditions = object["status"]["conditions"].as_array();
    conditions
        .into_iter()
        .flatten()
        .find(|condition| condition["type"] == type_)
        .and_then(|condition| condition["status"].as_str())
        .unwrap_or_default()
}

fn finalized(object: &Value) -> bool {
    let finalizers = object["metadata"]["finalizers"].as_array();
    finalizers.is_some_and(|finalizers| !finalizers.is_empty())
}

/// Whether the object is on its way out or gone.
fn leaving(object: &Value) -> bool {
    object.is_null() || object["metadata"]["deletionTimestamp"].is_string()
}

pub(super) struct Paths<'a> {
    pub(super) registry: &'a Registry,
    pub(super) admin: &'a InProcess,
    pub(super) refusals: &'a Refusals,
}

impl Paths<'_> {
    /// The object as stored, or null while there is none.
    async fn read(&self, target: &ResourceRef) -> Value {
        match self.admin.get(target).await {
            Ok(object) => serde_json::from_slice(&object.bytes).unwrap(),
            Err(status) if status.is_not_found() => Value::Null,
            Err(status) => panic!("read {}: {status}", target.name),
        }
    }

    async fn until(&self, what: &str, target: &ResourceRef, done: impl Fn(&Value) -> bool) {
        eventually(what, self.refusals, || async {
            done(&self.read(target).await)
        })
        .await;
    }

    async fn names(&self, scope: &ResourceScope) -> Vec<String> {
        let listed = self.admin.list(scope, &ListOptions::default()).await;
        let listed = listed.unwrap().items;
        listed.iter().map(|o| o.meta.name.to_string()).collect()
    }

    async fn make(&self, group: &str, resource: &str, body: &Value) {
        made(self.admin, group, "v1", resource, body).await;
    }

    async fn patch(&self, target: &ResourceRef, patch: &Value) {
        let patch = Patch::merge(patch.to_string());
        self.admin
            .patch(target, patch, &WriteOptions::default())
            .await
            .unwrap();
    }

    async fn delete_now(&self, target: &ResourceRef) {
        let now = DeleteOptions {
            grace_period_seconds: Some(0),
            ..DeleteOptions::default()
        };
        self.admin.delete(target, &now).await.unwrap();
    }

    /// Walks all of them.
    pub(super) async fn walk(&self) {
        self.make("", "namespaces", &json!({"metadata": {"name": NAMESPACE}}))
            .await;
        let heartbeat = self.nodes().await;
        self.single_syncs().await;
        self.metrics_of_a_namespace().await;
        self.volumes().await;
        self.devices().await;
        self.custom_scale().await;
        heartbeat.abort();
        self.parts_outside_the_loops().await;
        self.own_node().await;
        self.own_node_network().await;
    }

    /// One node that is well and stays so, and one that is not and loses its pod.
    async fn nodes(&self) -> tokio::task::JoinHandle<()> {
        let node = |name: &str, ready: &str| {
            json!({
                "metadata": {
                    "name": name,
                    "annotations": {
                        "volumes.kubernetes.io/controller-managed-attach-detach": "true",
                    },
                },
                "status": {
                    "capacity": {"cpu": "4", "memory": "8Gi", "pods": "110"},
                    "conditions": [{"type": "Ready", "status": ready}],
                },
            })
        };
        self.make("", "nodes", &node(NODE, "True")).await;
        self.make("", "nodes", &node("ill", "False")).await;
        self.make(
            "coordination.k8s.io",
            "leases",
            &json!({
                "metadata": {"name": NODE, "namespace": "kube-node-lease"},
                "spec": {"holderIdentity": NODE, "leaseDurationSeconds": 40},
            }),
        )
        .await;
        let admin = InProcess::new(self.registry.clone(), "system:test");
        let heartbeat = tokio::spawn(async move {
            let lease = v1("coordination.k8s.io", "leases", "kube-node-lease", NODE);
            loop {
                let now = format!("{:.6}", SystemClock.now());
                let patch = json!({"spec": {"renewTime": now}});
                let patch = Patch::merge(patch.to_string());
                let renewed = admin.patch(&lease, patch, &WriteOptions::default()).await;
                assert!(renewed.is_ok(), "renew the lease: {renewed:?}");
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });

        let mut pod = template();
        pod["metadata"] = json!({"name": "evicted", "namespace": NAMESPACE});
        pod["spec"]["nodeName"] = "ill".into();
        self.make("", "pods", &pod).await;
        let ill = v1("", "nodes", "", "ill");
        self.until("the eviction taint of a node", &ill, |node| {
            let taints = node["spec"]["taints"].as_array();
            taints.into_iter().flatten().any(|taint| {
                taint["key"] == "node.kubernetes.io/not-ready" && taint["effect"] == "NoExecute"
            })
        })
        .await;
        let evicted = v1("", "pods", NAMESPACE, "evicted");
        self.until("the eviction of a pod", &evicted, leaving).await;
        self.until("the TTL annotation of a node", &ill, |node| {
            node["metadata"]["annotations"]["node.alpha.kubernetes.io/ttl"].is_string()
        })
        .await;
        heartbeat
    }

    /// What the controllers do that no workload brings to act.
    async fn single_syncs(&self) {
        let policies = "admissionregistration.k8s.io";
        self.make(
            policies,
            "validatingadmissionpolicies",
            &json!({
                "metadata": {"name": "checked"},
                "spec": {
                    "matchConstraints": {"resourceRules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["configmaps"],
                    }]},
                    "validations": [{"expression": "object.metadata.name != 'refused'"}],
                },
            }),
        )
        .await;
        let policy = v1(policies, "validatingadmissionpolicies", "", "checked");
        self.until("the type check of a policy", &policy, |policy| {
            policy["status"]["observedGeneration"] == 1
        })
        .await;

        self.make(
            "",
            "secrets",
            &json!({
                "metadata": {
                    "name": "bootstrap-token-expire",
                    "namespace": ACCOUNT_NAMESPACE,
                },
                "type": "bootstrap.kubernetes.io/token",
                "stringData": {
                    "token-id": "expire",
                    "token-secret": "0123456789abcdef",
                    "expiration": "2020-01-01T00:00:00Z",
                },
            }),
        )
        .await;
        let token = v1("", "secrets", ACCOUNT_NAMESPACE, "bootstrap-token-expire");
        self.until("the end of an expired token", &token, Value::is_null)
            .await;

        self.make(
            "",
            "secrets",
            &json!({
                "metadata": {
                    "name": "orphaned",
                    "namespace": NAMESPACE,
                    "annotations": {"kubernetes.io/service-account.name": "nobody"},
                },
                "type": "kubernetes.io/service-account-token",
            }),
        )
        .await;
        let orphaned = v1("", "secrets", NAMESPACE, "orphaned");
        self.until(
            "the end of a token of no account",
            &orphaned,
            Value::is_null,
        )
        .await;

        let key = v8s_crypto::key::PrivateKey::generate(v8s_crypto::alg::KeyType::DEFAULT).unwrap();
        let request = ("walk", NODE_CLIENT);
        let issued = certified(self.registry, bootstrapper(), request, "walks", &key).await;
        assert!(issued.is_ok(), "{issued:?}");

        for (name, spec) in [
            ("bare", json!({"ports": [{"port": 80}]})),
            (
                "selecting",
                json!({"ports": [{"port": 80}], "selector": {"app": "loops"}}),
            ),
        ] {
            let service = json!({
                "metadata": {"name": name, "namespace": NAMESPACE},
                "spec": spec,
            });
            self.make("", "services", &service).await;
        }
        self.make(
            "",
            "endpoints",
            &json!({
                "metadata": {"name": "bare", "namespace": NAMESPACE},
                "subsets": [{"addresses": [{"ip": "192.0.2.7"}], "ports": [{"port": 80}]}],
            }),
        )
        .await;
        let slices = GroupVersionResource::new("discovery.k8s.io", "v1", "endpointslices");
        let slices = ResourceScope::namespaced(slices, NAMESPACE);
        eventually("the mirror of Endpoints", self.refusals, || async {
            let names = self.names(&slices).await;
            names.iter().any(|name| name.starts_with("bare-"))
        })
        .await;
        let endpoints = v1("", "endpoints", NAMESPACE, "selecting");
        self.until("the Endpoints of a Service", &endpoints, |endpoints| {
            !endpoints.is_null()
        })
        .await;

        self.make(
            "",
            "replicationcontrollers",
            &json!({
                "metadata": {"name": "replicated", "namespace": NAMESPACE},
                "spec": {"replicas": 1, "selector": {"app": "loops"}, "template": template()},
            }),
        )
        .await;
        let replicated = v1("", "replicationcontrollers", NAMESPACE, "replicated");
        self.until("the pod of a ReplicationController", &replicated, |found| {
            found["status"]["replicas"] == 1
        })
        .await;

        self.make(
            "",
            "configmaps",
            &json!({"metadata": {
                "name": "dependent",
                "namespace": NAMESPACE,
                "ownerReferences": [{
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "name": "gone",
                    "uid": "9d1c0f52-0000-4000-8000-000000000001",
                }],
            }}),
        )
        .await;
        let dependent = v1("", "configmaps", NAMESPACE, "dependent");
        self.until("the end of an ownerless object", &dependent, Value::is_null)
            .await;

        let rbac = "rbac.authorization.k8s.io";
        let rule =
            json!({"apiGroups": ["loops.example.com"], "resources": ["fleets"], "verbs": ["get"]});
        self.make(
            rbac,
            "clusterroles",
            &json!({
                "metadata": {
                    "name": "fleet-viewer",
                    "labels": {"rbac.authorization.k8s.io/aggregate-to-view": "true"},
                },
                "rules": [rule],
            }),
        )
        .await;
        let view = v1(rbac, "clusterroles", "", "view");
        self.until("the aggregation of a role", &view, |view| {
            let rules = view["rules"].as_array();
            rules.is_some_and(|rules| rules.contains(&rule))
        })
        .await;

        let migrations = "storagemigration.k8s.io";
        self.make(
            migrations,
            "storageversionmigrations",
            &json!({
                "metadata": {"name": "classes"},
                "spec": {"resource": {
                    "group": "scheduling.k8s.io",
                    "resource": "priorityclasses",
                }},
            }),
        )
        .await;
        let migration = v1(migrations, "storageversionmigrations", "", "classes");
        self.until("a storage migration", &migration, |migration| {
            condition(migration, "Succeeded") == "True"
        })
        .await;
    }

    /// An administrator of one namespace reads the metrics of its pods and no others.
    async fn metrics_of_a_namespace(&self) {
        const TENANT: &str = "tenant";
        let rbac = "rbac.authorization.k8s.io";
        self.make(
            rbac,
            "rolebindings",
            &json!({
                "metadata": {"name": TENANT, "namespace": NAMESPACE},
                "roleRef": {"apiGroup": rbac, "kind": "ClusterRole", "name": "admin"},
                "subjects": [{
                    "kind": "ServiceAccount",
                    "name": TENANT,
                    "namespace": ACCOUNT_NAMESPACE,
                }],
            }),
        )
        .await;
        let metrics = |resource, namespace, name| {
            let mut target = v1("metrics.k8s.io", resource, namespace, name);
            target.gvr.version = "v1beta1".into();
            target
        };
        let own = metrics("pods", NAMESPACE, "");
        eventually("the metrics of an own pod", self.refusals, || async {
            may(self.registry, TENANT, "get", &own)
        })
        .await;
        for verb in ["get", "list", "watch"] {
            assert!(may(self.registry, TENANT, verb, &own), "{verb}");
            for other in [
                metrics("pods", "default", ""),
                metrics("pods", "", ""),
                metrics("nodes", "", NODE),
            ] {
                assert!(
                    !may(self.registry, TENANT, verb, &other),
                    "{verb} {other:?}"
                );
            }
        }
        for verb in ["create", "update", "patch", "delete"] {
            assert!(!may(self.registry, TENANT, verb, &own), "{verb}");
        }
    }

    /// Every service account the default policy has a role for made a request on this walk or
    /// is asked about by [`slow_paths`]: a controller that acts as anybody else is found here.
    pub(super) async fn assert_every_account_was_put_to_the_test(&self) {
        // The policy names them, and none of them runs here.
        const ABSENT: [&str; 5] = [
            "kube-apiserver-serving-clustertrustbundle-publisher",
            "kube-dns",
            "route-controller",
            "selinux-warning-controller",
            "service-controller",
        ];
        let bindings =
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterrolebindings");
        let scope = ResourceScope::all(bindings);
        let listed = self.admin.list(&scope, &ListOptions::default()).await;
        let slow = slow_paths();
        let mut accounts = 0;
        let mut idle = BTreeSet::new();
        for binding in &listed.unwrap().items {
            let binding: Value = serde_json::from_slice(&binding.bytes).unwrap();
            for subject in binding["subjects"].as_array().into_iter().flatten() {
                if subject["kind"] != "ServiceAccount" || subject["namespace"] != ACCOUNT_NAMESPACE
                {
                    continue;
                }
                let account = subject["name"].as_str().unwrap();
                accounts += 1;
                let identity = format!("system:serviceaccount:{ACCOUNT_NAMESPACE}:{account}");
                if !self.refusals.has_asked(&identity)
                    && !slow.iter().any(|(name, ..)| *name == account)
                    && !ABSENT.contains(&account)
                    && account != "coredns"
                {
                    idle.insert(account.to_owned());
                }
            }
        }
        assert!(accounts > 30, "{accounts} accounts have a role");
        assert_eq!(idle, BTreeSet::new(), "accounts no controller acted as");
    }

    /// A claim from its volume to its end, and one that is provisioned for a pod.
    async fn volumes(&self) {
        let size = json!({"storage": "1Gi"});
        self.make(
            "storage.k8s.io",
            "storageclasses",
            &json!({"metadata": {"name": "external"}, "provisioner": CSI_DRIVER}),
        )
        .await;
        self.make(
            "storage.k8s.io",
            "volumeattributesclasses",
            &json!({
                "metadata": {"name": "gold"},
                "driverName": CSI_DRIVER,
                "parameters": {"tier": "gold"},
            }),
        )
        .await;
        self.make(
            "",
            "persistentvolumes",
            &json!({
                "metadata": {"name": "disk"},
                "spec": {
                    "capacity": size,
                    "accessModes": ["ReadWriteOnce"],
                    "persistentVolumeReclaimPolicy": "Retain",
                    "storageClassName": "manual",
                    "csi": {"driver": CSI_DRIVER, "volumeHandle": "disk-1"},
                },
            }),
        )
        .await;
        self.make(
            "",
            "persistentvolumeclaims",
            &json!({
                "metadata": {"name": "disk", "namespace": NAMESPACE},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "manual",
                    "resources": {"requests": size},
                },
            }),
        )
        .await;
        let class = v1("storage.k8s.io", "volumeattributesclasses", "", "gold");
        let volume = v1("", "persistentvolumes", "", "disk");
        let claim = v1("", "persistentvolumeclaims", NAMESPACE, "disk");
        self.until("the protection of a class", &class, finalized)
            .await;
        self.until("the protection of a volume", &volume, finalized)
            .await;
        self.until("an unused claim with its volume", &claim, |claim| {
            claim["status"]["phase"] == "Bound"
                && condition(claim, "Unused") == "True"
                && finalized(claim)
        })
        .await;

        let mut reader = template();
        reader["metadata"] = json!({"name": "reader", "namespace": NAMESPACE});
        reader["spec"]["nodeName"] = NODE.into();
        reader["spec"]["volumes"] = json!([
            {"name": "disk", "persistentVolumeClaim": {"claimName": "disk"}},
        ]);
        self.make("", "pods", &reader).await;
        self.until("the use of a claim", &claim, |claim| {
            condition(claim, "Unused") == "False"
        })
        .await;
        let attachments = ResourceScope::all(GroupVersionResource::new(
            "storage.k8s.io",
            "v1",
            "volumeattachments",
        ));
        eventually("the attachment of a volume", self.refusals, || async {
            self.names(&attachments).await.len() == 1
        })
        .await;
        for name in self.names(&attachments).await {
            let attachment = attachments.object(name.as_str()).subresource("status");
            let attached = json!({"status": {"attached": true}});
            self.patch(&attachment, &attached).await;
        }
        let node = v1("", "nodes", "", NODE);
        self.until("the attached volumes of a node", &node, |node| {
            let attached = node["status"]["volumesAttached"].as_array();
            attached.is_some_and(|attached| attached.len() == 1)
        })
        .await;
        self.delete_now(&v1("", "pods", NAMESPACE, "reader")).await;
        eventually("the detachment of a volume", self.refusals, || async {
            self.names(&attachments).await.is_empty()
        })
        .await;
        self.delete_now(&claim).await;
        self.until("the end of a claim", &claim, Value::is_null)
            .await;
        self.until("the release of a volume", &volume, |volume| {
            volume["status"]["phase"] == "Released"
        })
        .await;

        let mut scratch = template();
        scratch["metadata"] = json!({"name": "scratch", "namespace": NAMESPACE});
        scratch["spec"]["volumes"] = json!([{
            "name": "data",
            "ephemeral": {"volumeClaimTemplate": {"spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": "external",
                "resources": {"requests": size},
            }}},
        }]);
        self.make("", "pods", &scratch).await;
        let claim = v1("", "persistentvolumeclaims", NAMESPACE, "scratch-data");
        self.until("the provisioning of a pod's own claim", &claim, |claim| {
            let annotations = &claim["metadata"]["annotations"];
            annotations["volume.kubernetes.io/storage-provisioner"] == CSI_DRIVER
        })
        .await;
    }

    /// A claim for a device from the pod's template to the end of the pod, which a taint of
    /// the device evicts.
    async fn devices(&self) {
        let group = "resource.k8s.io";
        self.make(
            group,
            "deviceclasses",
            &json!({"metadata": {"name": "gpu"}, "spec": {}}),
        )
        .await;
        self.make(
            group,
            "resourceslices",
            &json!({
                "metadata": {"name": "well-gpus"},
                "spec": {
                    "driver": DEVICE_DRIVER,
                    "nodeName": NODE,
                    "pool": {"name": NODE, "generation": 1, "resourceSliceCount": 1},
                    "devices": [{"name": "gpu-0"}],
                },
            }),
        )
        .await;
        self.make(
            group,
            "resourceclaimtemplates",
            &json!({
                "metadata": {"name": "gpu", "namespace": NAMESPACE},
                "spec": {"spec": {"devices": {"requests": [
                    {"name": "gpu", "exactly": {"deviceClassName": "gpu"}},
                ]}}},
            }),
        )
        .await;
        let mut pod = template();
        pod["metadata"] = json!({"name": "computes", "namespace": NAMESPACE});
        pod["spec"]["resourceClaims"] =
            json!([{"name": "gpu", "resourceClaimTemplateName": "gpu"}]);
        pod["spec"]["containers"][0]["resources"]["claims"] = json!([{"name": "gpu"}]);
        self.make("", "pods", &pod).await;
        let pod = v1("", "pods", NAMESPACE, "computes");
        self.until("the device of a pod", &pod, |pod| {
            pod["spec"]["nodeName"] == NODE
        })
        .await;

        self.make(
            group,
            "devicetaintrules",
            &json!({
                "metadata": {"name": "broken"},
                "spec": {
                    "deviceSelector": {"driver": DEVICE_DRIVER},
                    "taint": {"key": "dra.example.com/broken", "effect": "NoExecute"},
                },
            }),
        )
        .await;
        self.until("the eviction from a device", &pod, leaving)
            .await;
        let rule = v1(group, "devicetaintrules", "", "broken");
        self.until("the status of a device taint", &rule, |rule| {
            rule["status"]["conditions"].is_array()
        })
        .await;
        if !self.read(&pod).await.is_null() {
            self.delete_now(&pod).await;
        }
        let claims = GroupVersionResource::new(group, "v1", "resourceclaims");
        let claims = ResourceScope::namespaced(claims, NAMESPACE);
        eventually("the end of a device claim", self.refusals, || async {
            self.names(&claims).await.is_empty()
        })
        .await;
    }

    /// A disruption budget over the pods of a custom resource with a scale.
    async fn custom_scale(&self) {
        let group = "loops.example.com";
        let custom = CustomResources::new(self.registry.clone());
        let serving = tokio::spawn(async move { custom.run().await });
        let count = json!({
            "type": "object",
            "properties": {"replicas": {"type": "integer"}},
        });
        self.make(
            "apiextensions.k8s.io",
            "customresourcedefinitions",
            &json!({
                "metadata": {"name": "fleets.loops.example.com"},
                "spec": {
                    "group": group,
                    "scope": "Namespaced",
                    "names": {"plural": "fleets", "kind": "Fleet"},
                    "versions": [{
                        "name": "v1",
                        "served": true,
                        "storage": true,
                        "subresources": {"status": {}, "scale": {
                            "specReplicasPath": ".spec.replicas",
                            "statusReplicasPath": ".status.replicas",
                        }},
                        "schema": {"openAPIV3Schema": {
                            "type": "object",
                            "properties": {"spec": count, "status": count},
                        }},
                    }],
                },
            }),
        )
        .await;
        let fleets = GroupVersionResource::new(group, "v1", "fleets");
        eventually("serving a custom resource", self.refusals, || async {
            self.registry.catalog().get(&fleets).is_some()
        })
        .await;
        self.make(
            group,
            "fleets",
            &json!({
                "apiVersion": "loops.example.com/v1",
                "kind": "Fleet",
                "metadata": {"name": "fleet", "namespace": NAMESPACE},
                "spec": {"replicas": 4},
            }),
        )
        .await;
        let fleet = self.read(&v1(group, "fleets", NAMESPACE, "fleet")).await;
        let mut ship = template();
        ship["metadata"] = json!({
            "name": "ship",
            "namespace": NAMESPACE,
            "labels": {"app": "ship"},
            "ownerReferences": [{
                "apiVersion": "loops.example.com/v1",
                "kind": "Fleet",
                "name": "fleet",
                "uid": fleet["metadata"]["uid"],
                "controller": true,
            }],
        });
        self.make("", "pods", &ship).await;
        self.make(
            "policy",
            "poddisruptionbudgets",
            &json!({
                "metadata": {"name": "ships", "namespace": NAMESPACE},
                "spec": {"maxUnavailable": 1, "selector": {"matchLabels": {"app": "ship"}}},
            }),
        )
        .await;
        let budget = v1("policy", "poddisruptionbudgets", NAMESPACE, "ships");
        self.until("the scale of a custom resource", &budget, |budget| {
            budget["status"]["expectedPods"] == 4
        })
        .await;
        serving.abort();
    }

    /// The parts of a server that write to the API under a name of their own, once as at
    /// its first start and once as at a later one.
    async fn parts_outside_the_loops(&self) {
        self.registry.bootstrap_cluster_dns(true).await.unwrap();
        let addons = InProcess::user(self.registry.clone(), "vibernetes:addons");
        let dns = cluster_dns::Settings {
            address: Some("10.43.0.10".parse().unwrap()),
            domain: "cluster.local".to_owned(),
        };
        let tokens = InProcess::user(self.registry.clone(), "vibernetes:join-token");
        let token = v8s_client::JoinToken::parse("abcdef.0123456789abcdef").unwrap();
        let address = "192.0.2.1".parse().unwrap();
        let service = KubernetesService::new(
            Arc::new(InProcess::user(self.registry.clone(), "system:apiserver")),
            KubernetesServiceConfig {
                advertise_address: address,
                secure_port: 6443,
                service_cidr: "10.43.0.0/16".parse().unwrap(),
                service_port: SERVICE_PORT,
                control: Some(ControlPorts {
                    port: 6444,
                    addresses: vec![address],
                }),
            },
        );
        for first in [true, false] {
            let addon = cluster_dns::Addon {
                image: "registry.example/coredns:1",
                replicas: std::num::NonZeroU32::new(2),
            };
            cluster_dns::deploy(&addons, &dns, Some(addon))
                .await
                .unwrap();
            let ttl = token::DEFAULT_TTL;
            let valid = token::provision_once(&tokens, &token, ttl, "for the test").await;
            assert_eq!(valid.unwrap(), first);
            service.reconcile().await.unwrap();
        }
        let endpoints = v1("", "endpoints", "default", "kubernetes");
        let named = |endpoints: &Value| {
            endpoints["subsets"][0]["addresses"][0]["ip"] == address.to_string()
        };
        assert!(named(&self.read(&endpoints).await));
        service.leave().await;
        assert!(!named(&self.read(&endpoints).await));
    }

    /// The agent of a server that is a node itself: what it asks for its node and for a
    /// pod on it, and what it is refused.
    async fn own_node(&self) {
        let agent = InProcess::node(self.registry.clone(), OWN_NODE);
        let node = json!({
            "metadata": {"name": OWN_NODE},
            "status": {"conditions": [{"type": "Ready", "status": "True"}]},
        });
        made(&agent, "", "v1", "nodes", &node).await;
        let lease = json!({
            "metadata": {"name": OWN_NODE, "namespace": "kube-node-lease"},
            "spec": {"holderIdentity": OWN_NODE, "leaseDurationSeconds": 40},
        });
        made(&agent, "coordination.k8s.io", "v1", "leases", &lease).await;

        let mut pod = template();
        pod["metadata"] = json!({"name": "mine", "namespace": NAMESPACE});
        pod["spec"]["nodeName"] = OWN_NODE.into();
        pod["spec"]["serviceAccountName"] = "mine".into();
        pod["spec"]["resourceClaims"] = json!([{"name": "device", "resourceClaimName": "mine"}]);
        pod["spec"]["volumes"] = json!([
            {"name": "secret", "secret": {"secretName": "mine"}},
            {"name": "config", "configMap": {"name": "mine"}},
            {"name": "claim", "persistentVolumeClaim": {"claimName": "mine"}},
        ]);
        self.make("", "pods", &pod).await;
        self.make(
            "",
            "persistentvolumes",
            &json!({
                "metadata": {"name": "mine"},
                "spec": {
                    "capacity": {"storage": "1Gi"},
                    "accessModes": ["ReadWriteOnce"],
                    "storageClassName": "manual",
                    "claimRef": {"namespace": NAMESPACE, "name": "mine"},
                    "csi": {"driver": CSI_DRIVER, "volumeHandle": "disk-2"},
                },
            }),
        )
        .await;

        let node = v1("", "nodes", "", OWN_NODE);
        let lease = v1("coordination.k8s.io", "leases", "kube-node-lease", OWN_NODE);
        let csi_node = v1("storage.k8s.io", "csinodes", "", OWN_NODE);
        let pod = v1("", "pods", NAMESPACE, "mine");
        let pods = v1("", "pods", "", "");
        let slices = v1("resource.k8s.io", "resourceslices", "", "");
        let bundles = v1("certificates.k8s.io", "clustertrustbundles", "", "");
        let requests = v1(
            "certificates.k8s.io",
            "certificatesigningrequests",
            "",
            "own",
        );
        let mine = |resource| v1("", resource, NAMESPACE, "mine");
        let on = |node: &str| format!("spec.nodeName={node}");
        let (own, others) = (on(OWN_NODE), on(NODE));
        let (own, others) = (own.as_str(), others.as_str());
        for (verb, target, selector) in [
            ("get", node.clone(), ""),
            ("update", node.clone(), ""),
            ("patch", node.clone(), ""),
            ("update", node.clone().subresource("status"), ""),
            ("get", lease.clone(), ""),
            ("update", lease, ""),
            ("get", csi_node.clone(), ""),
            ("create", v1("storage.k8s.io", "csinodes", "", ""), ""),
            ("update", csi_node.clone(), ""),
            ("delete", csi_node, ""),
            ("list", pods.clone(), own),
            ("watch", pods.clone(), own),
            ("get", pod.clone(), ""),
            ("create", v1("", "pods", NAMESPACE, ""), ""),
            ("update", pod.clone().subresource("status"), ""),
            ("delete", pod, ""),
            ("get", mine("secrets"), ""),
            ("get", mine("configmaps"), ""),
            ("get", mine("serviceaccounts"), ""),
            ("create", mine("serviceaccounts").subresource("token"), ""),
            ("get", mine("persistentvolumeclaims"), ""),
            (
                "patch",
                mine("persistentvolumeclaims").subresource("status"),
                "",
            ),
            ("get", v1("", "persistentvolumes", "", "mine"), ""),
            (
                "get",
                v1("resource.k8s.io", "resourceclaims", NAMESPACE, "mine"),
                "",
            ),
            ("deletecollection", slices.clone(), own),
            (
                "create",
                v1(
                    "certificates.k8s.io",
                    "podcertificaterequests",
                    NAMESPACE,
                    "",
                ),
                "",
            ),
            ("list", bundles.clone(), ""),
            ("watch", bundles, ""),
            ("get", v1("node.k8s.io", "runtimeclasses", "", "any"), ""),
            ("get", v1("storage.k8s.io", "csidrivers", "", "any"), ""),
            ("get", v1("", "services", "default", "kubernetes"), ""),
            ("list", v1("", "services", NAMESPACE, ""), ""),
            ("create", v1("", "events", NAMESPACE, ""), ""),
            ("patch", v1("", "events", NAMESPACE, "any"), ""),
            (
                "create",
                v1("authorization.k8s.io", "subjectaccessreviews", "", ""),
                "",
            ),
            (
                "create",
                v1("authentication.k8s.io", "tokenreviews", "", ""),
                "",
            ),
            ("create", requests.clone(), ""),
            ("get", requests.clone(), ""),
            ("watch", requests, ""),
            (
                "get",
                v1("", "configmaps", ACCOUNT_NAMESPACE, "kubelet-config"),
                "",
            ),
        ] {
            assert!(
                asks(&agent, verb, &target, selector).await,
                "{verb} {target:?}"
            );
        }

        for (verb, target, selector) in [
            ("get", v1("", "nodes", "", NODE), ""),
            ("list", v1("", "nodes", "", ""), ""),
            ("delete", node, ""),
            (
                "update",
                v1("coordination.k8s.io", "leases", "kube-node-lease", NODE),
                "",
            ),
            ("delete", v1("storage.k8s.io", "csinodes", "", NODE), ""),
            ("list", pods.clone(), ""),
            ("list", pods, others),
            ("get", v1("", "pods", NAMESPACE, "scratch"), ""),
            ("get", v1("", "secrets", NAMESPACE, "other"), ""),
            ("list", v1("", "secrets", NAMESPACE, ""), ""),
            (
                "get",
                v1("", "secrets", ACCOUNT_NAMESPACE, "vibernetes-mesh"),
                "",
            ),
            (
                "create",
                v1("", "serviceaccounts", ACCOUNT_NAMESPACE, "node-controller")
                    .subresource("token"),
                "",
            ),
            ("deletecollection", slices, others),
        ] {
            assert!(
                !asks(&agent, verb, &target, selector).await,
                "{verb} {target:?}"
            );
        }
    }

    /// The service proxy and the pod network of such a server.
    async fn own_node_network(&self) {
        let network = InProcess::node_network(self.registry.clone(), OWN_NODE);
        let everywhere = |group, resource| v1(group, resource, "", "");
        for target in [
            everywhere("", "nodes"),
            everywhere("", "pods"),
            everywhere("", "namespaces"),
            everywhere("", "services"),
            everywhere("discovery.k8s.io", "endpointslices"),
            v1("discovery.k8s.io", "endpointslices", "default", ""),
            everywhere("networking.k8s.io", "networkpolicies"),
            everywhere("networking.k8s.io", "servicecidrs"),
        ] {
            for verb in ["list", "watch"] {
                assert!(asks(&network, verb, &target, "").await, "{verb} {target:?}");
            }
            assert!(
                !asks(&network, "create", &target, "").await,
                "create {target:?}"
            );
        }
        let system = |resource, name| v1("", resource, ACCOUNT_NAMESPACE, name);
        for (verb, target) in [
            ("get", system("secrets", "vibernetes-mesh")),
            ("get", system("configmaps", "vibernetes-control-ports")),
            ("create", v1("events.k8s.io", "events", NAMESPACE, "")),
        ] {
            assert!(asks(&network, verb, &target, "").await, "{verb} {target:?}");
        }
        for (verb, target) in [
            ("list", system("secrets", "")),
            ("get", system("secrets", "other")),
            ("update", system("secrets", "vibernetes-mesh")),
            ("get", system("configmaps", "kubelet-config")),
            ("update", system("configmaps", "vibernetes-control-ports")),
            ("get", v1("", "secrets", NAMESPACE, "mine")),
            ("patch", v1("", "nodes", "", OWN_NODE)),
            (
                "update",
                v1("", "pods", NAMESPACE, "mine").subresource("status"),
            ),
            (
                "create",
                v1("", "serviceaccounts", NAMESPACE, "mine").subresource("token"),
            ),
        ] {
            assert!(
                !asks(&network, verb, &target, "").await,
                "{verb} {target:?}"
            );
        }
    }
}

/// Makes a request that changes nothing and says whether the policy let it through,
/// whatever became of it after that.
async fn asks(client: &InProcess, verb: &str, target: &ResourceRef, selector: &str) -> bool {
    let scope = ResourceScope {
        gvr: target.gvr.clone(),
        namespace: target.namespace.clone(),
    };
    let field_selector = (!selector.is_empty()).then(|| selector.to_owned());
    let selection = ListOptions {
        field_selector: field_selector.clone(),
        ..ListOptions::default()
    };
    let nothing = Bytes::from_static(b"{}");
    let dry = WriteOptions {
        dry_run: true,
        ..WriteOptions::default()
    };
    let dry_delete = DeleteOptions {
        dry_run: true,
        ..DeleteOptions::default()
    };
    let asked = match verb {
        "get" => client.get(target).await.map(drop),
        "list" => client.list(&scope, &selection).await.map(drop),
        "watch" => {
            let options = WatchOptions {
                field_selector,
                ..WatchOptions::default()
            };
            client.watch(&scope, &options).await.map(drop)
        }
        "create" if target.subresource.is_some() => client
            .create_subresource(target, nothing, &dry)
            .await
            .map(drop),
        "create" => client.create(&scope, nothing, &dry).await.map(drop),
        "update" => client.update(target, nothing, &dry).await.map(drop),
        "patch" => {
            let patch = Patch::merge("{}");
            client.patch(target, patch, &dry).await.map(drop)
        }
        "delete" => client.delete(target, &dry_delete).await.map(drop),
        "deletecollection" => {
            client
                .delete_collection(&scope, &selection, &dry_delete)
                .await
        }
        _ => panic!("no request for {verb}"),
    };
    !asked.is_err_and(|status| status.is_forbidden() && status.message.contains(" cannot "))
}

/// Whether the default policy allows a controller `verb` on `target`.
fn may(registry: &Registry, account: &str, verb: &str, target: &ResourceRef) -> bool {
    let user = v8s_apiserver::registry::UserInfo {
        name: format!("system:serviceaccount:{ACCOUNT_NAMESPACE}:{account}"),
        groups: vec!["system:authenticated".to_owned()],
        ..Default::default()
    };
    let attributes = Attributes {
        user: &user,
        verb,
        is_resource_request: true,
        path: "",
        namespace: target.namespace.as_deref().unwrap_or_default(),
        api_group: &target.gvr.group,
        api_version: &target.gvr.version,
        resource: &target.gvr.resource,
        subresource: target.subresource.as_deref().unwrap_or_default(),
        name: &target.name,
        field_selector: "",
        label_selector: "",
    };
    registry.authorizer().authorize(&attributes).is_allowed()
}

/// What the loops do only after a minute or more, or for a volume that a driver has grown.
fn slow_paths() -> Vec<(&'static str, &'static str, ResourceRef)> {
    let system = ACCOUNT_NAMESPACE;
    let pod = v1("", "pods", NAMESPACE, "pod");
    let job = v1("batch", "jobs", NAMESPACE, "job");
    let node = v1("", "nodes", "", NODE);
    let lease = v1("coordination.k8s.io", "leases", "kube-node-lease", NODE);
    let signing = |resource| v1("certificates.k8s.io", resource, "", "request");
    let periodic = v1("batch", "cronjobs", NAMESPACE, "job");
    let scaled = v1("apps", "deployments", NAMESPACE, "scaled").subresource("scale");
    let scaler = v1(
        "autoscaling",
        "horizontalpodautoscalers",
        NAMESPACE,
        "scaler",
    );
    let volume = v1("", "persistentvolumes", "", "volume");
    vec![
        ("cronjob-controller", "get", periodic.clone()),
        (
            "cronjob-controller",
            "update",
            periodic.subresource("status"),
        ),
        ("cronjob-controller", "get", job.clone()),
        ("cronjob-controller", "create", job.clone()),
        ("cronjob-controller", "delete", job.clone()),
        ("horizontal-pod-autoscaler", "get", scaled.clone()),
        ("horizontal-pod-autoscaler", "update", scaled),
        (
            "horizontal-pod-autoscaler",
            "update",
            scaler.subresource("status"),
        ),
        ("expand-controller", "get", volume),
        ("node-controller", "get", lease),
        ("node-controller", "update", node.subresource("status")),
        ("pod-garbage-collector", "get", pod.clone()),
        ("pod-garbage-collector", "delete", pod.clone()),
        ("pod-garbage-collector", "update", pod.subresource("status")),
        ("ttl-after-finished-controller", "get", job.clone()),
        ("ttl-after-finished-controller", "delete", job),
        (
            "token-cleaner",
            "delete",
            v1("", "secrets", system, "token"),
        ),
        (
            "certificate-controller",
            "delete",
            signing("certificatesigningrequests"),
        ),
        (
            "podcertificaterequestcleaner",
            "delete",
            signing("podcertificaterequests"),
        ),
    ]
}

pub(super) fn assert_the_slow_paths_are_allowed(registry: &Registry) {
    for (account, verb, target) in slow_paths() {
        assert!(
            may(registry, account, verb, &target),
            "{account} {verb} {} {:?}",
            target.gvr,
            target.subresource
        );
    }
}
