use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};
use v8s_api::client::DeleteOptions;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_api::status::Status;
use v8s_store::{Config, Memory, Store};

use super::*;
use crate::registry::WriteOptions;

pub(super) static NAMESPACES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "namespaces");
pub(super) static PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
static POD: GroupVersionKind = GroupVersionKind::from_static("", "v1", "Pod");
pub(super) static CONFIGMAPS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "configmaps");

/// An expression that is true and that nobody finds out about: it does more work than its
/// cost shows.
pub(super) const GIVEN_UP: &str = "lists.range(700000).sort().size() > 0";

/// A registry with the default namespaces and the given plugins.
pub(super) struct Fixture {
    pub registry: Registry,
    pub user: UserInfo,
}

impl Fixture {
    pub async fn new(steps: Vec<Step>) -> Self {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        registry.bootstrap().await.unwrap();
        registry.set_admission(Arc::new(Chain::new(steps)));
        Self {
            registry,
            user: crate::registry::system_user("test"),
        }
    }

    pub async fn create_as(
        &self,
        user: &UserInfo,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        body: Value,
    ) -> Result<Value, Status> {
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        self.registry
            .create(
                user,
                &scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|written| serde_json::from_slice(&written.object).unwrap())
    }

    pub async fn create(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        body: Value,
    ) -> Result<Value, Status> {
        self.create_as(&self.user, gvr, namespace, body).await
    }

    pub async fn update(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        body: Value,
    ) -> Result<Value, Status> {
        let name = body["metadata"]["name"].as_str().unwrap().to_owned();
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        self.registry
            .update(
                &self.user,
                &scope.object(name),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|written| serde_json::from_slice(&written.object).unwrap())
    }

    pub async fn delete(
        &self,
        gvr: &GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<(), Status> {
        let scope = ResourceScope {
            gvr: gvr.clone(),
            namespace: namespace.map(Into::into),
        };
        self.registry
            .delete(&self.user, &scope.object(name), &DeleteOptions::default())
            .await
            .map(|_| ())
    }
}

pub(super) fn pod(name: &str) -> Value {
    json!({
        "metadata": {"name": name},
        "spec": {"containers": [{"name": "c", "image": "busybox"}]},
    })
}

#[tokio::test]
async fn namespace_lifecycle_guards_namespaces() {
    let f = Fixture::new(vec![Step::sync(NamespaceLifecycle)]).await;

    for name in ["default", "kube-system", "kube-public"] {
        let refused = f.delete(&NAMESPACES, None, name).await.unwrap_err();
        assert_eq!(refused.code, 403);
        assert_eq!(
            refused.message,
            format!("namespaces \"{name}\" is forbidden: this namespace may not be deleted")
        );
    }

    let missing = f
        .create(
            &CONFIGMAPS,
            Some("nowhere"),
            json!({"metadata": {"name": "a"}}),
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code, 404);
    assert_eq!(missing.message, "namespaces \"nowhere\" not found");

    f.create(&NAMESPACES, None, json!({"metadata": {"name": "team"}}))
        .await
        .unwrap();
    f.create(
        &CONFIGMAPS,
        Some("team"),
        json!({"metadata": {"name": "a"}}),
    )
    .await
    .unwrap();
    f.delete(&NAMESPACES, None, "team").await.unwrap();
    let refused = f
        .create(
            &CONFIGMAPS,
            Some("team"),
            json!({"metadata": {"generateName": "b-"}}),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "configmaps \"b-\" is forbidden: unable to create new content in namespace team because \
         it is being terminated"
    );
    let cause = &refused.details.unwrap().causes[0];
    assert_eq!(cause.cause_type, "NamespaceTerminating");
    assert_eq!(cause.field, "metadata.namespace");

    // What is already there can still be changed and removed.
    f.update(
        &CONFIGMAPS,
        Some("team"),
        json!({"metadata": {"name": "a"}, "data": {"k": "v"}}),
    )
    .await
    .unwrap();
    f.delete(&CONFIGMAPS, Some("team"), "a").await.unwrap();
}

#[tokio::test]
async fn default_toleration_seconds_table() {
    let both = json!([
        {"key": "node.kubernetes.io/not-ready", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300},
        {"key": "node.kubernetes.io/unreachable", "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": 300},
    ]);
    let custom = |key: &str, seconds: i64| json!({"key": key, "operator": "Exists", "effect": "NoExecute", "tolerationSeconds": seconds});
    let foo = json!({"key": "foo", "operator": "Equal", "value": "bar", "effect": "NoExecute", "tolerationSeconds": 700});
    let cases: Vec<(&str, Value, Value)> = vec![
        ("none", json!([]), both.clone()),
        ("unrelated", json!([foo]), json!([foo, both[0], both[1]])),
        (
            "not-ready given",
            json!([custom("node.kubernetes.io/not-ready", 700)]),
            json!([custom("node.kubernetes.io/not-ready", 700), both[1]]),
        ),
        (
            "unreachable given",
            json!([custom("node.kubernetes.io/unreachable", 700)]),
            json!([custom("node.kubernetes.io/unreachable", 700), both[0]]),
        ),
        (
            "both given",
            json!([
                custom("node.kubernetes.io/not-ready", 700),
                custom("node.kubernetes.io/unreachable", 700)
            ]),
            json!([
                custom("node.kubernetes.io/not-ready", 700),
                custom("node.kubernetes.io/unreachable", 700)
            ]),
        ),
        (
            "tolerates every NoExecute taint",
            json!([{"operator": "Exists", "effect": "NoExecute"}]),
            json!([{"operator": "Exists", "effect": "NoExecute"}]),
        ),
        (
            "tolerates everything",
            json!([{"operator": "Exists"}]),
            json!([{"operator": "Exists"}]),
        ),
    ];
    let f = Fixture::new(vec![Step::sync(DefaultTolerationSeconds::default())]).await;
    for (index, (name, given, expected)) in cases.into_iter().enumerate() {
        let mut body = pod(&format!("p{index}"));
        if given != json!([]) {
            body["spec"]["tolerations"] = given;
        }
        let created = f.create(&PODS, Some("default"), body).await.unwrap();
        assert_eq!(created["spec"]["tolerations"], expected, "{name}");
    }

    let own = DefaultTolerationSeconds {
        not_ready: 30,
        unreachable: 0,
    };
    let f = Fixture::new(vec![Step::sync(own)]).await;
    let created = f.create(&PODS, Some("default"), pod("p")).await.unwrap();
    assert_eq!(
        created["spec"]["tolerations"],
        json!([
            custom("node.kubernetes.io/not-ready", 30),
            custom("node.kubernetes.io/unreachable", 0),
        ])
    );
}

pub(super) static SERVICE_ACCOUNTS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "serviceaccounts");
static PRIORITY_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("scheduling.k8s.io", "v1", "priorityclasses");

const TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

async fn service_account_fixture(account: Value) -> Fixture {
    let f = Fixture::new(vec![Step::sync(ServiceAccount)]).await;
    f.create(&SERVICE_ACCOUNTS, Some("default"), account)
        .await
        .unwrap();
    f
}

#[tokio::test]
async fn service_account_is_assigned_and_its_token_mounted() {
    let f = service_account_fixture(json!({
        "metadata": {"name": "default"},
        "imagePullSecrets": [{"name": "pull-a"}, {"name": "pull-b"}],
    }))
    .await;
    let mut body = pod("p");
    body["spec"]["initContainers"] = json!([{"name": "i", "image": "busybox"}]);
    body["spec"]["containers"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "name": "own",
            "image": "busybox",
            "volumeMounts": [{"name": "mine", "mountPath": TOKEN_PATH}],
        }));
    body["spec"]["volumes"] = json!([{"name": "mine", "emptyDir": {}}]);
    let created = f.create(&PODS, Some("default"), body).await.unwrap();
    let spec = &created["spec"];
    assert_eq!(spec["serviceAccountName"], "default");
    assert_eq!(spec["serviceAccount"], "default");
    assert_eq!(
        spec["imagePullSecrets"],
        json!([{"name": "pull-a"}, {"name": "pull-b"}])
    );

    let volume = &spec["volumes"][1];
    let name = volume["name"].as_str().unwrap();
    assert!(name.starts_with("kube-api-access-") && name.len() == "kube-api-access-".len() + 5);
    assert_eq!(
        volume["projected"],
        json!({
            "defaultMode": 420,
            "sources": [
                {"serviceAccountToken": {"path": "token", "expirationSeconds": 3607}},
                {"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}},
                {"downwardAPI": {"items": [{"path": "namespace", "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.namespace"}}]}},
            ],
        })
    );
    let mount = json!({"name": name, "readOnly": true, "mountPath": TOKEN_PATH});
    assert_eq!(spec["initContainers"][0]["volumeMounts"], json!([mount]));
    assert_eq!(spec["containers"][0]["volumeMounts"], json!([mount]));
    // A container that mounts something at the token path keeps its own mount.
    assert_eq!(
        spec["containers"][1]["volumeMounts"],
        json!([{"name": "mine", "mountPath": TOKEN_PATH}])
    );
}

#[tokio::test]
async fn service_account_automount_follows_pod_then_account() {
    let cases = [
        (None, None, true),
        (None, Some(false), false),
        (None, Some(true), true),
        (Some(false), Some(true), false),
        (Some(true), Some(false), true),
        (Some(false), None, false),
    ];
    for (index, (pod_flag, account_flag, mounted)) in cases.into_iter().enumerate() {
        let mut account = json!({"metadata": {"name": "default"}});
        if let Some(flag) = account_flag {
            account["automountServiceAccountToken"] = flag.into();
        }
        let f = service_account_fixture(account).await;
        let mut body = pod("p");
        if let Some(flag) = pod_flag {
            body["spec"]["automountServiceAccountToken"] = flag.into();
        }
        let created = f.create(&PODS, Some("default"), body).await.unwrap();
        assert_eq!(
            created["spec"].get("volumes").is_some(),
            mounted,
            "case {index}"
        );
        assert_eq!(
            created["spec"]["containers"][0]
                .get("volumeMounts")
                .is_some(),
            mounted,
            "case {index}"
        );
    }
}

#[tokio::test]
async fn service_account_must_exist_and_keeps_given_values() {
    let f = service_account_fixture(json!({"metadata": {"name": "other"}})).await;
    let refused = f
        .create(&PODS, Some("default"), pod("p"))
        .await
        .unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "pods \"p\" is forbidden: error looking up service account default/default: \
         serviceaccount \"default\" not found"
    );

    let mut body = pod("q");
    body["spec"]["serviceAccountName"] = "other".into();
    body["spec"]["imagePullSecrets"] = json!([{"name": "own"}]);
    body["spec"]["volumes"] = json!([{"name": "kube-api-access-given", "emptyDir": {}}]);
    let created = f.create(&PODS, Some("default"), body).await.unwrap();
    assert_eq!(
        created["spec"]["imagePullSecrets"],
        json!([{"name": "own"}])
    );
    // A volume with the reserved prefix is taken to be the token volume.
    assert_eq!(created["spec"]["volumes"].as_array().unwrap().len(), 1);
    assert_eq!(
        created["spec"]["containers"][0]["volumeMounts"][0]["name"],
        "kube-api-access-given"
    );
}

#[tokio::test]
async fn service_account_limits_mirror_pods() {
    let f = service_account_fixture(json!({"metadata": {"name": "default"}})).await;
    let mirror = |name: &str| {
        let mut body = pod(name);
        body["metadata"]["annotations"] = json!({"kubernetes.io/config.mirror": "x"});
        body["spec"]["nodeName"] = "n".into();
        body
    };
    let created = f
        .create(&PODS, Some("default"), mirror("m1"))
        .await
        .unwrap();
    assert!(created["spec"].get("serviceAccountName").is_none());
    assert!(created["spec"].get("volumes").is_none());

    let mut with_account = mirror("m2");
    with_account["spec"]["serviceAccountName"] = "default".into();
    let mut with_secret = mirror("m3");
    with_secret["spec"]["volumes"] = json!([{"name": "s", "secret": {"secretName": "x"}}]);
    let mut with_token = mirror("m4");
    with_token["spec"]["volumes"] = json!([{"name": "t", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}]);
    for (body, reason) in [
        (
            with_account,
            "a mirror pod may not reference service accounts",
        ),
        (with_secret, "a mirror pod may not reference secrets"),
        (
            with_token,
            "a mirror pod may not use ServiceAccountToken volume projections",
        ),
    ] {
        let refused = f.create(&PODS, Some("default"), body).await.unwrap_err();
        assert!(refused.message.ends_with(reason), "{}", refused.message);
    }
}

fn priority_class(name: &str, value: i64, default: bool, policy: Option<&str>) -> Value {
    let mut class = json!({"metadata": {"name": name}, "value": value, "globalDefault": default});
    if let Some(policy) = policy {
        class["preemptionPolicy"] = policy.into();
    }
    class
}

#[tokio::test]
async fn priority_is_resolved_from_the_class() {
    let f = Fixture::new(vec![Step::sync(Priority)]).await;

    let plain = f.create(&PODS, Some("default"), pod("none")).await.unwrap();
    assert_eq!(plain["spec"]["priority"], 0);
    assert_eq!(plain["spec"]["preemptionPolicy"], "PreemptLowerPriority");
    assert!(plain["spec"].get("priorityClassName").is_none());

    for class in [
        priority_class("default1", 1000, true, None),
        priority_class("nondefault", 2000, false, None),
        priority_class("never", 3000, false, Some("Never")),
    ] {
        f.create(&PRIORITY_CLASSES, None, class).await.unwrap();
    }
    let second = f
        .create(
            &PRIORITY_CLASSES,
            None,
            priority_class("default2", 500, true, None),
        )
        .await
        .unwrap_err();
    assert_eq!(
        second.message,
        "priorityclasses.scheduling.k8s.io \"default2\" is forbidden: PriorityClass default1 is \
         already marked as default. Only one default can exist"
    );
    // The default class itself can still be updated.
    let mut update = priority_class("default1", 1000, true, None);
    update["description"] = "the default".into();
    update["preemptionPolicy"] = "PreemptLowerPriority".into();
    f.update(&PRIORITY_CLASSES, None, update).await.unwrap();

    let defaulted = f.create(&PODS, Some("default"), pod("d")).await.unwrap();
    assert_eq!(defaulted["spec"]["priorityClassName"], "default1");
    assert_eq!(defaulted["spec"]["priority"], 1000);

    let with = |name: &str, class: &str| {
        let mut body = pod(name);
        body["spec"]["priorityClassName"] = class.into();
        body
    };
    let named = f
        .create(&PODS, Some("default"), with("n", "nondefault"))
        .await
        .unwrap();
    assert_eq!(named["spec"]["priority"], 2000);
    assert_eq!(named["spec"]["preemptionPolicy"], "PreemptLowerPriority");
    let never = f
        .create(&PODS, Some("default"), with("v", "never"))
        .await
        .unwrap();
    assert_eq!(never["spec"]["preemptionPolicy"], "Never");

    let missing = f
        .create(&PODS, Some("default"), with("m", "absent"))
        .await
        .unwrap_err();
    assert_eq!(
        missing.message,
        "pods \"m\" is forbidden: no PriorityClass with name absent was found"
    );

    let mut same = with("s", "nondefault");
    same["spec"]["priority"] = 2000.into();
    f.create(&PODS, Some("default"), same).await.unwrap();
    let mut wrong = with("w", "nondefault");
    wrong["spec"]["priority"] = 100.into();
    let refused = f.create(&PODS, Some("default"), wrong).await.unwrap_err();
    assert_eq!(
        refused.message,
        "pods \"w\" is forbidden: the integer value of priority (100) must not be provided in \
         pod spec; priority admission controller computed 2000 from the given PriorityClass name"
    );
    let mut policy = with("x", "never");
    policy["spec"]["preemptionPolicy"] = "PreemptLowerPriority".into();
    let refused = f.create(&PODS, Some("default"), policy).await.unwrap_err();
    assert_eq!(
        refused.message,
        "pods \"x\" is forbidden: the string value of PreemptionPolicy (PreemptLowerPriority) \
         must not be provided in pod spec; priority admission controller computed Never from \
         the given PriorityClass name"
    );

    // An update that drops the computed fields gets them back.
    let mut body = named.clone();
    let spec = body["spec"].as_object_mut().unwrap();
    spec.remove("priority");
    spec.remove("preemptionPolicy");
    let updated = f.update(&PODS, Some("default"), body).await.unwrap();
    assert_eq!(updated["spec"]["priority"], 2000);
    assert_eq!(updated["spec"]["preemptionPolicy"], "PreemptLowerPriority");
}

static LIMIT_RANGES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "limitranges");

#[tokio::test]
async fn limit_ranger_defaults_and_refuses_through_the_registry() {
    let f = Fixture::new(vec![Step::sync(LimitRanger)]).await;
    f.create(
        &LIMIT_RANGES,
        Some("default"),
        json!({"metadata": {"name": "range"}, "spec": {"limits": [{
            "type": "Container",
            "max": {"cpu": "1"},
            "default": {"cpu": "500m"},
            "defaultRequest": {"cpu": "100m"},
        }]}}),
    )
    .await
    .unwrap();
    let created = f.create(&PODS, Some("default"), pod("p")).await.unwrap();
    assert_eq!(
        created["spec"]["containers"][0]["resources"],
        json!({"limits": {"cpu": "500m"}, "requests": {"cpu": "100m"}})
    );
    assert_eq!(
        created["metadata"]["annotations"]["kubernetes.io/limit-ranger"],
        "LimitRanger plugin set: cpu request for container c; cpu limit for container c"
    );

    let mut big = pod("big");
    big["spec"]["containers"][0]["resources"] = json!({"limits": {"cpu": "2"}});
    let refused = f.create(&PODS, Some("default"), big).await.unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "pods \"big\" is forbidden: maximum cpu usage per Container is 1, but limit is 2"
    );

    // Updates of a pod are not subject to the range, and other namespaces have none.
    f.update(&PODS, Some("default"), created).await.unwrap();
    f.create(&NAMESPACES, None, json!({"metadata": {"name": "free"}}))
        .await
        .unwrap();
    let mut big = pod("big");
    big["spec"]["containers"][0]["resources"] = json!({"limits": {"cpu": "2"}});
    f.create(&PODS, Some("free"), big).await.unwrap();
}

/// Allows what its predicate allows.
struct Allow<F>(F);

impl<F: Fn(&UserInfo, &Attributes<'_>) -> bool + Send + Sync> Authorizer for Allow<F> {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        if (self.0)(attributes.user, attributes) {
            Authorization::allow("")
        } else {
            Authorization::no_opinion("")
        }
    }
}

fn authorizer(
    allow: impl Fn(&UserInfo, &Attributes<'_>) -> bool + Send + Sync + 'static,
) -> Arc<dyn Authorizer> {
    Arc::new(Allow(allow))
}

static NODES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "nodes");
static CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumeclaims");
static VOLUMES: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "persistentvolumes");
static STORAGE_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("storage.k8s.io", "v1", "storageclasses");
static INGRESSES: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "ingresses");
static INGRESS_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("networking.k8s.io", "v1", "ingressclasses");
static RUNTIME_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("node.k8s.io", "v1", "runtimeclasses");
static CSRS: GroupVersionResource =
    GroupVersionResource::from_static("certificates.k8s.io", "v1", "certificatesigningrequests");
static LEASES: GroupVersionResource =
    GroupVersionResource::from_static("coordination.k8s.io", "v1", "leases");

#[tokio::test]
async fn new_nodes_are_tainted_not_ready() {
    let f = Fixture::new(vec![Step::sync(TaintNodesByCondition)]).await;
    let taint = json!({"key": "node.kubernetes.io/not-ready", "effect": "NoSchedule"});
    let plain = f
        .create(&NODES, None, json!({"metadata": {"name": "a"}}))
        .await
        .unwrap();
    assert_eq!(plain["spec"]["taints"], json!([taint]));
    let other = json!({"key": "example.com/x", "effect": "NoExecute"});
    let tainted = f
        .create(
            &NODES,
            None,
            json!({"metadata": {"name": "b"}, "spec": {"taints": [other, taint]}}),
        )
        .await
        .unwrap();
    assert_eq!(tainted["spec"]["taints"], json!([other, taint]));
}

#[tokio::test]
async fn claims_get_the_default_class_the_finalizer_and_grow_only_when_allowed() {
    let f = Fixture::new(vec![
        Step::sync(DefaultStorageClass),
        Step::sync(StorageObjectInUseProtection),
        Step::sync(PersistentVolumeClaimResize),
    ])
    .await;
    let claim = |name: &str, size: &str| {
        json!({
            "metadata": {"name": name},
            "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": size}}},
        })
    };
    let none = f
        .create(&CLAIMS, Some("default"), claim("a", "1Gi"))
        .await
        .unwrap();
    assert!(none["spec"].get("storageClassName").is_none());
    assert_eq!(
        none["metadata"]["finalizers"],
        json!(["kubernetes.io/pvc-protection"])
    );
    let volume = f
        .create(&VOLUMES, None, json!({"metadata": {"name": "pv"}, "spec": {"capacity": {"storage": "1Gi"}, "accessModes": ["ReadWriteOnce"], "hostPath": {"path": "/x"}}}))
        .await
        .unwrap();
    assert_eq!(
        volume["metadata"]["finalizers"],
        json!(["kubernetes.io/pv-protection"])
    );

    let class = |name: &str, default: &str, expand: bool| {
        json!({
            "metadata": {"name": name, "annotations": {"storageclass.kubernetes.io/is-default-class": default}},
            "provisioner": "example.com/p",
            "allowVolumeExpansion": expand,
        })
    };
    f.create(&STORAGE_CLASSES, None, class("fixed", "false", false))
        .await
        .unwrap();
    f.create(&STORAGE_CLASSES, None, class("b-default", "true", true))
        .await
        .unwrap();
    f.create(&STORAGE_CLASSES, None, class("a-default", "true", true))
        .await
        .unwrap();
    let defaulted = f
        .create(&CLAIMS, Some("default"), claim("b", "1Gi"))
        .await
        .unwrap();
    // Both defaults were created within the same second, so the name decides.
    assert_eq!(defaulted["spec"]["storageClassName"], "a-default");
    let mut explicit = claim("c", "1Gi");
    explicit["spec"]["storageClassName"] = "fixed".into();
    let explicit = f.create(&CLAIMS, Some("default"), explicit).await.unwrap();
    assert_eq!(explicit["spec"]["storageClassName"], "fixed");
    let mut empty = claim("d", "1Gi");
    empty["spec"]["storageClassName"] = "".into();
    let empty = f.create(&CLAIMS, Some("default"), empty).await.unwrap();
    assert_eq!(empty["spec"]["storageClassName"], "");

    let mut grown = defaulted.clone();
    grown["spec"]["resources"]["requests"]["storage"] = "2Gi".into();
    let refused = f
        .update(&CLAIMS, Some("default"), grown.clone())
        .await
        .unwrap_err();
    assert_eq!(
        refused.message,
        "PersistentVolumeClaim \"b\" is invalid: spec: Forbidden: spec is immutable after \
         creation except resources.requests and volumeAttributesClassName for bound claims"
    );
    let mut same = defaulted.clone();
    same["metadata"]["labels"] = json!({"touched": "yes"});
    f.update(&CLAIMS, Some("default"), same).await.unwrap();
}

#[tokio::test]
async fn a_claim_grows_only_when_allowed_however_its_size_is_written() {
    let f = Fixture::new(vec![Step::sync(PersistentVolumeClaimResize)]).await;
    let class = json!({"metadata": {"name": "fixed"}, "provisioner": "example.com/p"});
    f.create(&STORAGE_CLASSES, None, class).await.unwrap();
    let claim = json!({
        "metadata": {"name": "c"},
        "spec": {
            "accessModes": ["ReadWriteOnce"],
            "storageClassName": "fixed",
            "resources": {"requests": {"storage": 1_073_741_824}},
        },
    });
    let mut claim = f.create(&CLAIMS, Some("default"), claim).await.unwrap();
    let size = |claim: &Value| claim["spec"]["resources"]["requests"]["storage"].clone();
    assert_eq!(size(&claim), "1073741824");
    claim["status"] = json!({"phase": "Bound"});
    let bound = f
        .registry
        .update(
            &f.user,
            &ResourceScope::namespaced(CLAIMS.clone(), "default")
                .object("c")
                .subresource("status"),
            claim.to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap();
    let bound: Value = serde_json::from_slice(&bound.object).unwrap();
    for storage in [json!("100Gi"), json!(107_374_182_400_i64), json!(1e11)] {
        let mut grown = bound.clone();
        grown["spec"]["resources"]["requests"]["storage"] = storage;
        let refused = f.update(&CLAIMS, Some("default"), grown).await.unwrap_err();
        assert_eq!(refused.code, 403, "{}", refused.message);
        assert!(
            refused.message.contains("must support resize"),
            "{}",
            refused.message
        );
    }
}

#[tokio::test]
async fn ingresses_get_the_default_class() {
    let f = Fixture::new(vec![Step::sync(DefaultIngressClass)]).await;
    let ingress = |name: &str| json!({"metadata": {"name": name}, "spec": {"defaultBackend": {"service": {"name": "s", "port": {"number": 80}}}}});
    let none = f
        .create(&INGRESSES, Some("default"), ingress("a"))
        .await
        .unwrap();
    assert!(none["spec"].get("ingressClassName").is_none());
    f.create(
        &INGRESS_CLASSES,
        None,
        json!({
            "metadata": {"name": "main", "annotations": {"ingressclass.kubernetes.io/is-default-class": "true"}},
            "spec": {"controller": "example.com/c"},
        }),
    )
    .await
    .unwrap();
    let defaulted = f
        .create(&INGRESSES, Some("default"), ingress("b"))
        .await
        .unwrap();
    assert_eq!(defaulted["spec"]["ingressClassName"], "main");
    let mut annotated = ingress("c");
    annotated["metadata"]["annotations"] = json!({"kubernetes.io/ingress.class": "old"});
    let annotated = f
        .create(&INGRESSES, Some("default"), annotated)
        .await
        .unwrap();
    assert!(annotated["spec"].get("ingressClassName").is_none());
}

#[tokio::test]
async fn runtime_class_sets_overhead_and_scheduling() {
    let f = Fixture::new(vec![Step::sync(RuntimeClass)]).await;
    f.create(
        &RUNTIME_CLASSES,
        None,
        json!({
            "metadata": {"name": "heavy"},
            "handler": "h",
            "overhead": {"podFixed": {"cpu": "100m", "memory": "1Gi"}},
            "scheduling": {
                "nodeSelector": {"runtime": "heavy"},
                "tolerations": [{"key": "heavy", "operator": "Exists", "effect": "NoSchedule"}],
            },
        }),
    )
    .await
    .unwrap();
    f.create(
        &RUNTIME_CLASSES,
        None,
        json!({"metadata": {"name": "light"}, "handler": "l"}),
    )
    .await
    .unwrap();
    let with = |name: &str, class: &str| {
        let mut body = pod(name);
        body["spec"]["runtimeClassName"] = class.into();
        body
    };

    let mut body = with("a", "heavy");
    body["spec"]["nodeSelector"] = json!({"zone": "x"});
    let created = f.create(&PODS, Some("default"), body).await.unwrap();
    assert_eq!(
        created["spec"]["overhead"],
        json!({"cpu": "100m", "memory": "1Gi"})
    );
    assert_eq!(
        created["spec"]["nodeSelector"],
        json!({"runtime": "heavy", "zone": "x"})
    );
    assert_eq!(
        created["spec"]["tolerations"],
        json!([{"key": "heavy", "operator": "Exists", "effect": "NoSchedule"}])
    );

    let mut equal = with("b", "heavy");
    equal["spec"]["overhead"] = json!({"cpu": "0.1", "memory": "1024Mi"});
    f.create(&PODS, Some("default"), equal).await.unwrap();

    let cases = [
        (
            {
                let mut body = with("c", "heavy");
                body["spec"]["overhead"] = json!({"cpu": "200m"});
                body
            },
            "pod rejected: Pod's Overhead doesn't match RuntimeClass's defined Overhead",
        ),
        (
            {
                let mut body = with("d", "light");
                body["spec"]["overhead"] = json!({"cpu": "200m"});
                body
            },
            "pod rejected: Pod Overhead set without corresponding RuntimeClass defined Overhead",
        ),
        (
            {
                let mut body = pod("e");
                body["spec"]["overhead"] = json!({"cpu": "200m"});
                body
            },
            "pod rejected: Pod Overhead set without corresponding RuntimeClass defined Overhead",
        ),
        (
            with("f", "absent"),
            "pod rejected: RuntimeClass \"absent\" not found",
        ),
        (
            {
                let mut body = with("g", "heavy");
                body["spec"]["nodeSelector"] = json!({"runtime": "other"});
                body
            },
            "conflict: runtimeClass.scheduling.nodeSelector[runtime] = heavy; \
             pod.spec.nodeSelector[runtime] = other",
        ),
    ];
    for (body, reason) in cases {
        let refused = f.create(&PODS, Some("default"), body).await.unwrap_err();
        assert_eq!(refused.code, 403);
        assert!(refused.message.ends_with(reason), "{}", refused.message);
    }
}

#[tokio::test]
async fn owner_references_need_delete_and_finalizer_rights() {
    let allow = authorizer(|user, access| match user.name.as_str() {
        "super" => true,
        "deleter" => access.verb == "delete",
        "finalizer" => {
            access.verb == "delete"
                || (access.verb == "update"
                    && access.subresource == "finalizers"
                    && access.resource == "configmaps"
                    && access.name == "owner")
        }
        _ => false,
    });
    let f = Fixture::new(vec![Step::sync(OwnerReferencesPermissionEnforcement::new(
        allow,
    ))])
    .await;
    let user = |name: &str| UserInfo {
        name: name.to_owned(),
        ..UserInfo::default()
    };
    let owned = |name: &str, block: Option<bool>, kind: &str| {
        let mut reference = json!({"apiVersion": "v1", "kind": kind, "name": "owner", "uid": "1"});
        if let Some(block) = block {
            reference["blockOwnerDeletion"] = block.into();
        }
        json!({"metadata": {"name": name, "ownerReferences": [reference]}})
    };
    let create = async |who: &str, body: Value| {
        f.create_as(&user(who), &CONFIGMAPS, Some("default"), body)
            .await
    };

    // Creating with a non-blocking owner needs nothing.
    create("nobody", owned("a", None, "ConfigMap"))
        .await
        .unwrap();
    create("nobody", owned("b", Some(false), "ConfigMap"))
        .await
        .unwrap();
    let refused = create("deleter", owned("c", Some(true), "ConfigMap"))
        .await
        .unwrap_err();
    assert_eq!(
        refused.message,
        "configmaps \"c\" is forbidden: cannot set blockOwnerDeletion if an ownerReference \
         refers to a resource you can't set finalizers on: , <nil>"
    );
    create("finalizer", owned("c", Some(true), "ConfigMap"))
        .await
        .unwrap();
    create("super", owned("d", Some(true), "Secret"))
        .await
        .unwrap();
    let unknown = create("finalizer", owned("e", Some(true), "Nothing"))
        .await
        .unwrap_err();
    assert!(
        unknown
            .message
            .contains("cannot find RESTMapping for APIVersion v1 Kind Nothing"),
        "{}",
        unknown.message
    );

    // Changing owners on update needs delete on the object.
    let plain = create("nobody", json!({"metadata": {"name": "p"}}))
        .await
        .unwrap();
    let mut update = plain.clone();
    update["metadata"]["ownerReferences"] =
        owned("p", None, "ConfigMap")["metadata"]["ownerReferences"].clone();
    let scope = ResourceScope::namespaced(CONFIGMAPS.clone(), "default");
    let put = async |who: &str, body: &Value| {
        f.registry
            .update(
                &user(who),
                &scope.object("p"),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
    };
    let refused = put("nobody", &update).await.unwrap_err();
    assert_eq!(
        refused.message,
        "configmaps \"p\" is forbidden: cannot set an ownerRef on a resource you can't delete: \
         , <nil>"
    );
    put("deleter", &update).await.unwrap();
    // An update that leaves the owners alone needs nothing.
    let mut relabel = update.clone();
    relabel["metadata"]["labels"] = json!({"x": "y"});
    relabel["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    put("nobody", &relabel).await.unwrap();
}

pub(super) fn csr(name: &str, signer: &str, organizations: &[&str], common_name: &str) -> Value {
    json!({
        "metadata": {"name": name},
        "spec": {
            "signerName": signer,
            "request": certificate_subject_restriction::tests::csr(organizations, common_name),
            "usages": ["client auth"],
        },
    })
}

#[tokio::test]
async fn client_certificates_for_the_privileged_group_are_refused() {
    let f = Fixture::new(vec![Step::sync(CertificateSubjectRestriction)]).await;
    let client = "kubernetes.io/kube-apiserver-client";
    f.create(&CSRS, None, csr("ok", client, &["team"], "alice"))
        .await
        .unwrap();
    f.create(
        &CSRS,
        None,
        csr("other", "example.com/signer", &["system:masters"], "alice"),
    )
    .await
    .unwrap();
    let refused = f
        .create(
            &CSRS,
            None,
            csr("bad", client, &["team", "system:masters"], "alice"),
        )
        .await
        .unwrap_err();
    assert_eq!(
        refused.message,
        "certificatesigningrequests.certificates.k8s.io \"bad\" is forbidden: use of \
         kubernetes.io/kube-apiserver-client signer with system:masters group is not allowed"
    );
    // The group is the same group in whatever string type the request spells it.
    for (organizations, common_name) in [
        (["team", "vibernetes:cluster-admins"], "alice"),
        (["team", "ops"], "vibernetes:manifests"),
    ] {
        let refused = f
            .create(&CSRS, None, csr("own", client, &organizations, common_name))
            .await
            .unwrap_err();
        assert_eq!(refused.code, 403);
        assert!(
            refused.message.contains("the server's own"),
            "{}",
            refused.message
        );
    }
    let mut wide = csr("wide", client, &[], "alice");
    wide["spec"]["request"] =
        certificate_subject_restriction::tests::csr_bmp("system:masters", "alice").into();
    let refused = f.create(&CSRS, None, wide).await.unwrap_err();
    assert!(
        refused
            .message
            .ends_with("with system:masters group is not allowed"),
        "{}",
        refused.message
    );
    let mut broken = csr("broken", client, &[], "x");
    broken["spec"]["request"] = "AAAA".into();
    let refused = f.create(&CSRS, None, broken).await.unwrap_err();
    assert_eq!(refused.code, 422, "{}", refused.message);
    assert!(
        refused.message.contains("spec.request: Invalid value: "),
        "{}",
        refused.message
    );
    assert!(
        refused
            .message
            .contains(": PEM block type must be CERTIFICATE REQUEST"),
        "{}",
        refused.message
    );
}

#[test]
fn signer_rights_cover_the_name_or_its_domain() {
    let user = UserInfo::default();
    let exact = Allow(|_: &UserInfo, access: &Attributes<'_>| {
        access.api_group == "certificates.k8s.io"
            && access.resource == "signers"
            && access.verb == "approve"
            && access.name == "example.com/one"
    });
    assert!(allowed_for_signer(
        &exact,
        &user,
        "approve",
        "example.com/one"
    ));
    assert!(!allowed_for_signer(
        &exact,
        &user,
        "approve",
        "example.com/two"
    ));
    assert!(!allowed_for_signer(
        &exact,
        &user,
        "sign",
        "example.com/one"
    ));
    let domain = Allow(|_: &UserInfo, access: &Attributes<'_>| access.name == "example.com/*");
    assert!(allowed_for_signer(
        &domain,
        &user,
        "sign",
        "example.com/two"
    ));
    assert!(!allowed_for_signer(&domain, &user, "sign", "other.com/two"));
}

fn node_user(name: &str) -> UserInfo {
    UserInfo {
        name: format!("system:node:{name}"),
        groups: vec!["system:nodes".to_owned(), "system:authenticated".to_owned()],
        ..UserInfo::default()
    }
}

async fn node_fixture() -> Fixture {
    let f = Fixture::new(vec![Step::sync(NodeRestriction::new(authorizer(
        |_, _| false,
    )))])
    .await;
    f.create(&NODES, None, json!({"metadata": {"name": "mynode"}}))
        .await
        .unwrap();
    f.create(&NODES, None, json!({"metadata": {"name": "othernode"}}))
        .await
        .unwrap();
    f
}

fn reason(status: &Status) -> &str {
    status
        .message
        .split_once(" is forbidden: ")
        .map_or(status.message.as_str(), |(_, reason)| reason)
}

#[tokio::test]
async fn node_restriction_confines_node_objects() {
    let f = node_fixture().await;
    let me = node_user("mynode");
    let node = |name: &str, labels: Value| json!({"metadata": {"name": name, "labels": labels}});
    let create = async |body: Value| f.create_as(&me, &NODES, None, body).await;

    // Other users are not restricted at all.
    f.create(
        &NODES,
        None,
        node("x", json!({"node-restriction.kubernetes.io/a": "b"})),
    )
    .await
    .unwrap();

    let refused = create(node("third", json!({}))).await.unwrap_err();
    assert_eq!(
        reason(&refused),
        "node \"mynode\" is not allowed to modify node \"third\""
    );
    let scope = ResourceScope::all(NODES.clone());
    let update = async |name: &str, body: &Value| {
        f.registry
            .update(
                &me,
                &scope.object(name),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
    };
    let allowed = json!({
        "kubernetes.io/hostname": "h",
        "topology.kubernetes.io/zone": "z",
        "node.kubernetes.io/instance-type": "t",
        "foo.kubelet.kubernetes.io/x": "1",
        "example.com/own": "1",
        "plain": "1",
    });
    update("mynode", &node("mynode", allowed.clone()))
        .await
        .unwrap();
    let refused = update("othernode", &node("othernode", allowed.clone()))
        .await
        .unwrap_err();
    assert_eq!(
        reason(&refused),
        "node \"mynode\" is not allowed to modify node \"othernode\""
    );
    let mut labels = allowed.clone();
    labels["node-restriction.kubernetes.io/tier"] = "1".into();
    labels["foo.node-restriction.kubernetes.io/tier"] = "1".into();
    labels["kubernetes.io/other"] = "1".into();
    labels["x.k8s.io/other"] = "1".into();
    let refused = update("mynode", &node("mynode", labels)).await.unwrap_err();
    assert_eq!(
        reason(&refused),
        "is not allowed to modify labels: foo.node-restriction.kubernetes.io/tier, \
         kubernetes.io/other, node-restriction.kubernetes.io/tier, x.k8s.io/other"
    );
    let mut tainted = node("mynode", allowed.clone());
    tainted["spec"] = json!({"taints": [{"key": "a", "effect": "NoSchedule"}]});
    let refused = update("mynode", &tainted).await.unwrap_err();
    assert_eq!(
        reason(&refused),
        "node \"mynode\" is not allowed to modify taints"
    );
    let mut owned = node("mynode", allowed);
    owned["metadata"]["ownerReferences"] =
        json!([{"apiVersion": "v1", "kind": "Node", "name": "o", "uid": "1"}]);
    let refused = update("mynode", &owned).await.unwrap_err();
    assert_eq!(
        reason(&refused),
        "node \"mynode\" is not allowed to modify ownerReferences"
    );

    // Pod ranges belong to node IPAM, at registration and afterwards.
    let ranges = "node \"mynode\" is not allowed to set or change spec.podCIDR or spec.podCIDRs";
    f.delete(&NODES, None, "mynode").await.unwrap();
    let mut claiming = node("mynode", json!({}));
    claiming["spec"] = json!({"podCIDR": "10.9.0.0/24", "podCIDRs": ["10.9.0.0/24"]});
    assert_eq!(reason(&create(claiming.clone()).await.unwrap_err()), ranges);
    create(node("mynode", json!({}))).await.unwrap();
    assert_eq!(
        reason(&update("mynode", &claiming).await.unwrap_err()),
        ranges
    );
    // What IPAM assigned stays when the node writes it back, and cannot be altered.
    f.update(&NODES, None, claiming.clone()).await.unwrap();
    update("mynode", &claiming).await.unwrap();
    let mut moved = claiming.clone();
    moved["spec"]["podCIDRs"] = json!(["10.8.0.0/24"]);
    assert_eq!(reason(&update("mynode", &moved).await.unwrap_err()), ranges);
    assert_eq!(
        reason(
            &update("mynode", &node("mynode", json!({})))
                .await
                .unwrap_err()
        ),
        ranges
    );
    // The mesh identity of another node is out of reach like the rest of it.
    let mut hijacked = node("othernode", json!({}));
    hijacked["metadata"]["annotations"] = json!({
        "node.vibernetes.io/wireguard-public-key": "k",
        "node.vibernetes.io/wireguard-endpoint": "192.0.2.1:51820",
    });
    assert_eq!(
        reason(&update("othernode", &hijacked).await.unwrap_err()),
        "node \"mynode\" is not allowed to modify node \"othernode\""
    );

    // Leases: only its own, only in the node lease namespace.
    let lease = |name: &str| json!({"metadata": {"name": name}, "spec": {}});
    f.create_as(&me, &LEASES, Some("kube-node-lease"), lease("mynode"))
        .await
        .unwrap();
    let refused = f
        .create_as(&me, &LEASES, Some("kube-node-lease"), lease("othernode"))
        .await
        .unwrap_err();
    assert_eq!(
        reason(&refused),
        "can only access node lease with the same name as the requesting node"
    );
    let refused = f
        .create_as(&me, &LEASES, Some("default"), lease("mynode"))
        .await
        .unwrap_err();
    assert_eq!(
        reason(&refused),
        "can only access leases in the \"kube-node-lease\" system namespace"
    );

    // Certificate requests for the kubelet signers must name the node itself.
    let serving = "kubernetes.io/kubelet-serving";
    f.create_as(
        &me,
        &CSRS,
        None,
        csr("mine", serving, &["system:nodes"], "system:node:mynode"),
    )
    .await
    .unwrap();
    let refused = f
        .create_as(
            &me,
            &CSRS,
            None,
            csr(
                "theirs",
                serving,
                &["system:nodes"],
                "system:node:othernode",
            ),
        )
        .await
        .unwrap_err();
    assert_eq!(
        reason(&refused),
        "can only create a node CSR with CN=system:node:mynode"
    );
}

#[tokio::test]
async fn node_restriction_confines_pods() {
    let f = node_fixture().await;
    let me = node_user("mynode");
    let uid = |f: &Fixture, name: &str| {
        let bytes = f
            .registry
            .get(&ResourceScope::all(NODES.clone()).object(name))
            .unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()["metadata"]["uid"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let mirror = |name: &str, node: &str, owner_uid: &str| {
        json!({
            "metadata": {
                "name": name,
                "annotations": {"kubernetes.io/config.mirror": "hash"},
                "ownerReferences": [{"apiVersion": "v1", "kind": "Node", "name": node, "uid": owner_uid, "controller": true}],
            },
            "spec": {"nodeName": node, "containers": [{"name": "c", "image": "busybox"}]},
        })
    };
    let my_uid = uid(&f, "mynode");
    let create = async |body: Value| f.create_as(&me, &PODS, Some("default"), body).await;
    create(mirror("ok", "mynode", &my_uid)).await.unwrap();

    let mut plain = pod("plain");
    plain["spec"]["nodeName"] = "mynode".into();
    let cases: Vec<(Value, &str)> = vec![
        (
            plain,
            "pod does not have \"kubernetes.io/config.mirror\" annotation, node \"mynode\" can \
             only create mirror pods",
        ),
        (
            mirror("a", "othernode", &uid(&f, "othernode")),
            "node \"mynode\" can only create pods with spec.nodeName set to itself",
        ),
        (
            {
                let mut body = mirror("b", "mynode", &my_uid);
                body["metadata"]
                    .as_object_mut()
                    .unwrap()
                    .remove("ownerReferences");
                body
            },
            "node \"mynode\" can only create pods with an owner reference set to itself",
        ),
        (
            {
                let mut body = mirror("c", "mynode", &my_uid);
                body["metadata"]["ownerReferences"][0]["controller"] = false.into();
                body
            },
            "node \"mynode\" can only create pods with a controller owner reference set to itself",
        ),
        (
            {
                let mut body = mirror("d", "mynode", &my_uid);
                body["metadata"]["ownerReferences"][0]["blockOwnerDeletion"] = true.into();
                body
            },
            "node \"mynode\" must not set blockOwnerDeletion on an owner reference",
        ),
        (
            mirror("e", "mynode", "wrong"),
            &*format!("node mynode UID mismatch: expected wrong got {my_uid}").leak(),
        ),
        (
            {
                let mut body = mirror("f", "mynode", &my_uid);
                body["spec"]["serviceAccountName"] = "default".into();
                body
            },
            "node \"mynode\" can not create pods that reference serviceaccounts",
        ),
        (
            {
                let mut body = mirror("g", "mynode", &my_uid);
                body["spec"]["volumes"] = json!([{"name": "v", "secret": {"secretName": "s"}}]);
                body
            },
            "node \"mynode\" can not create pods that reference secrets",
        ),
        (
            {
                let mut body = mirror("h", "mynode", &my_uid);
                body["spec"]["volumes"] = json!([{"name": "v", "configMap": {"name": "s"}}]);
                body
            },
            "node \"mynode\" can not create pods that reference configmaps",
        ),
        (
            {
                let mut body = mirror("i", "mynode", &my_uid);
                body["spec"]["volumes"] =
                    json!([{"name": "v", "persistentVolumeClaim": {"claimName": "s"}}]);
                body
            },
            "node \"mynode\" can not create pods that reference persistentvolumeclaims",
        ),
        (
            {
                let mut body = mirror("j", "mynode", &my_uid);
                body["spec"]["volumes"] = json!([{"name": "v", "projected": {"sources": [{"serviceAccountToken": {"path": "t"}}]}}]);
                body
            },
            "node \"mynode\" can not create pods that reference serviceaccounts (via projected \
             volumes)",
        ),
    ];
    for (body, expected) in cases {
        let refused = create(body).await.unwrap_err();
        assert_eq!(reason(&refused), expected);
    }

    // A pod of another node: no status update, no delete.
    let mut foreign = pod("foreign");
    foreign["spec"]["nodeName"] = "othernode".into();
    let foreign = f.create(&PODS, Some("default"), foreign).await.unwrap();
    let mut own = pod("own");
    own["spec"]["nodeName"] = "mynode".into();
    let own = f.create(&PODS, Some("default"), own).await.unwrap();
    let scope = ResourceScope::namespaced(PODS.clone(), "default");
    let status = async |body: &Value| {
        let name = body["metadata"]["name"].as_str().unwrap();
        f.registry
            .update(
                &me,
                &scope.object(name).subresource("status"),
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
    };
    let refused = status(&foreign).await.unwrap_err();
    assert_eq!(
        reason(&refused),
        "node \"mynode\" can only update pod status for pods with spec.nodeName set to itself"
    );
    let mut running = own.clone();
    running["status"] = json!({"phase": "Running"});
    status(&running).await.unwrap();
    let mut relabelled = running.clone();
    relabelled["metadata"]["labels"] = json!({"a": "b"});
    relabelled["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("resourceVersion");
    let refused = status(&relabelled).await.unwrap_err();
    assert_eq!(
        reason(&refused),
        "node \"mynode\" cannot update labels through pod status"
    );
    let refused = f
        .registry
        .update(
            &me,
            &scope.object("own"),
            relabelled.to_string().as_bytes(),
            &WriteOptions::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(
        reason(&refused),
        "unexpected operation \"UPDATE\", node \"mynode\" can only create and delete mirror pods"
    );
    let delete = async |name: &str| {
        f.registry
            .delete(&me, &scope.object(name), &DeleteOptions::default())
            .await
    };
    let refused = delete("foreign").await.unwrap_err();
    assert_eq!(
        reason(&refused),
        "node \"mynode\" can only delete pods with spec.nodeName set to itself"
    );
    delete("own").await.unwrap();
}

struct NoNetwork;

impl Dialer for NoNetwork {
    fn dial<'a>(
        &'a self,
        _target: &'a Target,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn Connection>>> {
        Box::pin(std::future::ready(Err(
            std::io::ErrorKind::Unsupported.into()
        )))
    }
}

struct NoFiles;

impl Kubeconfigs for NoFiles {
    fn backend(&self, path: &Path) -> Result<Backend, String> {
        Err(format!("no kubeconfig {path:?}"))
    }

    fn users(&self, path: &Path) -> Result<WebhookUsers, String> {
        Err(format!("no kubeconfig {path:?}"))
    }
}

fn standard(selection: PluginSelection) -> Result<Chain, ConfigurationError> {
    let config = Registry::store_config(Config::default());
    Chain::standard(Dependencies {
        registry: Registry::new(Store::open(Box::new(Memory::new()), config).unwrap()),
        authorizer: authorizer(|_, _| true),
        quota: Arc::new(resource_quota::tests::Counting),
        dialer: Arc::new(NoNetwork),
        kubeconfigs: Arc::new(NoFiles),
        configuration: AdmissionConfiguration::default(),
        default_tolerations: DefaultTolerationSeconds::default(),
        selection,
    })
}

fn selection(enable: &[&str], disable: &[&str]) -> PluginSelection {
    let owned = |names: &[&str]| names.iter().map(ToString::to_string).collect();
    PluginSelection {
        enable: owned(enable),
        disable: owned(disable),
    }
}

#[test]
fn the_standard_chain_runs_in_upstream_order() {
    let chain = standard(PluginSelection::default()).unwrap();
    assert_eq!(
        chain.names().collect::<Vec<_>>(),
        [
            "NamespaceLifecycle",
            "LimitRanger",
            "ServiceAccount",
            "NodeRestriction",
            "TaintNodesByCondition",
            "PodSecurity",
            "Priority",
            "DefaultTolerationSeconds",
            "DefaultStorageClass",
            "StorageObjectInUseProtection",
            "OwnerReferencesPermissionEnforcement",
            "PersistentVolumeClaimResize",
            "RuntimeClass",
            "CertificateApproval",
            "CertificateSigning",
            "ClusterTrustBundleAttest",
            "CertificateSubjectRestriction",
            "DefaultIngressClass",
            "PodTopologyLabels",
            "NodeDeclaredFeatureValidator",
            "PodResizeValidator",
            "MutatingAdmissionPolicy",
            "MutatingAdmissionWebhook",
            "ValidatingAdmissionPolicy",
            "ValidatingAdmissionWebhook",
            "ResourceQuota",
        ]
    );
}

#[test]
fn plugins_are_enabled_and_disabled_by_name() {
    let names = |selection| -> Vec<&'static str> { standard(selection).unwrap().names().collect() };
    let default = names(PluginSelection::default());

    let chosen = names(selection(
        &["AlwaysPullImages", "PodSecurity"],
        &["Priority", "DenyServiceExternalIPs"],
    ));
    let mut expected = default.clone();
    expected.retain(|name| *name != "Priority");
    let after = expected.iter().position(|name| *name == "PodSecurity");
    expected.insert(after.unwrap(), "AlwaysPullImages");
    assert_eq!(chosen, expected);

    let refused = |selection| standard(selection).err().unwrap().to_string();
    assert_eq!(
        refused(selection(&["EventRateLimit"], &[])),
        "admission plugin EventRateLimit needs a configuration in --admission-control-config-file"
    );
    for name in ["Foo", "AlwaysAdmit", "AlwaysDeny"] {
        assert_eq!(
            refused(selection(&[name], &[])),
            format!("enable-admission-plugins plugin \"{name}\" is unknown")
        );
    }
    assert_eq!(
        refused(selection(&[], &["podsecurity"])),
        "disable-admission-plugins plugin \"podsecurity\" is unknown"
    );
    assert_eq!(
        refused(selection(&["Priority"], &["Priority"])),
        "[Priority] in enable-admission-plugins and disable-admission-plugins overlapped"
    );
}

#[tokio::test]
async fn images_are_always_pulled() {
    let f = Fixture::new(vec![Step::sync(AlwaysPullImages)]).await;
    let mut body = pod("p");
    body["spec"]["initContainers"] = json!([
        {"name": "i1", "image": "image"},
        {"name": "i2", "image": "image", "imagePullPolicy": "Never"},
    ]);
    body["spec"]["containers"][0]["imagePullPolicy"] = "IfNotPresent".into();
    body["spec"]["volumes"] = json!([
        {"name": "v", "image": {"reference": "image", "pullPolicy": "Never"}},
        {"name": "e", "emptyDir": {}},
    ]);
    let mut stored = f.create(&PODS, Some("default"), body).await.unwrap();
    for policy in [
        "/spec/initContainers/0/imagePullPolicy",
        "/spec/initContainers/1/imagePullPolicy",
        "/spec/containers/0/imagePullPolicy",
        "/spec/volumes/0/image/pullPolicy",
    ] {
        assert_eq!(stored.pointer(policy).unwrap(), "Always", "{policy}");
    }

    stored["spec"]["containers"][0]["image"] = "other".into();
    f.update(&PODS, Some("default"), stored).await.unwrap();
}

#[tokio::test]
async fn a_pull_policy_other_than_always_is_refused() {
    let f = Fixture::new(vec![]).await;
    let object = json!({
        "metadata": {"name": "123"},
        "spec": {
            "initContainers": [
                {"name": "init1", "image": "image"},
                {"name": "init2", "image": "image", "imagePullPolicy": "Never"},
                {"name": "init3", "image": "image", "imagePullPolicy": "Always"},
            ],
            "containers": [
                {"name": "ctr1", "image": "image", "imagePullPolicy": "IfNotPresent"},
                {"name": "ctr2", "image": "image", "imagePullPolicy": "Always"},
            ],
            "volumes": [
                {"name": "volume1", "image": {"reference": "image", "pullPolicy": "Never"}},
                {"name": "volume2", "image": {"reference": "image", "pullPolicy": "Always"}},
            ],
        },
    });
    let old = json!({
        "metadata": {"name": "123"},
        "spec": {
            "containers": [
                {"name": "ctr1", "image": "image", "imagePullPolicy": "IfNotPresent"},
            ],
        },
    });
    let request = |operation, subresource, old_object| Request {
        registry: &f.registry,
        operation,
        user: &f.user,
        resource: &PODS,
        kind: &POD,
        requested: (&POD, &PODS),
        subresource,
        namespace: "test",
        name: "123",
        old_object,
        options: Options::None,
        dry_run: false,
    };
    let check = |request: &Request<'_>, object: &Value| {
        AlwaysPullImages.validate(request, object, &mut Outcome::default())
    };

    let refused = check(&request(Operation::Create, "", None), &object).unwrap_err();
    assert_eq!(
        refused.message,
        "[pods \"123\" is forbidden: spec.initContainers[0].imagePullPolicy: Unsupported value: \
         \"\": supported values: \"Always\", \
         pods \"123\" is forbidden: spec.initContainers[1].imagePullPolicy: Unsupported value: \
         \"Never\": supported values: \"Always\", \
         pods \"123\" is forbidden: spec.containers[0].imagePullPolicy: Unsupported value: \
         \"IfNotPresent\": supported values: \"Always\", \
         pods \"123\" is forbidden: spec.volumes[0].image.pullPolicy: Unsupported value: \
         \"Never\": supported values: \"Always\"]"
    );
    let ignored = request(Operation::Create, "exec", None);
    assert_eq!(check(&ignored, &object), Ok(()));

    let mut labelled = old.clone();
    labelled["metadata"]["labels"] = json!({"a": "b"});
    let update = request(Operation::Update, "", Some(&old));
    assert_eq!(check(&update, &labelled), Ok(()));
    labelled["spec"]["containers"][0]["image"] = "image2".into();
    assert!(check(&update, &labelled).is_err());

    let mut extended = old.clone();
    extended["spec"]["containers"] = json!([
        {"name": "ctr1", "image": "image", "imagePullPolicy": "IfNotPresent"},
        {"name": "added", "image": "image", "imagePullPolicy": "IfNotPresent"},
    ]);
    let dynamic = request(Operation::Update, "dynamic", Some(&old));
    let refused = check(&dynamic, &extended).unwrap_err();
    assert!(refused.message.contains("spec.containers[1]"));
    assert!(!refused.message.contains("spec.containers[0]"));
    AlwaysPullImages
        .admit(&dynamic, &mut extended, &mut Outcome::default())
        .unwrap();
    let policy = |index: usize| extended["spec"]["containers"][index]["imagePullPolicy"].clone();
    assert_eq!(
        (policy(0), policy(1)),
        ("IfNotPresent".into(), "Always".into())
    );
}

#[tokio::test]
async fn hard_anti_affinity_reaches_no_further_than_the_node() {
    let f = Fixture::new(vec![Step::sync(LimitPodHardAntiAffinityTopology)]).await;
    let with_terms = |name: &str, kind: &str, terms: Value| {
        let mut body = pod(name);
        body["spec"]["affinity"] = json!({"podAntiAffinity": {kind: terms}});
        body
    };
    let term = |key: &str| {
        json!({
            "labelSelector": {"matchLabels": {"security": "S2"}},
            "topologyKey": key,
        })
    };
    let required = "requiredDuringSchedulingIgnoredDuringExecution";
    let hostname = term("kubernetes.io/hostname");
    let zone = term("topology.kubernetes.io/zone");

    let near = with_terms("near", required, json!([hostname, hostname]));
    f.create(&PODS, Some("default"), near).await.unwrap();
    let preferred = with_terms(
        "preferred",
        "preferredDuringSchedulingIgnoredDuringExecution",
        json!([{"weight": 1, "podAffinityTerm": zone}]),
    );
    f.create(&PODS, Some("default"), preferred).await.unwrap();

    let far = with_terms("far", required, json!([hostname, zone]));
    let refused = f.create(&PODS, Some("default"), far).await.unwrap_err();
    assert_eq!(refused.code, 403);
    assert_eq!(
        refused.message,
        "pods \"far\" is forbidden: affinity.PodAntiAffinity.RequiredDuringScheduling has \
         TopologyKey topology.kubernetes.io/zone but only key kubernetes.io/hostname is allowed"
    );
}

#[tokio::test]
async fn extended_resources_are_tolerated_as_taints() {
    let f = Fixture::new(vec![Step::sync(ExtendedResourceToleration)]).await;
    let requesting = |name: &str| json!({"requests": {name: "1"}, "limits": {name: "1"}});
    let exists = |key: &str| json!({"key": key, "operator": "Exists", "effect": "NoSchedule"});
    let tolerations = async |name: &str, first: Value, second: Value, present: Value| {
        let mut body = pod(name);
        body["spec"]["containers"][0]["resources"] = first;
        body["spec"]["initContainers"] =
            json!([{"name": "i", "image": "busybox", "resources": second}]);
        body["spec"]["tolerations"] = present;
        let stored = f.create(&PODS, Some("default"), body).await.unwrap();
        stored["spec"]["tolerations"].clone()
    };

    let native = tolerations("native", requesting("cpu"), requesting("memory"), json!([]));
    assert!(native.await.as_array().is_none_or(Vec::is_empty));

    let other = json!({"key": "foo", "operator": "Equal", "value": "bar", "effect": "NoSchedule"});
    let both = tolerations(
        "both",
        requesting("example.com/device-pq"),
        requesting("example.com/device-ab"),
        json!([other]),
    );
    assert_eq!(
        both.await,
        json!([
            other,
            exists("example.com/device-ab"),
            exists("example.com/device-pq"),
        ])
    );

    let present = tolerations(
        "present",
        requesting("example.com/device-ab"),
        json!({}),
        json!([exists("example.com/device-ab"), other]),
    );
    assert_eq!(
        present.await,
        json!([exists("example.com/device-ab"), other])
    );
}

#[tokio::test]
async fn missing_namespaces_are_provided_or_refused() {
    let body = || json!({"metadata": {"name": "c"}});
    let f = Fixture::new(vec![
        Step::asynchronous(NamespaceAutoProvision),
        Step::sync(NamespaceLifecycle),
    ])
    .await;
    for _ in 0..2 {
        f.create(
            &CONFIGMAPS,
            Some("fresh"),
            json!({"metadata": {"generateName": "c-"}}),
        )
        .await
        .unwrap();
    }
    let namespace = f
        .registry
        .get(&ResourceScope::all(NAMESPACES.clone()).object("fresh"));
    assert!(namespace.is_ok());
    let namespace = json!({"metadata": {"name": "other"}});
    f.create(&NAMESPACES, None, namespace).await.unwrap();

    let f = Fixture::new(vec![Step::sync(NamespaceExists)]).await;
    f.create(&CONFIGMAPS, Some("default"), body())
        .await
        .unwrap();
    let refused = f
        .create(&CONFIGMAPS, Some("missing"), body())
        .await
        .unwrap_err();
    assert_eq!(refused.code, 404);
    assert_eq!(refused.message, "namespaces \"missing\" not found");
}

/// Refuses everything in the validating phase and takes no part in the other.
struct Judge;

impl Plugin for Judge {
    fn name(&self) -> &'static str {
        "Judge"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        Err(request.forbidden(object, "judged"))
    }
}

#[tokio::test]
async fn plugins_and_phases_are_counted() {
    let f = Fixture::new(vec![Step::sync(Judge)]).await;
    let body = json!({"metadata": {"name": "a"}});
    let refused = f.create(&CONFIGMAPS, Some("default"), body).await;
    assert_eq!(refused.unwrap_err().code, 403);

    let document = super::webhook_tests::metrics_of(&f).await;
    let counts = |kind: &str| {
        let name = format!("apiserver_admission_{kind}_admission_duration_seconds_count");
        let samples = v8s_metrics::parse(&document).map(Result::unwrap);
        samples
            .filter(|sample| sample.name == name)
            .collect::<Vec<_>>()
    };
    let calls: Vec<_> = counts("controller")
        .iter()
        .filter(|sample| sample.label("name") == Some("Judge"))
        .map(|sample| {
            let label = |name| sample.label(name).unwrap().to_owned();
            let labels = [label("type"), label("operation"), label("rejected")];
            (labels, sample.value)
        })
        .collect();
    let refusal = ["validate", "CREATE", "true"].map(str::to_owned);
    assert_eq!(calls, [(refusal, 1.0)]);
    for (phase, rejected) in [("admit", "false"), ("validate", "true")] {
        let counted = counts("step").iter().any(|sample| {
            sample.label("type") == Some(phase)
                && sample.label("operation") == Some("CREATE")
                && sample.label("rejected") == Some(rejected)
                && sample.value >= 1.0
        });
        assert!(counted, "{phase}");
    }
}
