use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{Value, json};
use v8s_api::client::fake::FakeClient;
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, ListWatchEvent, Object, ObjectList, Patch,
    Result, WatchOptions, WatchStream, WriteOptions,
};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::status::Status;

use super::*;
use crate::framework::resource::EVENTS;
use crate::framework::testing::{FakeClock, Harness, metric};

const SKIP_LOCAL: &str = "pv-testing-skip-local-store";

/// The API with the claims and volumes hidden from the informers, so that a test decides
/// what the controller's caches hold.
struct Gate(Arc<FakeClient>);

fn gated(scope: &ResourceScope) -> bool {
    scope.gvr == PERSISTENT_VOLUMES || scope.gvr == PERSISTENT_VOLUME_CLAIMS
}

impl Client for Gate {
    fn get<'a>(&'a self, target: &'a ResourceRef) -> BoxFuture<'a, Result<Object>> {
        self.0.get(target)
    }

    fn list<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a ListOptions,
    ) -> BoxFuture<'a, Result<ObjectList>> {
        if gated(scope) {
            return Box::pin(std::future::ready(Err(Status::bad_request("gated"))));
        }
        self.0.list(scope, options)
    }

    fn watch<'a>(
        &'a self,
        scope: &'a ResourceScope,
        options: &'a WatchOptions,
    ) -> BoxFuture<'a, Result<WatchStream>> {
        self.0.watch(scope, options)
    }

    fn create<'a>(
        &'a self,
        scope: &'a ResourceScope,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        self.0.create(scope, body, options)
    }

    fn create_subresource<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Bytes>> {
        self.0.create_subresource(target, body, options)
    }

    fn update<'a>(
        &'a self,
        target: &'a ResourceRef,
        body: Bytes,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        self.0.update(target, body, options)
    }

    fn patch<'a>(
        &'a self,
        target: &'a ResourceRef,
        patch: Patch,
        options: &'a WriteOptions,
    ) -> BoxFuture<'a, Result<Object>> {
        self.0.patch(target, patch, options)
    }

    fn delete<'a>(
        &'a self,
        target: &'a ResourceRef,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<Option<Object>>> {
        self.0.delete(target, options)
    }

    fn delete_collection<'a>(
        &'a self,
        scope: &'a ResourceScope,
        selection: &'a ListOptions,
        options: &'a DeleteOptions,
    ) -> BoxFuture<'a, Result<()>> {
        self.0.delete_collection(scope, selection, options)
    }
}

#[derive(Clone)]
struct V {
    name: &'static str,
    capacity: &'static str,
    claim_uid: &'static str,
    claim_name: &'static str,
    phase: &'static str,
    policy: &'static str,
    class: &'static str,
    annotations: BTreeMap<&'static str, &'static str>,
    labelled: bool,
    mode: &'static str,
    attributes_class: Option<&'static str>,
    message: Option<&'static str>,
    csi: bool,
}

#[derive(Clone)]
struct C {
    name: &'static str,
    uid: &'static str,
    capacity: &'static str,
    volume: &'static str,
    phase: &'static str,
    class: Option<&'static str>,
    annotations: BTreeMap<&'static str, &'static str>,
    selecting: bool,
    mode: &'static str,
    modes: &'static [&'static str],
    attributes_class: Option<&'static str>,
    status_attributes_class: Option<&'static str>,
    status_capacity: Option<&'static str>,
}

fn marks(annotations: &[&'static str]) -> BTreeMap<&'static str, &'static str> {
    annotations
        .iter()
        .filter(|a| !a.is_empty())
        .map(|a| (*a, "yes"))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn v(
    name: &'static str,
    capacity: &'static str,
    claim_uid: &'static str,
    claim_name: &'static str,
    phase: &'static str,
    policy: &'static str,
    class: &'static str,
    annotations: &[&'static str],
) -> V {
    V {
        name,
        capacity,
        claim_uid,
        claim_name,
        phase,
        policy,
        class,
        annotations: marks(annotations),
        labelled: false,
        mode: "Filesystem",
        attributes_class: None,
        message: None,
        csi: false,
    }
}

fn c(
    name: &'static str,
    uid: &'static str,
    capacity: &'static str,
    volume: &'static str,
    phase: &'static str,
    class: Option<&'static str>,
    annotations: &[&'static str],
) -> C {
    C {
        name,
        uid,
        capacity,
        volume,
        phase,
        class,
        annotations: marks(annotations),
        selecting: false,
        mode: "Filesystem",
        modes: &["ReadWriteOnce", "ReadOnlyMany"],
        attributes_class: None,
        status_attributes_class: None,
        status_capacity: None,
    }
}

fn each<T>(mut items: Vec<T>, change: impl Fn(&mut T)) -> Vec<T> {
    items.iter_mut().for_each(change);
    items
}

fn labelled(volumes: Vec<V>) -> Vec<V> {
    each(volumes, |v| v.labelled = true)
}

fn selecting(claims: Vec<C>) -> Vec<C> {
    each(claims, |c| c.selecting = true)
}

fn volume_mode(mode: &'static str, volumes: Vec<V>) -> Vec<V> {
    each(volumes, |v| v.mode = mode)
}

fn claim_mode(mode: &'static str, claims: Vec<C>) -> Vec<C> {
    each(claims, |c| c.mode = mode)
}

fn with_capacity(capacity: &'static str, claims: Vec<C>) -> Vec<C> {
    each(claims, |c| c.status_capacity = Some(capacity))
}

fn volume_vac(class: &'static str, volumes: Vec<V>) -> Vec<V> {
    each(volumes, |v| v.attributes_class = Some(class))
}

fn claim_vac(class: Option<&'static str>, claims: Vec<C>) -> Vec<C> {
    each(claims, |c| c.attributes_class = class)
}

fn status_vac(class: Option<&'static str>, claims: Vec<C>) -> Vec<C> {
    each(claims, |c| c.status_attributes_class = class)
}

fn annotated(key: &'static str, value: &'static str, claims: Vec<C>) -> Vec<C> {
    each(claims, |c| {
        c.annotations.insert(key, value);
    })
}

fn volume_annotated(key: &'static str, value: &'static str, volumes: Vec<V>) -> Vec<V> {
    each(volumes, |v| {
        v.annotations.insert(key, value);
    })
}

fn with_message(message: &'static str, volumes: Vec<V>) -> Vec<V> {
    each(volumes, |v| v.message = Some(message))
}

fn access_modes(modes: &'static [&'static str], claims: Vec<C>) -> Vec<C> {
    each(claims, |c| c.modes = modes)
}

fn csi(mut volume: V) -> V {
    volume.csi = true;
    volume
}

fn test_labels() -> Value {
    json!({"foo": "true", "bar": "false"})
}

/// Maps the claim UIDs a table names to the ones the API gave out.
type Uids = HashMap<&'static str, String>;

fn real_uid(uids: &Uids, uid: &'static str) -> String {
    uids.get(uid).cloned().unwrap_or_else(|| uid.to_owned())
}

fn volume_json(v: &V, uids: &Uids) -> Value {
    let mut volume = json!({
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": v.name},
        "spec": {
            "capacity": {"storage": v.capacity},
            "accessModes": ["ReadWriteOnce", "ReadOnlyMany"],
            "persistentVolumeReclaimPolicy": v.policy,
            "storageClassName": v.class,
            "volumeMode": v.mode,
        },
        "status": {"phase": v.phase},
    });
    if v.csi {
        volume["spec"]["csi"] = json!({"driver": "pd.csi.storage.gke.io", "volumeHandle": "h"});
    } else {
        volume["spec"]["gcePersistentDisk"] = json!({});
    }
    if !v.claim_name.is_empty() {
        volume["spec"]["claimRef"] = json!({
            "kind": "PersistentVolumeClaim", "apiVersion": "v1",
            "namespace": "default", "name": v.claim_name,
        });
        let uid = real_uid(uids, v.claim_uid);
        if !uid.is_empty() {
            volume["spec"]["claimRef"]["uid"] = uid.into();
        }
    }
    if !v.annotations.is_empty() {
        volume["metadata"]["annotations"] = json!(v.annotations);
    }
    if v.labelled {
        volume["metadata"]["labels"] = test_labels();
    }
    if let Some(class) = v.attributes_class {
        volume["spec"]["volumeAttributesClassName"] = class.into();
    }
    if let Some(message) = v.message {
        volume["status"]["message"] = message.into();
    }
    volume
}

fn claim_json(c: &C, uid: &str) -> Value {
    let mut claim = json!({
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": c.name, "namespace": "default", "uid": uid, "resourceVersion": "1"},
        "spec": {
            "accessModes": c.modes,
            "resources": {"requests": {"storage": c.capacity}},
            "volumeMode": c.mode,
        },
        "status": {"phase": c.phase},
    });
    if !c.volume.is_empty() {
        claim["spec"]["volumeName"] = c.volume.into();
    }
    if let Some(class) = c.class {
        claim["spec"]["storageClassName"] = class.into();
    }
    if !c.annotations.is_empty() {
        claim["metadata"]["annotations"] = json!(c.annotations);
    }
    if c.selecting {
        claim["spec"]["selector"] = json!({"matchLabels": test_labels()});
    }
    if let Some(class) = c.attributes_class {
        claim["spec"]["volumeAttributesClassName"] = class.into();
    }
    if c.phase == "Bound" {
        claim["status"]["accessModes"] = json!(c.modes);
        claim["status"]["capacity"] = json!({"storage": c.status_capacity.unwrap_or(c.capacity)});
        if let Some(class) = c.attributes_class {
            claim["status"]["currentVolumeAttributesClassName"] = class.into();
        }
    }
    if let Some(class) = c.status_attributes_class {
        claim["status"]["currentVolumeAttributesClassName"] = class.into();
    }
    claim
}

/// What a test compares of an object: everything the controller decides.
fn essence(mut object: Value) -> Value {
    let mut metadata = json!({"name": object["metadata"]["name"]});
    for field in ["annotations", "labels"] {
        if let Some(value) = object["metadata"].get(field) {
            metadata[field] = value.clone();
        }
    }
    if let Some(reference) = object["spec"]["claimRef"].as_object_mut() {
        reference.remove("resourceVersion");
    }
    json!({"metadata": metadata, "spec": object["spec"], "status": object["status"]})
}

enum Call {
    Claim,
    ClaimError,
    Volume,
}

struct Case {
    name: &'static str,
    initial_volumes: Vec<V>,
    expected_volumes: Vec<V>,
    initial_claims: Vec<C>,
    expected_claims: Vec<C>,
    events: &'static [&'static str],
    call: Call,
}

fn class(name: &str, provisioner: &str, mode: &str) -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
        "metadata": {"name": name},
        "provisioner": provisioner,
        "volumeBindingMode": mode,
    })
}

fn pod(name: &str, claim: &str, phase: &str) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"volumes": [{"name": "vol1", "persistentVolumeClaim": {"claimName": claim}}]},
        "status": {"phase": phase},
    })
}

async fn create(client: &FakeClient, scope: ResourceScope, body: &Value) -> Object {
    client
        .create(
            &scope,
            Bytes::from(body.to_string()),
            &WriteOptions::default(),
        )
        .await
        .unwrap()
}

async fn list(client: &FakeClient, scope: ResourceScope) -> Vec<Value> {
    let objects = client.list(&scope, &ListOptions::default()).await.unwrap();
    objects.items.iter().map(|o| o.decode().unwrap()).collect()
}

async fn run_case(case: &Case) {
    let client = Arc::new(FakeClient::new());
    let ctx = Arc::new(Context::new(
        Arc::new(Gate(client.clone())),
        Arc::new(FakeClock::new()),
    ));
    let binder = PvBinder::new(&ctx);
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let background = ctx.clone();
    let running = tokio::spawn(async move { background.run(shutdown).await });

    let classes = ResourceScope::all(STORAGE_CLASSES.clone());
    for (name, provisioner, mode) in [
        (
            "wait",
            "kubernetes.io/no-provisioner",
            "WaitForFirstConsumer",
        ),
        ("external", "vendor.com/my-volume", "Immediate"),
        (
            "external-wait",
            "vendor.com/my-volume-wait",
            "WaitForFirstConsumer",
        ),
        ("unknown-internal", "kubernetes.io/unknown", "Immediate"),
    ] {
        create(&client, classes.clone(), &class(name, provisioner, mode)).await;
    }
    let pods = ResourceScope::namespaced(PODS.clone(), "default");
    for (name, claim, phase) in [
        ("runningPod", "runningClaim", "Running"),
        ("pendingPod", "pendingClaim", "Pending"),
        ("completedPod", "completedClaim", "Succeeded"),
    ] {
        create(&client, pods.clone(), &pod(name, claim, phase)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let claims = ResourceScope::namespaced(PERSISTENT_VOLUME_CLAIMS.clone(), "default");
    let mut uids = Uids::new();
    for (at, claim) in case.initial_claims.iter().enumerate() {
        let local = !claim.annotations.contains_key(SKIP_LOCAL);
        let shadowed = case.initial_claims[at + 1..]
            .iter()
            .any(|c| c.name == claim.name);
        let object = if shadowed {
            // Only the caches know this one: the API holds its successor.
            let body = claim_json(claim, claim.uid);
            Object::from_bytes(Bytes::from(body.to_string())).unwrap()
        } else {
            let object = create(&client, claims.clone(), &claim_json(claim, "")).await;
            uids.insert(claim.uid, object.meta.uid.to_string());
            object
        };
        if local {
            binder.claims.apply(ListWatchEvent::Apply(object));
        }
    }
    let volumes = ResourceScope::all(PERSISTENT_VOLUMES.clone());
    for volume in &case.initial_volumes {
        let object = create(&client, volumes.clone(), &volume_json(volume, &uids)).await;
        binder.volumes.apply(ListWatchEvent::Apply(object));
    }

    let result = match case.call {
        Call::Claim | Call::ClaimError => {
            let key = ObjectKey::new("default", case.initial_claims[0].name);
            binder.sync_claim(&key).await
        }
        Call::Volume => binder.sync_volume(case.initial_volumes[0].name).await,
    };
    match case.call {
        Call::ClaimError => assert!(result.is_err(), "{}: sync succeeded", case.name),
        _ => result.unwrap_or_else(|error| panic!("{}: {error}", case.name)),
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let actual: Vec<Value> = list(&client, volumes)
        .await
        .into_iter()
        .map(essence)
        .collect();
    let mut expected: Vec<Value> = case
        .expected_volumes
        .iter()
        .map(|v| essence(volume_json(v, &uids)))
        .collect();
    expected.sort_by_key(|volume| volume["metadata"]["name"].as_str().map(str::to_owned));
    assert_eq!(actual, expected, "{}: volumes", case.name);

    let actual: Vec<Value> = list(&client, claims)
        .await
        .into_iter()
        .map(essence)
        .collect();
    let expected: Vec<Value> = case
        .expected_claims
        .iter()
        .map(|c| essence(claim_json(c, "")))
        .collect();
    assert_eq!(actual, expected, "{}: claims", case.name);

    let mut events = list(&client, ResourceScope::all(EVENTS.clone())).await;
    events.sort_by_key(|e| {
        e["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
    });
    let events: Vec<String> = events
        .iter()
        .map(|e| {
            format!(
                "{} {}",
                e["type"].as_str().unwrap(),
                e["reason"].as_str().unwrap()
            )
        })
        .collect();
    // As upstream: what is expected must come first; further events are not judged.
    let judged = &events[..events.len().min(case.events.len())];
    assert_eq!(
        judged, case.events,
        "{}: events (all: {events:?})",
        case.name
    );

    stop.send_replace(true);
    running.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn single_sync_table() {
    let mut failed = Vec::new();
    for case in cases() {
        let name = case.name;
        if tokio::spawn(async move { run_case(&case).await })
            .await
            .is_err()
        {
            failed.push(name);
        }
    }
    assert!(failed.is_empty(), "failed cases: {failed:#?}");
}

fn first<T: Clone>(items: &[T]) -> T {
    items[0].clone()
}

/// Lets the controller run on live caches until it has nothing left to do.
async fn converge(volumes: &[V], claims: &[C]) -> (Vec<Value>, Vec<Value>, Uids) {
    let mut harness = Harness::new();
    harness.start(PvBinder::new(&harness.ctx));
    let mut uids = Uids::new();
    for claim in claims {
        let created = harness
            .create(&PERSISTENT_VOLUME_CLAIMS, "default", &claim_json(claim, ""))
            .await;
        uids.insert(claim.uid, created.meta.uid.to_string());
    }
    for volume in volumes {
        harness
            .create(&PERSISTENT_VOLUMES, "", &volume_json(volume, &uids))
            .await;
    }
    harness.advance(Duration::from_secs(60)).await;
    let volumes = harness.list_as(&PERSISTENT_VOLUMES, "").await;
    let claims = harness.list_as(&PERSISTENT_VOLUME_CLAIMS, "default").await;
    harness.stop().await;
    (
        volumes.into_iter().map(essence).collect(),
        claims.into_iter().map(essence).collect(),
        uids,
    )
}

#[tokio::test(start_paused = true)]
async fn repeated_syncs_bind_a_pending_volume() {
    let volumes = [v("volume10-1", "1Gi", "", "", "Pending", "Retain", "", &[])];
    let claims = [c("claim10-1", "uid10-1", "1Gi", "", "Pending", None, &[])];
    let (actual_volumes, actual_claims, uids) = converge(&volumes, &claims).await;
    let volume = v(
        "volume10-1",
        "1Gi",
        "uid10-1",
        "claim10-1",
        "Bound",
        "Retain",
        "",
        &[BOUND_BY_CONTROLLER],
    );
    assert_eq!(actual_volumes, [essence(volume_json(&volume, &uids))]);
    let claim = c(
        "claim10-1",
        "uid10-1",
        "1Gi",
        "volume10-1",
        "Bound",
        None,
        &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
    );
    assert_eq!(actual_claims, [essence(claim_json(&claim, ""))]);
}

#[tokio::test(start_paused = true)]
async fn a_second_volume_bound_to_the_same_claim_is_freed() {
    let bound = |name| {
        v(
            name,
            "1Gi",
            "uid10-2",
            "claim10-2",
            "Bound",
            "Retain",
            "",
            &[BOUND_BY_CONTROLLER],
        )
    };
    let volumes = [bound("volume10-2-1"), bound("volume10-2-2")];
    let claim = c(
        "claim10-2",
        "uid10-2",
        "1Gi",
        "volume10-2-1",
        "Bound",
        None,
        &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
    );
    let (actual_volumes, actual_claims, uids) =
        converge(&volumes, std::slice::from_ref(&claim)).await;
    let freed = v(
        "volume10-2-2",
        "1Gi",
        "",
        "",
        "Available",
        "Retain",
        "",
        &[],
    );
    assert_eq!(
        actual_volumes,
        [
            essence(volume_json(&first(&volumes), &uids)),
            essence(volume_json(&freed, &uids)),
        ]
    );
    assert_eq!(actual_claims, [essence(claim_json(&claim, ""))]);
}

#[tokio::test(start_paused = true)]
async fn an_externally_provisioned_volume_is_bound() {
    let mut harness = Harness::new();
    harness.start(PvBinder::new(&harness.ctx));
    harness
        .create(
            &STORAGE_CLASSES,
            "",
            &class("external", "vendor.com/my-volume", "Immediate"),
        )
        .await;
    let claim = c(
        "claim12-4",
        "uid12-4",
        "1Gi",
        "",
        "Pending",
        Some("external"),
        &[],
    );
    let created = harness
        .create(
            &PERSISTENT_VOLUME_CLAIMS,
            "default",
            &claim_json(&claim, ""),
        )
        .await;
    harness.settle().await;
    let waiting: Value = harness
        .get(&PERSISTENT_VOLUME_CLAIMS, "default", "claim12-4")
        .await;
    assert_eq!(
        waiting["metadata"]["annotations"][STORAGE_PROVISIONER],
        "vendor.com/my-volume"
    );
    assert_eq!(
        waiting["metadata"]["annotations"][BETA_STORAGE_PROVISIONER],
        "vendor.com/my-volume"
    );
    assert!(
        harness
            .events()
            .await
            .iter()
            .any(|(reason, _)| reason == "ExternalProvisioning")
    );

    // What the external provisioner does.
    let uids = Uids::from([("uid12-4", created.meta.uid.to_string())]);
    let provisioned = volume_annotated(
        PROVISIONED_BY,
        "vendor.com/my-volume",
        vec![csi(v(
            "pvc-uid12-4",
            "1Gi",
            "uid12-4",
            "claim12-4",
            "Pending",
            "Delete",
            "external",
            &[],
        ))],
    );
    harness
        .create(
            &PERSISTENT_VOLUMES,
            "",
            &volume_json(&provisioned[0], &uids),
        )
        .await;
    harness.advance(Duration::from_secs(1)).await;
    let bound: Value = harness
        .get(&PERSISTENT_VOLUME_CLAIMS, "default", "claim12-4")
        .await;
    assert_eq!(bound["status"]["phase"], "Bound");
    assert_eq!(bound["spec"]["volumeName"], "pvc-uid12-4");
    let volume: Value = harness.get(&PERSISTENT_VOLUMES, "", "pvc-uid12-4").await;
    assert_eq!(volume["status"]["phase"], "Bound");

    // Deleting the claim releases the volume to the external provisioner.
    harness
        .delete(&PERSISTENT_VOLUME_CLAIMS, "default", "claim12-4")
        .await;
    harness.advance(Duration::from_secs(1)).await;
    let volume: Value = harness.get(&PERSISTENT_VOLUMES, "", "pvc-uid12-4").await;
    assert_eq!(volume["status"]["phase"], "Released");
    harness.stop().await;
}

fn measured(name: &str, plugin: &str, operation: &str) -> f64 {
    let labels = [("plugin_name", plugin), ("operation_name", operation)];
    metric(&metrics::METRICS, name, &labels)
}

#[tokio::test(start_paused = true)]
async fn provisioning_and_deleting_a_volume_are_measured_to_their_end() {
    const PLUGIN: &str = "timed.example.com";
    let count =
        |operation: &str| measured("volume_operation_total_seconds_count", PLUGIN, operation);
    let sum = |operation: &str| measured("volume_operation_total_seconds_sum", PLUGIN, operation);
    let mut harness = Harness::new();
    harness.start(PvBinder::new(&harness.ctx));
    harness
        .create(&STORAGE_CLASSES, "", &class("timed", PLUGIN, "Immediate"))
        .await;
    let claim = c("claim", "uid", "1Gi", "", "Pending", Some("timed"), &[]);
    let claim = harness
        .create(
            &PERSISTENT_VOLUME_CLAIMS,
            "default",
            &claim_json(&claim, ""),
        )
        .await;
    harness.advance(Duration::from_secs(3)).await;
    assert_eq!(count("provision").to_string(), "0");

    let uids = Uids::from([("uid", claim.meta.uid.to_string())]);
    let volume = v(
        "volume",
        "1Gi",
        "uid",
        "claim",
        "Pending",
        "Delete",
        "timed",
        &[],
    );
    harness
        .create(&PERSISTENT_VOLUMES, "", &volume_json(&csi(volume), &uids))
        .await;
    harness.advance(Duration::from_secs(20)).await;
    assert_eq!(count("provision").to_string(), "1");
    assert!(sum("provision") >= 3.0);

    harness
        .delete(&PERSISTENT_VOLUME_CLAIMS, "default", "claim")
        .await;
    harness.advance(Duration::from_secs(2)).await;
    assert_eq!(count("delete").to_string(), "0");
    harness.delete(&PERSISTENT_VOLUMES, "", "volume").await;
    harness.settle().await;
    assert_eq!(count("delete").to_string(), "1");
    assert!(sum("delete") >= 2.0);
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_step_of_an_operation_is_counted() {
    const PLUGIN: &str = "failing.example.com";
    let harness = Harness::new();
    let binder = PvBinder::new(&harness.ctx);
    harness
        .create(&STORAGE_CLASSES, "", &class("failing", PLUGIN, "Immediate"))
        .await;
    harness.settle().await;
    // Only the cache knows the claim, so writing it fails.
    let claim = c("claim", "uid", "1Gi", "", "Pending", Some("failing"), &[]);
    let body = claim_json(&claim, "uid").to_string();
    let object = Object::from_bytes(Bytes::from(body)).unwrap();
    binder.claims.apply(ListWatchEvent::Apply(object));
    let key = ObjectKey::new("default", "claim");
    binder.sync_claim(&key).await.unwrap_err();
    assert_eq!(
        measured("volume_operation_errors_total", PLUGIN, "provision").to_string(),
        "1"
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_claim_without_a_class_gets_the_newest_default() {
    let mut harness = Harness::new();
    harness.start(PvBinder::new(&harness.ctx));
    for name in ["older", "newer"] {
        let mut default = class(name, "vendor.com/my-volume", "Immediate");
        default["metadata"]["annotations"] = json!({DEFAULT_CLASS: "true"});
        harness.create(&STORAGE_CLASSES, "", &default).await;
        harness.advance(Duration::from_secs(2)).await;
    }
    let claim = c("claim", "uid", "1Gi", "", "Pending", None, &[]);
    harness
        .create(
            &PERSISTENT_VOLUME_CLAIMS,
            "default",
            &claim_json(&claim, ""),
        )
        .await;
    harness.advance(Duration::from_secs(1)).await;
    let claim: Value = harness
        .get(&PERSISTENT_VOLUME_CLAIMS, "default", "claim")
        .await;
    assert_eq!(claim["spec"]["storageClassName"], "newer");
    assert_eq!(
        claim["metadata"]["annotations"][STORAGE_PROVISIONER],
        "vendor.com/my-volume"
    );
    harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_delayed_claim_names_the_pods_it_waits_for() {
    let mut harness = Harness::new();
    harness.start(PvBinder::new(&harness.ctx));
    harness
        .create(
            &STORAGE_CLASSES,
            "",
            &class("wait", "vendor.com/my-volume", "WaitForFirstConsumer"),
        )
        .await;
    harness
        .create(&PODS, "default", &pod("consumer", "claim", "Pending"))
        .await;
    harness.settle().await;
    let claim = c("claim", "uid", "1Gi", "", "Pending", Some("wait"), &[]);
    harness
        .create(
            &PERSISTENT_VOLUME_CLAIMS,
            "default",
            &claim_json(&claim, ""),
        )
        .await;
    harness.settle().await;
    assert_eq!(
        harness.events().await,
        [(
            "WaitForPodScheduled".to_owned(),
            "waiting for pod consumer to be scheduled".to_owned()
        )]
    );
    harness.stop().await;
}
fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "1-1 - successful bind",
            initial_volumes: vec![v(
                "volume1-1",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume1-1",
                "1Gi",
                "uid1-1",
                "claim1-1",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c("claim1-1", "uid1-1", "1Gi", "", "Pending", None, &[])],
            expected_claims: vec![c(
                "claim1-1",
                "uid1-1",
                "1Gi",
                "volume1-1",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-2 - noop",
            initial_volumes: vec![v(
                "volume1-2",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume1-2",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c("claim1-2", "uid1-2", "10Gi", "", "Pending", None, &[])],
            expected_claims: vec![c("claim1-2", "uid1-2", "10Gi", "", "Pending", None, &[])],
            events: &["Normal FailedBinding"],
            call: Call::Claim,
        },
        Case {
            name: "1-3 - reset to Pending",
            initial_volumes: vec![v(
                "volume1-3",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume1-3",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c("claim1-3", "uid1-3", "10Gi", "", "Bound", None, &[])],
            expected_claims: vec![c("claim1-3", "uid1-3", "10Gi", "", "Pending", None, &[])],
            events: &["Normal FailedBinding"],
            call: Call::Claim,
        },
        Case {
            name: "1-4 - smallest volume",
            initial_volumes: vec![
                v(
                    "volume1-4_1",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
                v("volume1-4_2", "1Gi", "", "", "Available", "Retain", "", &[]),
            ],
            expected_volumes: vec![
                v(
                    "volume1-4_1",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
                v(
                    "volume1-4_2",
                    "1Gi",
                    "uid1-4",
                    "claim1-4",
                    "Bound",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                ),
            ],
            initial_claims: vec![c("claim1-4", "uid1-4", "1Gi", "", "Pending", None, &[])],
            expected_claims: vec![c(
                "claim1-4",
                "uid1-4",
                "1Gi",
                "volume1-4_2",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-5 - prebound volume by name - success",
            initial_volumes: vec![
                v(
                    "volume1-5_1",
                    "10Gi",
                    "",
                    "claim1-5",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
                v("volume1-5_2", "1Gi", "", "", "Available", "Retain", "", &[]),
            ],
            expected_volumes: vec![
                v(
                    "volume1-5_1",
                    "10Gi",
                    "uid1-5",
                    "claim1-5",
                    "Bound",
                    "Retain",
                    "",
                    &[],
                ),
                v("volume1-5_2", "1Gi", "", "", "Available", "Retain", "", &[]),
            ],
            initial_claims: vec![c("claim1-5", "uid1-5", "1Gi", "", "Pending", None, &[])],
            expected_claims: with_capacity(
                "10Gi",
                vec![c(
                    "claim1-5",
                    "uid1-5",
                    "1Gi",
                    "volume1-5_1",
                    "Bound",
                    None,
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-6 - prebound volume by UID - success",
            initial_volumes: vec![
                v(
                    "volume1-6_1",
                    "10Gi",
                    "uid1-6",
                    "claim1-6",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
                v("volume1-6_2", "1Gi", "", "", "Available", "Retain", "", &[]),
            ],
            expected_volumes: vec![
                v(
                    "volume1-6_1",
                    "10Gi",
                    "uid1-6",
                    "claim1-6",
                    "Bound",
                    "Retain",
                    "",
                    &[],
                ),
                v("volume1-6_2", "1Gi", "", "", "Available", "Retain", "", &[]),
            ],
            initial_claims: vec![c("claim1-6", "uid1-6", "1Gi", "", "Pending", None, &[])],
            expected_claims: with_capacity(
                "10Gi",
                vec![c(
                    "claim1-6",
                    "uid1-6",
                    "1Gi",
                    "volume1-6_1",
                    "Bound",
                    None,
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-7 - prebound volume to different claim",
            initial_volumes: vec![v(
                "volume1-7",
                "10Gi",
                "uid1-777",
                "claim1-7",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume1-7",
                "10Gi",
                "uid1-777",
                "claim1-7",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c("claim1-7", "uid1-7", "1Gi", "", "Pending", None, &[])],
            expected_claims: vec![c("claim1-7", "uid1-7", "1Gi", "", "Pending", None, &[])],
            events: &["Normal FailedBinding"],
            call: Call::Claim,
        },
        Case {
            name: "1-8 - complete bind after crash - PV bound",
            initial_volumes: vec![v(
                "volume1-8",
                "1Gi",
                "uid1-8",
                "claim1-8",
                "Available",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            expected_volumes: vec![v(
                "volume1-8",
                "1Gi",
                "uid1-8",
                "claim1-8",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c("claim1-8", "uid1-8", "1Gi", "", "Pending", None, &[])],
            expected_claims: vec![c(
                "claim1-8",
                "uid1-8",
                "1Gi",
                "volume1-8",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-9 - complete bind after crash - PV status saved",
            initial_volumes: vec![v(
                "volume1-9",
                "1Gi",
                "uid1-9",
                "claim1-9",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            expected_volumes: vec![v(
                "volume1-9",
                "1Gi",
                "uid1-9",
                "claim1-9",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c("claim1-9", "uid1-9", "1Gi", "", "Pending", None, &[])],
            expected_claims: vec![c(
                "claim1-9",
                "uid1-9",
                "1Gi",
                "volume1-9",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-10 - complete bind after crash - PVC bound",
            initial_volumes: vec![v(
                "volume1-10",
                "1Gi",
                "uid1-10",
                "claim1-10",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            expected_volumes: vec![v(
                "volume1-10",
                "1Gi",
                "uid1-10",
                "claim1-10",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c(
                "claim1-10",
                "uid1-10",
                "1Gi",
                "volume1-10",
                "Pending",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            expected_claims: vec![c(
                "claim1-10",
                "uid1-10",
                "1Gi",
                "volume1-10",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-11 - bind when selector matches",
            initial_volumes: labelled(vec![v(
                "volume1-1",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )]),
            expected_volumes: labelled(vec![v(
                "volume1-1",
                "1Gi",
                "uid1-1",
                "claim1-1",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )]),
            initial_claims: selecting(vec![c(
                "claim1-1",
                "uid1-1",
                "1Gi",
                "",
                "Pending",
                None,
                &[],
            )]),
            expected_claims: selecting(vec![c(
                "claim1-1",
                "uid1-1",
                "1Gi",
                "volume1-1",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )]),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-12 - do not bind when selector does not match",
            initial_volumes: vec![v(
                "volume1-1",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume1-1",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: selecting(vec![c(
                "claim1-1",
                "uid1-1",
                "1Gi",
                "",
                "Pending",
                None,
                &[],
            )]),
            expected_claims: selecting(vec![c(
                "claim1-1",
                "uid1-1",
                "1Gi",
                "",
                "Pending",
                None,
                &[],
            )]),
            events: &["Normal FailedBinding"],
            call: Call::Claim,
        },
        Case {
            name: "1-13 - delayed binding",
            initial_volumes: vec![v(
                "volume1-1",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "wait",
                &[],
            )],
            expected_volumes: vec![v(
                "volume1-1",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "wait",
                &[],
            )],
            initial_claims: vec![c(
                "claim1-1",
                "uid1-1",
                "1Gi",
                "",
                "Pending",
                Some("wait"),
                &[],
            )],
            expected_claims: vec![c(
                "claim1-1",
                "uid1-1",
                "1Gi",
                "",
                "Pending",
                Some("wait"),
                &[],
            )],
            events: &["Normal WaitForFirstConsumer"],
            call: Call::Claim,
        },
        Case {
            name: "1-14 - successful prebound PV",
            initial_volumes: vec![v(
                "volume1-1",
                "1Gi",
                "",
                "claim1-1",
                "Available",
                "Retain",
                "wait",
                &[],
            )],
            expected_volumes: vec![v(
                "volume1-1",
                "1Gi",
                "uid1-1",
                "claim1-1",
                "Bound",
                "Retain",
                "wait",
                &[],
            )],
            initial_claims: vec![c(
                "claim1-1",
                "uid1-1",
                "1Gi",
                "",
                "Pending",
                Some("wait"),
                &[],
            )],
            expected_claims: vec![c(
                "claim1-1",
                "uid1-1",
                "1Gi",
                "volume1-1",
                "Bound",
                Some("wait"),
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-15 - successful prebound PVC",
            initial_volumes: vec![
                v(
                    "volume1-15_1",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
                v(
                    "volume1-15_2",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
            ],
            expected_volumes: vec![
                v(
                    "volume1-15_1",
                    "10Gi",
                    "uid1-15",
                    "claim1-15",
                    "Bound",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                ),
                v(
                    "volume1-15_2",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
            ],
            initial_claims: vec![c(
                "claim1-15",
                "uid1-15",
                "1Gi",
                "volume1-15_1",
                "Pending",
                None,
                &[],
            )],
            expected_claims: with_capacity(
                "10Gi",
                vec![c(
                    "claim1-15",
                    "uid1-15",
                    "1Gi",
                    "volume1-15_1",
                    "Bound",
                    None,
                    &[BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-16 - successful prebound PVC",
            initial_volumes: vec![v(
                "volume1-16",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume1-16",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: access_modes(
                &["ReadWriteMany"],
                vec![c(
                    "claim1-16",
                    "uid1-16",
                    "1Gi",
                    "volume1-16",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: access_modes(
                &["ReadWriteMany"],
                vec![c(
                    "claim1-16",
                    "uid1-16",
                    "1Gi",
                    "volume1-16",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-17 - skip non-available PV if it's not pre-bind",
            initial_volumes: vec![
                v(
                    "volume1-17-pending",
                    "1Gi",
                    "",
                    "",
                    "Pending",
                    "Retain",
                    "",
                    &[],
                ),
                v(
                    "volume1-17-failed",
                    "1Gi",
                    "",
                    "",
                    "Failed",
                    "Retain",
                    "",
                    &[],
                ),
                v(
                    "volume1-17-released",
                    "1Gi",
                    "",
                    "",
                    "Released",
                    "Retain",
                    "",
                    &[],
                ),
                v("volume1-17-empty", "1Gi", "", "", "", "Retain", "", &[]),
            ],
            expected_volumes: vec![
                v(
                    "volume1-17-pending",
                    "1Gi",
                    "",
                    "",
                    "Pending",
                    "Retain",
                    "",
                    &[],
                ),
                v(
                    "volume1-17-failed",
                    "1Gi",
                    "",
                    "",
                    "Failed",
                    "Retain",
                    "",
                    &[],
                ),
                v(
                    "volume1-17-released",
                    "1Gi",
                    "",
                    "",
                    "Released",
                    "Retain",
                    "",
                    &[],
                ),
                v("volume1-17-empty", "1Gi", "", "", "", "Retain", "", &[]),
            ],
            initial_claims: vec![c("claim1-17", "uid1-17", "1Gi", "", "Pending", None, &[])],
            expected_claims: vec![c("claim1-17", "uid1-17", "1Gi", "", "Pending", None, &[])],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "1-18 - successful pre-bound PV to PVC provisioning",
            initial_volumes: vec![v(
                "volume1-18",
                "1Gi",
                "uid1-18",
                "claim1-18",
                "Available",
                "Retain",
                "wait",
                &[],
            )],
            expected_volumes: vec![v(
                "volume1-18",
                "1Gi",
                "uid1-18",
                "claim1-18",
                "Bound",
                "Retain",
                "wait",
                &[],
            )],
            initial_claims: annotated(
                SELECTED_NODE,
                "node1",
                vec![c(
                    "claim1-18",
                    "uid1-18",
                    "1Gi",
                    "",
                    "Pending",
                    Some("wait"),
                    &[],
                )],
            ),
            expected_claims: annotated(
                SELECTED_NODE,
                "node1",
                vec![c(
                    "claim1-18",
                    "uid1-18",
                    "1Gi",
                    "volume1-18",
                    "Bound",
                    Some("wait"),
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "2-1 - claim prebound to non-existing volume - noop",
            initial_volumes: vec![],
            expected_volumes: vec![],
            initial_claims: vec![c(
                "claim2-1",
                "uid2-1",
                "10Gi",
                "volume2-1",
                "Pending",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim2-1",
                "uid2-1",
                "10Gi",
                "volume2-1",
                "Pending",
                None,
                &[],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "2-2 - claim prebound to non-existing volume - reset status",
            initial_volumes: vec![],
            expected_volumes: vec![],
            initial_claims: vec![c(
                "claim2-2",
                "uid2-2",
                "10Gi",
                "volume2-2",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim2-2",
                "uid2-2",
                "10Gi",
                "volume2-2",
                "Pending",
                None,
                &[],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "2-3 - claim prebound to unbound volume",
            initial_volumes: vec![v(
                "volume2-3",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume2-3",
                "1Gi",
                "uid2-3",
                "claim2-3",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c(
                "claim2-3",
                "uid2-3",
                "1Gi",
                "volume2-3",
                "Pending",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim2-3",
                "uid2-3",
                "1Gi",
                "volume2-3",
                "Bound",
                None,
                &[BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "2-4 - claim prebound to prebound volume by name",
            initial_volumes: vec![v(
                "volume2-4",
                "1Gi",
                "",
                "claim2-4",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume2-4",
                "1Gi",
                "uid2-4",
                "claim2-4",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim2-4",
                "uid2-4",
                "1Gi",
                "volume2-4",
                "Pending",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim2-4",
                "uid2-4",
                "1Gi",
                "volume2-4",
                "Bound",
                None,
                &[BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "2-5 - claim prebound to prebound volume by UID",
            initial_volumes: vec![v(
                "volume2-5",
                "1Gi",
                "uid2-5",
                "claim2-5",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume2-5",
                "1Gi",
                "uid2-5",
                "claim2-5",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim2-5",
                "uid2-5",
                "1Gi",
                "volume2-5",
                "Pending",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim2-5",
                "uid2-5",
                "1Gi",
                "volume2-5",
                "Bound",
                None,
                &[BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "2-6 - claim prebound to already bound volume",
            initial_volumes: vec![v(
                "volume2-6",
                "1Gi",
                "uid2-6_1",
                "claim2-6_1",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume2-6",
                "1Gi",
                "uid2-6_1",
                "claim2-6_1",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim2-6",
                "uid2-6",
                "1Gi",
                "volume2-6",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim2-6",
                "uid2-6",
                "1Gi",
                "volume2-6",
                "Pending",
                None,
                &[],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "2-7 - claim bound by controller to already bound volume",
            initial_volumes: vec![v(
                "volume2-7",
                "1Gi",
                "uid2-7_1",
                "claim2-7_1",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume2-7",
                "1Gi",
                "uid2-7_1",
                "claim2-7_1",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim2-7",
                "uid2-7",
                "1Gi",
                "volume2-7",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER],
            )],
            expected_claims: vec![c(
                "claim2-7",
                "uid2-7",
                "1Gi",
                "volume2-7",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER],
            )],
            events: &[],
            call: Call::ClaimError,
        },
        Case {
            name: "2-8 - claim prebound to unbound volume that does not match the selector",
            initial_volumes: vec![v(
                "volume2-8",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume2-8",
                "1Gi",
                "uid2-8",
                "claim2-8",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: selecting(vec![c(
                "claim2-8",
                "uid2-8",
                "1Gi",
                "volume2-8",
                "Pending",
                None,
                &[],
            )]),
            expected_claims: selecting(vec![c(
                "claim2-8",
                "uid2-8",
                "1Gi",
                "volume2-8",
                "Bound",
                None,
                &[BIND_COMPLETED],
            )]),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "2-9 - claim prebound to unbound volume that size is smaller than requested",
            initial_volumes: vec![v(
                "volume2-9",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume2-9",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim2-9",
                "uid2-9",
                "2Gi",
                "volume2-9",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim2-9",
                "uid2-9",
                "2Gi",
                "volume2-9",
                "Pending",
                None,
                &[],
            )],
            events: &["Warning VolumeMismatch"],
            call: Call::Claim,
        },
        Case {
            name: "2-10 - claim prebound to unbound volume that class is different",
            initial_volumes: vec![v(
                "volume2-10",
                "1Gi",
                "1",
                "",
                "Available",
                "Retain",
                "gold",
                &[],
            )],
            expected_volumes: vec![v(
                "volume2-10",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "gold",
                &[],
            )],
            initial_claims: vec![c(
                "claim2-10",
                "uid2-10",
                "1Gi",
                "volume2-10",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim2-10",
                "uid2-10",
                "1Gi",
                "volume2-10",
                "Pending",
                None,
                &[],
            )],
            events: &["Warning VolumeMismatch"],
            call: Call::Claim,
        },
        Case {
            name: "3-1 - bound claim with missing VolumeName",
            initial_volumes: vec![],
            expected_volumes: vec![],
            initial_claims: vec![c(
                "claim3-1",
                "uid3-1",
                "10Gi",
                "",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            expected_claims: vec![c(
                "claim3-1",
                "uid3-1",
                "10Gi",
                "",
                "Lost",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &["Warning ClaimLost"],
            call: Call::Claim,
        },
        Case {
            name: "3-2 - bound claim with missing volume",
            initial_volumes: vec![],
            expected_volumes: vec![],
            initial_claims: vec![c(
                "claim3-2",
                "uid3-2",
                "10Gi",
                "volume3-2",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            expected_claims: vec![c(
                "claim3-2",
                "uid3-2",
                "10Gi",
                "volume3-2",
                "Lost",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &["Warning ClaimLost"],
            call: Call::Claim,
        },
        Case {
            name: "3-3 - bound claim with unbound volume",
            initial_volumes: vec![v(
                "volume3-3",
                "10Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume3-3",
                "10Gi",
                "uid3-3",
                "claim3-3",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c(
                "claim3-3",
                "uid3-3",
                "10Gi",
                "volume3-3",
                "Pending",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            expected_claims: vec![c(
                "claim3-3",
                "uid3-3",
                "10Gi",
                "volume3-3",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "3-4 - bound claim with prebound volume",
            initial_volumes: vec![v(
                "volume3-4",
                "10Gi",
                "claim3-4-x",
                "claim3-4",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume3-4",
                "10Gi",
                "claim3-4-x",
                "claim3-4",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim3-4",
                "uid3-4",
                "10Gi",
                "volume3-4",
                "Pending",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            expected_claims: vec![c(
                "claim3-4",
                "uid3-4",
                "10Gi",
                "volume3-4",
                "Lost",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &["Warning ClaimMisbound"],
            call: Call::Claim,
        },
        Case {
            name: "3-5 - bound claim with bound volume",
            initial_volumes: vec![v(
                "volume3-5",
                "10Gi",
                "uid3-5",
                "claim3-5",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume3-5",
                "10Gi",
                "uid3-5",
                "claim3-5",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim3-5",
                "uid3-5",
                "10Gi",
                "volume3-5",
                "Pending",
                None,
                &[BIND_COMPLETED],
            )],
            expected_claims: vec![c(
                "claim3-5",
                "uid3-5",
                "10Gi",
                "volume3-5",
                "Bound",
                None,
                &[BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "3-6 - bound claim with bound volume",
            initial_volumes: vec![v(
                "volume3-6",
                "10Gi",
                "uid3-6-x",
                "claim3-6-x",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume3-6",
                "10Gi",
                "uid3-6-x",
                "claim3-6-x",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim3-6",
                "uid3-6",
                "10Gi",
                "volume3-6",
                "Pending",
                None,
                &[BIND_COMPLETED],
            )],
            expected_claims: vec![c(
                "claim3-6",
                "uid3-6",
                "10Gi",
                "volume3-6",
                "Lost",
                None,
                &[BIND_COMPLETED],
            )],
            events: &["Warning ClaimMisbound"],
            call: Call::Claim,
        },
        Case {
            name: "3-7 - bound claim with unbound volume where selector doesn't match",
            initial_volumes: vec![v(
                "volume3-3",
                "10Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume3-3",
                "10Gi",
                "uid3-3",
                "claim3-3",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: selecting(vec![c(
                "claim3-3",
                "uid3-3",
                "10Gi",
                "volume3-3",
                "Pending",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )]),
            expected_claims: selecting(vec![c(
                "claim3-3",
                "uid3-3",
                "10Gi",
                "volume3-3",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )]),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "4-1 - pending volume",
            initial_volumes: vec![v(
                "volume4-1",
                "10Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-1",
                "10Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![],
            expected_claims: vec![],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-2 - pending prebound volume",
            initial_volumes: vec![v(
                "volume4-2",
                "10Gi",
                "",
                "claim4-2",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-2",
                "10Gi",
                "",
                "claim4-2",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![],
            expected_claims: vec![],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-3 - bound volume with missing claim",
            initial_volumes: vec![v(
                "volume4-3",
                "10Gi",
                "uid4-3",
                "claim4-3",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-3",
                "10Gi",
                "uid4-3",
                "claim4-3",
                "Released",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![],
            expected_claims: vec![],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-4 - volume bound to claim with different UID",
            initial_volumes: vec![v(
                "volume4-4",
                "10Gi",
                "uid4-4",
                "claim4-4",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-4",
                "10Gi",
                "uid4-4",
                "claim4-4",
                "Released",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim4-4",
                "uid4-4-x",
                "10Gi",
                "volume4-4",
                "Bound",
                None,
                &[BIND_COMPLETED],
            )],
            expected_claims: vec![c(
                "claim4-4",
                "uid4-4-x",
                "10Gi",
                "volume4-4",
                "Bound",
                None,
                &[BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-5 - volume bound by controller to unbound claim",
            initial_volumes: vec![v(
                "volume4-5",
                "10Gi",
                "uid4-5",
                "claim4-5",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            expected_volumes: vec![v(
                "volume4-5",
                "10Gi",
                "uid4-5",
                "claim4-5",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c("claim4-5", "uid4-5", "10Gi", "", "Pending", None, &[])],
            expected_claims: vec![c("claim4-5", "uid4-5", "10Gi", "", "Pending", None, &[])],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-5 - volume bound by user to bound claim",
            initial_volumes: vec![v(
                "volume4-5",
                "10Gi",
                "uid4-5",
                "claim4-5",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-5",
                "10Gi",
                "uid4-5",
                "claim4-5",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c("claim4-5", "uid4-5", "10Gi", "", "Pending", None, &[])],
            expected_claims: vec![c("claim4-5", "uid4-5", "10Gi", "", "Pending", None, &[])],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-6 - volume bound by to bound claim",
            initial_volumes: vec![v(
                "volume4-6",
                "10Gi",
                "uid4-6",
                "claim4-6",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-6",
                "10Gi",
                "uid4-6",
                "claim4-6",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim4-6",
                "uid4-6",
                "10Gi",
                "volume4-6",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim4-6",
                "uid4-6",
                "10Gi",
                "volume4-6",
                "Bound",
                None,
                &[],
            )],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-7 - volume bound by controller to claim bound somewhere else",
            initial_volumes: vec![v(
                "volume4-7",
                "10Gi",
                "uid4-7",
                "claim4-7",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            expected_volumes: vec![v(
                "volume4-7",
                "10Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim4-7",
                "uid4-7",
                "10Gi",
                "volume4-7-x",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim4-7",
                "uid4-7",
                "10Gi",
                "volume4-7-x",
                "Bound",
                None,
                &[],
            )],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-8 - volume bound by user to claim bound somewhere else",
            initial_volumes: vec![v(
                "volume4-8",
                "10Gi",
                "uid4-8",
                "claim4-8",
                "Bound",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-8",
                "10Gi",
                "",
                "claim4-8",
                "Available",
                "Retain",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim4-8",
                "uid4-8",
                "10Gi",
                "volume4-8-x",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim4-8",
                "uid4-8",
                "10Gi",
                "volume4-8-x",
                "Bound",
                None,
                &[],
            )],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-9 - volume bound to bound claim, with PersistentVolumeReclaimDelete",
            initial_volumes: vec![v(
                "volume4-9",
                "10Gi",
                "uid4-9",
                "claim4-9",
                "Available",
                "Delete",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-9",
                "10Gi",
                "uid4-9",
                "claim4-9",
                "Bound",
                "Delete",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim4-9",
                "uid4-9",
                "10Gi",
                "volume4-9",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim4-9",
                "uid4-9",
                "10Gi",
                "volume4-9",
                "Bound",
                None,
                &[],
            )],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-10 - volume bound to missing claim",
            initial_volumes: vec![v(
                "volume4-10",
                "10Gi",
                "uid4-10",
                "claim4-10",
                "Available",
                "Delete",
                "",
                &[],
            )],
            expected_volumes: with_message(
                "error getting deleter volume plugin for volume \"volume4-10\": no deletable volume plugin matched",
                vec![v(
                    "volume4-10",
                    "10Gi",
                    "uid4-10",
                    "claim4-10",
                    "Failed",
                    "Delete",
                    "",
                    &[],
                )],
            ),
            initial_claims: vec![],
            expected_claims: vec![],
            events: &["Warning VolumeFailedDelete"],
            call: Call::Volume,
        },
        Case {
            name: "4-11 - volume bound to unknown claim",
            initial_volumes: vec![v(
                "volume4-11",
                "10Gi",
                "uid4-11",
                "claim4-11",
                "Available",
                "Delete",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-11",
                "10Gi",
                "uid4-11",
                "claim4-11",
                "Bound",
                "Delete",
                "",
                &[],
            )],
            initial_claims: vec![c(
                "claim4-11",
                "uid4-11",
                "10Gi",
                "volume4-11",
                "Bound",
                None,
                &[SKIP_LOCAL],
            )],
            expected_claims: vec![c(
                "claim4-11",
                "uid4-11",
                "10Gi",
                "volume4-11",
                "Bound",
                None,
                &[SKIP_LOCAL],
            )],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "4-12 - volume bound to newest claim but not updated to local cache",
            initial_volumes: vec![v(
                "volume4-12",
                "10Gi",
                "uid4-12-new",
                "claim4-12",
                "Available",
                "Delete",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume4-12",
                "10Gi",
                "uid4-12-new",
                "claim4-12",
                "Bound",
                "Delete",
                "",
                &[],
            )],
            initial_claims: vec![
                c(
                    "claim4-12",
                    "uid4-12",
                    "10Gi",
                    "volume4-12",
                    "Bound",
                    None,
                    &[],
                ),
                c(
                    "claim4-12",
                    "uid4-12-new",
                    "10Gi",
                    "volume4-12",
                    "Bound",
                    None,
                    &[SKIP_LOCAL],
                ),
            ],
            expected_claims: vec![c(
                "claim4-12",
                "uid4-12-new",
                "10Gi",
                "volume4-12",
                "Bound",
                None,
                &[SKIP_LOCAL],
            )],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "13-1 - binding to class",
            initial_volumes: vec![
                v(
                    "volume13-1-1",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
                v(
                    "volume13-1-2",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                ),
            ],
            expected_volumes: vec![
                v(
                    "volume13-1-1",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
                v(
                    "volume13-1-2",
                    "10Gi",
                    "uid13-1",
                    "claim13-1",
                    "Bound",
                    "Retain",
                    "gold",
                    &[BOUND_BY_CONTROLLER],
                ),
            ],
            initial_claims: vec![c(
                "claim13-1",
                "uid13-1",
                "1Gi",
                "",
                "Pending",
                Some("gold"),
                &[],
            )],
            expected_claims: with_capacity(
                "10Gi",
                vec![c(
                    "claim13-1",
                    "uid13-1",
                    "1Gi",
                    "volume13-1-2",
                    "Bound",
                    Some("gold"),
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "13-2 - binding without a class",
            initial_volumes: vec![
                v(
                    "volume13-2-1",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                ),
                v(
                    "volume13-2-2",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                ),
            ],
            expected_volumes: vec![
                v(
                    "volume13-2-1",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                ),
                v(
                    "volume13-2-2",
                    "10Gi",
                    "uid13-2",
                    "claim13-2",
                    "Bound",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                ),
            ],
            initial_claims: vec![c("claim13-2", "uid13-2", "1Gi", "", "Pending", None, &[])],
            expected_claims: with_capacity(
                "10Gi",
                vec![c(
                    "claim13-2",
                    "uid13-2",
                    "1Gi",
                    "volume13-2-2",
                    "Bound",
                    None,
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "13-3 - binding to specific a class",
            initial_volumes: vec![
                v(
                    "volume13-3-1",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "silver",
                    &[],
                ),
                v(
                    "volume13-3-2",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                ),
            ],
            expected_volumes: vec![
                v(
                    "volume13-3-1",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "silver",
                    &[],
                ),
                v(
                    "volume13-3-2",
                    "10Gi",
                    "uid13-3",
                    "claim13-3",
                    "Bound",
                    "Retain",
                    "gold",
                    &[BOUND_BY_CONTROLLER],
                ),
            ],
            initial_claims: vec![c(
                "claim13-3",
                "uid13-3",
                "1Gi",
                "",
                "Pending",
                Some("gold"),
                &[],
            )],
            expected_claims: with_capacity(
                "10Gi",
                vec![c(
                    "claim13-3",
                    "uid13-3",
                    "1Gi",
                    "volume13-3-2",
                    "Bound",
                    Some("gold"),
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "13-4 - empty class",
            initial_volumes: vec![v(
                "volume13-4",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume13-4",
                "1Gi",
                "uid13-4",
                "claim13-4",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c(
                "claim13-4",
                "uid13-4",
                "1Gi",
                "",
                "Pending",
                Some(""),
                &[],
            )],
            expected_claims: vec![c(
                "claim13-4",
                "uid13-4",
                "1Gi",
                "volume13-4",
                "Bound",
                Some(""),
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "13-5 - nil class",
            initial_volumes: vec![v(
                "volume13-5",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "",
                &[],
            )],
            expected_volumes: vec![v(
                "volume13-5",
                "1Gi",
                "uid13-5",
                "claim13-5",
                "Bound",
                "Retain",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c("claim13-5", "uid13-5", "1Gi", "", "Pending", None, &[])],
            expected_claims: vec![c(
                "claim13-5",
                "uid13-5",
                "1Gi",
                "volume13-5",
                "Bound",
                None,
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "2-11 - claim prebound to unbound volume that volume attributes class is different",
            initial_volumes: volume_vac(
                "gold",
                vec![v(
                    "volume2-11",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_vac(
                "gold",
                vec![v(
                    "volume2-11",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            initial_claims: vec![c(
                "claim2-11",
                "uid2-11",
                "1Gi",
                "volume2-11",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim2-11",
                "uid2-11",
                "1Gi",
                "volume2-11",
                "Pending",
                None,
                &[],
            )],
            events: &["Warning VolumeMismatch"],
            call: Call::Claim,
        },
        Case {
            name: "2-12 - claim prebound to unbound volume that volume attributes class is same",
            initial_volumes: volume_vac(
                "gold",
                vec![v(
                    "volume2-12",
                    "1Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_vac(
                "gold",
                vec![v(
                    "volume2-12",
                    "1Gi",
                    "uid2-12",
                    "claim2-12",
                    "Bound",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: claim_vac(
                Some("gold"),
                vec![c(
                    "claim2-12",
                    "uid2-12",
                    "1Gi",
                    "volume2-12",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: status_vac(
                Some("gold"),
                claim_vac(
                    Some("gold"),
                    vec![c(
                        "claim2-12",
                        "uid2-12",
                        "1Gi",
                        "volume2-12",
                        "Bound",
                        None,
                        &[BIND_COMPLETED],
                    )],
                ),
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "14-1 - binding to volumeMode block",
            initial_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-1",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-1",
                    "10Gi",
                    "uid14-1",
                    "claim14-1",
                    "Bound",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: claim_mode(
                "Block",
                vec![c("claim14-1", "uid14-1", "10Gi", "", "Pending", None, &[])],
            ),
            expected_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-1",
                    "uid14-1",
                    "10Gi",
                    "volume14-1",
                    "Bound",
                    None,
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "14-2 - binding to volumeMode filesystem",
            initial_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-2",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-2",
                    "10Gi",
                    "uid14-2",
                    "claim14-2",
                    "Bound",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c("claim14-2", "uid14-2", "10Gi", "", "Pending", None, &[])],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-2",
                    "uid14-2",
                    "10Gi",
                    "volume14-2",
                    "Bound",
                    None,
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "14-3 - do not bind pv volumeMode filesystem and pvc volumeMode block",
            initial_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-3",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-3",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Block",
                vec![c("claim14-3", "uid14-3", "10Gi", "", "Pending", None, &[])],
            ),
            expected_claims: claim_mode(
                "Block",
                vec![c("claim14-3", "uid14-3", "10Gi", "", "Pending", None, &[])],
            ),
            events: &["Normal FailedBinding"],
            call: Call::Claim,
        },
        Case {
            name: "14-4 - do not bind pv volumeMode block and pvc volumeMode filesystem",
            initial_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-4",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-4",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c("claim14-4", "uid14-4", "10Gi", "", "Pending", None, &[])],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c("claim14-4", "uid14-4", "10Gi", "", "Pending", None, &[])],
            ),
            events: &["Normal FailedBinding"],
            call: Call::Claim,
        },
        Case {
            name: "14-5 - do not bind when matching class but not volumeMode",
            initial_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-5",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-5",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-5",
                    "uid14-5",
                    "10Gi",
                    "",
                    "Pending",
                    Some("gold"),
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-5",
                    "uid14-5",
                    "10Gi",
                    "",
                    "Pending",
                    Some("gold"),
                    &[],
                )],
            ),
            events: &["Warning ProvisioningFailed"],
            call: Call::Claim,
        },
        Case {
            name: "14-5-1 - do not bind when matching volumeModes but class does not match",
            initial_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-5-1",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-5-1",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-5-1",
                    "uid14-5-1",
                    "10Gi",
                    "",
                    "Pending",
                    Some("silver"),
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-5-1",
                    "uid14-5-1",
                    "10Gi",
                    "",
                    "Pending",
                    Some("silver"),
                    &[],
                )],
            ),
            events: &["Warning ProvisioningFailed"],
            call: Call::Claim,
        },
        Case {
            name: "14-5-2 - do not bind when pvc is prebound to pv with matching volumeModes but class does not match",
            initial_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-5-2",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-5-2",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "gold",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-5-2",
                    "uid14-5-2",
                    "10Gi",
                    "volume14-5-2",
                    "Pending",
                    Some("silver"),
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-5-2",
                    "uid14-5-2",
                    "10Gi",
                    "volume14-5-2",
                    "Pending",
                    Some("silver"),
                    &[],
                )],
            ),
            events: &["Warning VolumeMismatch"],
            call: Call::Claim,
        },
        Case {
            name: "14-7 - bind when pv volume is prebound and volumeModes match",
            initial_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-7",
                    "10Gi",
                    "",
                    "claim14-7",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-7",
                    "10Gi",
                    "uid14-7",
                    "claim14-7",
                    "Bound",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Block",
                vec![c("claim14-7", "uid14-7", "10Gi", "", "Pending", None, &[])],
            ),
            expected_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-7",
                    "uid14-7",
                    "10Gi",
                    "volume14-7",
                    "Bound",
                    None,
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "14-8 - do not bind when pvc is prebound to pv with mismatching volumeModes",
            initial_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-8",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-8",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-8",
                    "uid14-8",
                    "10Gi",
                    "volume14-8",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-8",
                    "uid14-8",
                    "10Gi",
                    "volume14-8",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            events: &["Warning VolumeMismatch"],
            call: Call::Claim,
        },
        Case {
            name: "14-8-1 - do not bind when pvc is prebound to pv with mismatching volumeModes",
            initial_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-8-1",
                    "10Gi",
                    "",
                    "claim14-8-1",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-8-1",
                    "10Gi",
                    "",
                    "claim14-8-1",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-8-1",
                    "uid14-8-1",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-8-1",
                    "uid14-8-1",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            events: &["Normal FailedBinding"],
            call: Call::Claim,
        },
        Case {
            name: "14-9 - bind when pvc is prebound to pv with matching volumeModes block",
            initial_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-9",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-9",
                    "10Gi",
                    "uid14-9",
                    "claim14-9",
                    "Bound",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-9",
                    "uid14-9",
                    "10Gi",
                    "volume14-9",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-9",
                    "uid14-9",
                    "10Gi",
                    "volume14-9",
                    "Bound",
                    None,
                    &[BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "14-10 - bind when pv is prebound to pvc with matching volumeModes block",
            initial_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-10",
                    "10Gi",
                    "",
                    "claim14-10",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-10",
                    "10Gi",
                    "uid14-10",
                    "claim14-10",
                    "Bound",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-10",
                    "uid14-10",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-10",
                    "uid14-10",
                    "10Gi",
                    "volume14-10",
                    "Bound",
                    None,
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "14-11 - bind when pvc is prebound to pv with matching volumeModes filesystem",
            initial_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-11",
                    "10Gi",
                    "",
                    "",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-11",
                    "10Gi",
                    "uid14-11",
                    "claim14-11",
                    "Bound",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-11",
                    "uid14-11",
                    "10Gi",
                    "volume14-11",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-11",
                    "uid14-11",
                    "10Gi",
                    "volume14-11",
                    "Bound",
                    None,
                    &[BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "14-12 - bind when pv is prebound to pvc with matching volumeModes filesystem",
            initial_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-12",
                    "10Gi",
                    "",
                    "claim14-12",
                    "Available",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            expected_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-12",
                    "10Gi",
                    "uid14-12",
                    "claim14-12",
                    "Bound",
                    "Retain",
                    "",
                    &[],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-12",
                    "uid14-12",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-12",
                    "uid14-12",
                    "10Gi",
                    "volume14-12",
                    "Bound",
                    None,
                    &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
                )],
            ),
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "14-13 - output warning when pv is prebound to pvc with different volumeModes",
            initial_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-13",
                    "10Gi",
                    "uid14-13",
                    "claim14-13",
                    "Available",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            expected_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-13",
                    "10Gi",
                    "uid14-13",
                    "claim14-13",
                    "Available",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-13",
                    "uid14-13",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-13",
                    "uid14-13",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            events: &["Warning VolumeMismatch"],
            call: Call::Volume,
        },
        Case {
            name: "14-13-1 - output warning when pv is prebound to pvc with different volumeModes",
            initial_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-13-1",
                    "10Gi",
                    "uid14-13-1",
                    "claim14-13-1",
                    "Available",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            expected_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-13-1",
                    "10Gi",
                    "uid14-13-1",
                    "claim14-13-1",
                    "Available",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-13-1",
                    "uid14-13-1",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-13-1",
                    "uid14-13-1",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            events: &["Warning VolumeMismatch"],
            call: Call::Volume,
        },
        Case {
            name: "14-14 - wait for synClaim without warning when pv is prebound to pvc with matching volumeModes block",
            initial_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-14",
                    "10Gi",
                    "uid14-14",
                    "claim14-14",
                    "Available",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            expected_volumes: volume_mode(
                "Block",
                vec![v(
                    "volume14-14",
                    "10Gi",
                    "uid14-14",
                    "claim14-14",
                    "Available",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-14",
                    "uid14-14",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Block",
                vec![c(
                    "claim14-14",
                    "uid14-14",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "14-14-1 - wait for synClaim without warning when pv is prebound to pvc with matching volumeModes file",
            initial_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-14-1",
                    "10Gi",
                    "uid14-14-1",
                    "claim14-14-1",
                    "Available",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            expected_volumes: volume_mode(
                "Filesystem",
                vec![v(
                    "volume14-14-1",
                    "10Gi",
                    "uid14-14-1",
                    "claim14-14-1",
                    "Available",
                    "Retain",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-14-1",
                    "uid14-14-1",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            expected_claims: claim_mode(
                "Filesystem",
                vec![c(
                    "claim14-14-1",
                    "uid14-14-1",
                    "10Gi",
                    "",
                    "Pending",
                    None,
                    &[],
                )],
            ),
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "11-14 - fail due to non-existing class",
            initial_volumes: vec![],
            expected_volumes: vec![],
            initial_claims: vec![c(
                "claim11-14",
                "uid11-14",
                "1Gi",
                "",
                "Pending",
                Some("non-existing"),
                &[],
            )],
            expected_claims: vec![c(
                "claim11-14",
                "uid11-14",
                "1Gi",
                "",
                "Pending",
                Some("non-existing"),
                &[],
            )],
            events: &["Warning ProvisioningFailed"],
            call: Call::Claim,
        },
        Case {
            name: "11-15 - no provisioning with class=''",
            initial_volumes: vec![],
            expected_volumes: vec![],
            initial_claims: vec![c(
                "claim11-15",
                "uid11-15",
                "1Gi",
                "",
                "Pending",
                Some(""),
                &[],
            )],
            expected_claims: vec![c(
                "claim11-15",
                "uid11-15",
                "1Gi",
                "",
                "Pending",
                Some(""),
                &[],
            )],
            events: &["Normal FailedBinding"],
            call: Call::Claim,
        },
        Case {
            name: "11-17 - external provisioner",
            initial_volumes: vec![],
            expected_volumes: vec![],
            initial_claims: vec![c(
                "claim11-17",
                "uid11-17",
                "1Gi",
                "",
                "Pending",
                Some("external"),
                &[],
            )],
            expected_claims: annotated(
                BETA_STORAGE_PROVISIONER,
                "vendor.com/my-volume",
                annotated(
                    STORAGE_PROVISIONER,
                    "vendor.com/my-volume",
                    vec![c(
                        "claim11-17",
                        "uid11-17",
                        "1Gi",
                        "",
                        "Pending",
                        Some("external"),
                        &[],
                    )],
                ),
            ),
            events: &["Normal ExternalProvisioning"],
            call: Call::Claim,
        },
        Case {
            name: "11-18 - unknown internal provisioner",
            initial_volumes: vec![],
            expected_volumes: vec![],
            initial_claims: vec![c(
                "claim11-18",
                "uid11-18",
                "1Gi",
                "",
                "Pending",
                Some("unknown-internal"),
                &[],
            )],
            expected_claims: vec![c(
                "claim11-18",
                "uid11-18",
                "1Gi",
                "",
                "Pending",
                Some("unknown-internal"),
                &[],
            )],
            events: &["Warning ProvisioningFailed"],
            call: Call::Claim,
        },
        Case {
            name: "11-22 - external provisioner with volume available",
            initial_volumes: vec![v(
                "volume11-22",
                "1Gi",
                "",
                "",
                "Available",
                "Retain",
                "external",
                &[],
            )],
            expected_volumes: vec![v(
                "volume11-22",
                "1Gi",
                "uid11-22",
                "claim11-22",
                "Bound",
                "Retain",
                "external",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![c(
                "claim11-22",
                "uid11-22",
                "1Gi",
                "",
                "Pending",
                Some("external"),
                &[],
            )],
            expected_claims: vec![c(
                "claim11-22",
                "uid11-22",
                "1Gi",
                "volume11-22",
                "Bound",
                Some("external"),
                &[BOUND_BY_CONTROLLER, BIND_COMPLETED],
            )],
            events: &[],
            call: Call::Claim,
        },
        Case {
            name: "11-24 - skip finding PV and wait external provisioner for PVC annotated with AnnSelectedNode",
            initial_volumes: vec![v(
                "volume11-24",
                "1Gi",
                "",
                "",
                "Available",
                "Delete",
                "external-wait",
                &[],
            )],
            expected_volumes: vec![v(
                "volume11-24",
                "1Gi",
                "",
                "",
                "Available",
                "Delete",
                "external-wait",
                &[],
            )],
            initial_claims: annotated(
                SELECTED_NODE,
                "node1",
                vec![c(
                    "claim11-24",
                    "uid11-24",
                    "1Gi",
                    "",
                    "Pending",
                    Some("external-wait"),
                    &[],
                )],
            ),
            expected_claims: annotated(
                BETA_STORAGE_PROVISIONER,
                "vendor.com/my-volume-wait",
                annotated(
                    STORAGE_PROVISIONER,
                    "vendor.com/my-volume-wait",
                    annotated(
                        SELECTED_NODE,
                        "node1",
                        vec![c(
                            "claim11-24",
                            "uid11-24",
                            "1Gi",
                            "",
                            "Pending",
                            Some("external-wait"),
                            &[],
                        )],
                    ),
                ),
            ),
            events: &["Normal ExternalProvisioning"],
            call: Call::Claim,
        },
        Case {
            name: "8-3 - plugin not found",
            initial_volumes: vec![v(
                "volume8-3",
                "1Gi",
                "uid8-3",
                "claim8-3",
                "Bound",
                "Delete",
                "",
                &[],
            )],
            expected_volumes: with_message(
                "error getting deleter volume plugin for volume \"volume8-3\": no deletable volume plugin matched",
                vec![v(
                    "volume8-3",
                    "1Gi",
                    "uid8-3",
                    "claim8-3",
                    "Failed",
                    "Delete",
                    "",
                    &[],
                )],
            ),
            initial_claims: vec![],
            expected_claims: vec![],
            events: &["Warning VolumeFailedDelete"],
            call: Call::Volume,
        },
        Case {
            name: "8-10-1 - external deleter when volume is dynamic provisioning",
            initial_volumes: volume_annotated(
                PROVISIONED_BY,
                "external.io/test",
                vec![csi(v(
                    "volume8-10-1",
                    "1Gi",
                    "uid10-1-1",
                    "claim10-1-1",
                    "Bound",
                    "Delete",
                    "",
                    &[BOUND_BY_CONTROLLER],
                ))],
            ),
            expected_volumes: volume_annotated(
                PROVISIONED_BY,
                "external.io/test",
                vec![csi(v(
                    "volume8-10-1",
                    "1Gi",
                    "uid10-1-1",
                    "claim10-1-1",
                    "Released",
                    "Delete",
                    "",
                    &[BOUND_BY_CONTROLLER],
                ))],
            ),
            initial_claims: vec![],
            expected_claims: vec![],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "8-10-2 - external deleter when volume is static provisioning",
            initial_volumes: vec![csi(v(
                "volume8-10-2",
                "1Gi",
                "uid10-1-2",
                "claim10-1-2",
                "Bound",
                "Delete",
                "",
                &[BOUND_BY_CONTROLLER],
            ))],
            expected_volumes: vec![csi(v(
                "volume8-10-2",
                "1Gi",
                "uid10-1-2",
                "claim10-1-2",
                "Released",
                "Delete",
                "",
                &[BOUND_BY_CONTROLLER],
            ))],
            initial_claims: vec![],
            expected_claims: vec![],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "8-10-3 - external deleter when volume is migrated",
            initial_volumes: volume_annotated(
                MIGRATED_TO,
                "pd.csi.storage.gke.io",
                volume_annotated(
                    PROVISIONED_BY,
                    "kubernetes.io/gce-pd",
                    vec![v(
                        "volume8-10-3",
                        "1Gi",
                        "uid10-1-3",
                        "claim10-1-3",
                        "Bound",
                        "Delete",
                        "",
                        &[],
                    )],
                ),
            ),
            expected_volumes: volume_annotated(
                MIGRATED_TO,
                "pd.csi.storage.gke.io",
                volume_annotated(
                    PROVISIONED_BY,
                    "kubernetes.io/gce-pd",
                    vec![v(
                        "volume8-10-3",
                        "1Gi",
                        "uid10-1-3",
                        "claim10-1-3",
                        "Released",
                        "Delete",
                        "",
                        &[],
                    )],
                ),
            ),
            initial_claims: vec![],
            expected_claims: vec![],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "8-12 - two PVs externally provisioned for a single claim",
            initial_volumes: volume_annotated(
                PROVISIONED_BY,
                "external.io/test",
                vec![
                    csi(v(
                        "volume8-12-1",
                        "1Gi",
                        "uid8-12",
                        "claim8-12",
                        "Bound",
                        "Delete",
                        "",
                        &[],
                    )),
                    csi(v(
                        "volume8-12-2",
                        "1Gi",
                        "uid8-12",
                        "claim8-12",
                        "Bound",
                        "Delete",
                        "",
                        &[],
                    )),
                ],
            ),
            expected_volumes: volume_annotated(
                PROVISIONED_BY,
                "external.io/test",
                vec![
                    csi(v(
                        "volume8-12-1",
                        "1Gi",
                        "uid8-12",
                        "claim8-12",
                        "Released",
                        "Delete",
                        "",
                        &[],
                    )),
                    csi(v(
                        "volume8-12-2",
                        "1Gi",
                        "uid8-12",
                        "claim8-12",
                        "Bound",
                        "Delete",
                        "",
                        &[],
                    )),
                ],
            ),
            initial_claims: vec![c(
                "claim8-12",
                "uid8-12",
                "10Gi",
                "volume8-12-2",
                "Bound",
                None,
                &[],
            )],
            expected_claims: vec![c(
                "claim8-12",
                "uid8-12",
                "10Gi",
                "volume8-12-2",
                "Bound",
                None,
                &[],
            )],
            events: &[],
            call: Call::Volume,
        },
        Case {
            name: "8-14 - in-tree provisioner of a released volume is gone",
            initial_volumes: volume_annotated(
                PROVISIONED_BY,
                "kubernetes.io/gce-pd",
                vec![v(
                    "volume8-14",
                    "1Gi",
                    "uid8-14",
                    "claim8-14",
                    "Bound",
                    "Delete",
                    "",
                    &[],
                )],
            ),
            expected_volumes: with_message(
                "no volume plugin matched name: kubernetes.io/gce-pd",
                volume_annotated(
                    PROVISIONED_BY,
                    "kubernetes.io/gce-pd",
                    vec![v(
                        "volume8-14",
                        "1Gi",
                        "uid8-14",
                        "claim8-14",
                        "Failed",
                        "Delete",
                        "",
                        &[],
                    )],
                ),
            ),
            initial_claims: vec![],
            expected_claims: vec![],
            events: &["Warning VolumeFailedDelete"],
            call: Call::Volume,
        },
        Case {
            name: "6-3 - plugin not found",
            initial_volumes: vec![v(
                "volume6-3",
                "1Gi",
                "uid6-3",
                "claim6-3",
                "Bound",
                "Recycle",
                "",
                &[],
            )],
            expected_volumes: with_message(
                "No recycler plugin found for the volume!",
                vec![v(
                    "volume6-3",
                    "1Gi",
                    "uid6-3",
                    "claim6-3",
                    "Failed",
                    "Recycle",
                    "",
                    &[],
                )],
            ),
            initial_claims: vec![],
            expected_claims: vec![],
            events: &["Warning VolumeFailedRecycle"],
            call: Call::Volume,
        },
        Case {
            name: "6-10 - unknown reclaim policy",
            initial_volumes: vec![v(
                "volume6-10",
                "1Gi",
                "uid6-10",
                "claim6-10",
                "Bound",
                "Unknown",
                "",
                &[],
            )],
            expected_volumes: with_message(
                "Volume has unrecognized PersistentVolumeReclaimPolicy",
                vec![v(
                    "volume6-10",
                    "1Gi",
                    "uid6-10",
                    "claim6-10",
                    "Failed",
                    "Unknown",
                    "",
                    &[],
                )],
            ),
            initial_claims: vec![],
            expected_claims: vec![],
            events: &["Warning VolumeUnknownReclaimPolicy"],
            call: Call::Volume,
        },
        Case {
            name: "6-11 - used by running pod",
            initial_volumes: vec![v(
                "volume6-11",
                "1Gi",
                "uid6-11",
                "runningClaim",
                "Bound",
                "Recycle",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            expected_volumes: vec![v(
                "volume6-11",
                "1Gi",
                "uid6-11",
                "runningClaim",
                "Released",
                "Recycle",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![],
            expected_claims: vec![],
            events: &["Normal VolumeFailedRecycle"],
            call: Call::Volume,
        },
        Case {
            name: "6-12 - used by pending pod",
            initial_volumes: vec![v(
                "volume6-12",
                "1Gi",
                "uid6-12",
                "pendingClaim",
                "Bound",
                "Recycle",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            expected_volumes: vec![v(
                "volume6-12",
                "1Gi",
                "uid6-12",
                "pendingClaim",
                "Released",
                "Recycle",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            initial_claims: vec![],
            expected_claims: vec![],
            events: &["Normal VolumeFailedRecycle"],
            call: Call::Volume,
        },
        Case {
            name: "6-13 - used by completed pod",
            initial_volumes: vec![v(
                "volume6-13",
                "1Gi",
                "uid6-13",
                "completedClaim",
                "Bound",
                "Recycle",
                "",
                &[BOUND_BY_CONTROLLER],
            )],
            expected_volumes: with_message(
                "No recycler plugin found for the volume!",
                vec![v(
                    "volume6-13",
                    "1Gi",
                    "uid6-13",
                    "completedClaim",
                    "Failed",
                    "Recycle",
                    "",
                    &[BOUND_BY_CONTROLLER],
                )],
            ),
            initial_claims: vec![],
            expected_claims: vec![],
            events: &["Warning VolumeFailedRecycle"],
            call: Call::Volume,
        },
    ]
}
