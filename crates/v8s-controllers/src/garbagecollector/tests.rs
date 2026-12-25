use std::sync::Mutex;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::*;
use crate::discovery::{Discovered, DiscoveryFailure, Undiscovered};
use crate::framework::resource::{DEPLOYMENTS, NODES, PODS, REPLICA_SETS};
use crate::framework::testing::Harness;

static CONFIG_MAPS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "configmaps");
static CLUSTER_ROLES: GroupVersionResource =
    GroupVersionResource::from_static("rbac.authorization.k8s.io", "v1", "clusterroles");
static WIDGETS: GroupVersionResource =
    GroupVersionResource::from_static("example.com", "v1", "widgets");
/// Served by an extension API server.
static GAUGES: GroupVersionResource =
    GroupVersionResource::from_static("metrics.example.com", "v1", "gauges");

struct Served(Mutex<Discovered>);

impl Discovery for Served {
    fn preferred_resources(&self) -> Discovered {
        self.0.lock().unwrap().clone()
    }

    fn is_remote(&self, resource: &GroupVersionResource) -> bool {
        resource.group == GAUGES.group
    }
}

fn served(gvr: &GroupVersionResource, kind: &str, namespaced: bool) -> ApiResource {
    ApiResource {
        gvr: gvr.clone(),
        kind: kind.into(),
        namespaced,
        verbs: Verbs::ALL,
    }
}

struct Fixture {
    h: Harness,
    collector: Arc<GarbageCollector>,
    discovery: Arc<Served>,
    stop: watch::Sender<bool>,
    running: JoinHandle<()>,
}

impl Fixture {
    fn new() -> Self {
        Self::on(Harness::new())
    }

    /// A collector for what `h` holds already.
    fn on(h: Harness) -> Self {
        let discovery = Arc::new(Served(Mutex::new(Discovered {
            resources: vec![
                served(&PODS, "Pod", true),
                served(&CONFIG_MAPS, "ConfigMap", true),
                served(&REPLICA_SETS, "ReplicaSet", true),
                served(&DEPLOYMENTS, "Deployment", true),
                served(&NODES, "Node", false),
                served(&CLUSTER_ROLES, "ClusterRole", false),
            ],
            failures: Vec::new(),
        })));
        let collector = GarbageCollector::new(&h.ctx, discovery.clone());
        let (stop, stopped) = watch::channel(false);
        let running = tokio::spawn(collector.clone().run(stopped));
        Self {
            h,
            collector,
            discovery,
            stop,
            running,
        }
    }

    async fn create(
        &self,
        gvr: &GroupVersionResource,
        namespace: &str,
        name: &str,
        owners: &[Value],
    ) -> Object {
        let body = json!({"metadata": {"name": name, "ownerReferences": owners}});
        self.h.create(gvr, namespace, &body).await
    }

    async fn delete(
        &self,
        gvr: &GroupVersionResource,
        namespace: &str,
        name: &str,
        policy: PropagationPolicy,
    ) {
        let scope = if namespace.is_empty() {
            ResourceScope::all(gvr.clone())
        } else {
            ResourceScope::namespaced(gvr.clone(), namespace)
        };
        let options = DeleteOptions {
            propagation_policy: Some(policy),
            ..DeleteOptions::default()
        };
        self.h
            .client
            .delete(&scope.object(name), &options)
            .await
            .unwrap();
    }

    async fn names(&self, gvr: &GroupVersionResource, namespace: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .h
            .list(gvr, namespace)
            .await
            .iter()
            .map(|o| o.meta.name.to_string())
            .collect();
        names.sort();
        names
    }

    /// Long enough for retries with backoff to have come round.
    async fn work(&self) {
        self.h.advance(Duration::from_secs(5)).await;
    }

    /// Ends the term of this collector.
    async fn resign(self) -> Harness {
        self.stop.send_replace(true);
        self.running.await.unwrap();
        self.h
    }

    async fn stop(self) {
        self.resign().await.stop().await;
    }

    /// Deployment `web` and its ReplicaSet `web-1`.
    async fn deployment(&self) {
        let deployment = self.create(&DEPLOYMENTS, "ns", "web", &[]).await;
        let owner = owned_by("apps/v1", "Deployment", &deployment, true);
        self.create(&REPLICA_SETS, "ns", "web-1", &[owner]).await;
    }

    async fn assert_waits_for_orphans(&self) {
        let owner = self.h.try_get(&DEPLOYMENTS, "ns", "web").await.unwrap();
        assert!(owner.meta.is_deleting() && has_finalizer(&owner.meta, FINALIZER_ORPHAN));
        assert_eq!(self.names(&REPLICA_SETS, "ns").await, ["web-1"]);
    }

    /// The Deployment is gone, and its ReplicaSet stays without it.
    async fn assert_orphaned(&self) {
        assert!(self.names(&DEPLOYMENTS, "ns").await.is_empty());
        self.h.advance(Duration::from_secs(120)).await;
        let left = self.h.try_get(&REPLICA_SETS, "ns", "web-1").await.unwrap();
        assert!(left.meta.owner_references.is_empty() && !left.meta.is_deleting());
    }
}

fn owned_by(api_version: &str, kind: &str, owner: &Object, blocks: bool) -> Value {
    json!({
        "apiVersion": api_version,
        "kind": kind,
        "name": &*owner.meta.name,
        "uid": &*owner.meta.uid,
        "controller": true,
        "blockOwnerDeletion": blocks,
    })
}

#[tokio::test(start_paused = true)]
async fn deleting_an_owner_takes_its_dependents_along_level_by_level() {
    let f = Fixture::new();
    let deployment = f.create(&DEPLOYMENTS, "ns", "web", &[]).await;
    let owner = owned_by("apps/v1", "Deployment", &deployment, true);
    let set = f.create(&REPLICA_SETS, "ns", "web-1", &[owner]).await;
    let owner = owned_by("apps/v1", "ReplicaSet", &set, true);
    for name in ["web-1-a", "web-1-b"] {
        f.create(&PODS, "ns", name, std::slice::from_ref(&owner))
            .await;
    }
    f.create(&PODS, "ns", "bystander", &[]).await;
    f.work().await;
    assert_eq!(
        f.names(&PODS, "ns").await.len(),
        3,
        "nothing is collected while owners live"
    );

    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Background)
        .await;
    f.work().await;
    assert!(f.names(&REPLICA_SETS, "ns").await.is_empty());
    assert_eq!(f.names(&PODS, "ns").await, ["bystander"]);
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn objects_that_existed_before_the_collector_started_are_collected_too() {
    let h = Harness::new();
    let orphan = json!({"metadata": {"name": "left", "ownerReferences": [{
        "apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "gone", "uid": "gone-uid",
    }]}});
    h.create(&PODS, "ns", &orphan).await;
    let discovery = Arc::new(Served(Mutex::new(Discovered {
        resources: vec![
            served(&PODS, "Pod", true),
            served(&REPLICA_SETS, "ReplicaSet", true),
        ],
        failures: Vec::new(),
    })));
    let (stop, stopped) = watch::channel(false);
    let running = tokio::spawn(GarbageCollector::new(&h.ctx, discovery).run(stopped));
    h.advance(Duration::from_secs(5)).await;
    assert!(h.list(&PODS, "ns").await.is_empty());
    stop.send_replace(true);
    running.await.unwrap();
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn orphaning_strips_the_references_and_lets_the_owner_go() {
    let f = Fixture::new();
    let set = f.create(&REPLICA_SETS, "ns", "web", &[]).await;
    let other = f.create(&CONFIG_MAPS, "ns", "other", &[]).await;
    let owners = [
        owned_by("apps/v1", "ReplicaSet", &set, true),
        owned_by("v1", "ConfigMap", &other, false),
    ];
    f.create(&PODS, "ns", "a", &owners[..1]).await;
    f.create(&PODS, "ns", "b", &owners).await;
    f.work().await;

    f.delete(&REPLICA_SETS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.work().await;
    assert!(f.names(&REPLICA_SETS, "ns").await.is_empty());
    let a = f.h.try_get(&PODS, "ns", "a").await.unwrap();
    assert!(a.meta.owner_references.is_empty());
    let b = f.h.try_get(&PODS, "ns", "b").await.unwrap();
    let kept: Vec<&str> = b.meta.owner_references.iter().map(|r| &*r.kind).collect();
    assert_eq!(kept, ["ConfigMap"]);
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn foreground_deletion_keeps_the_owner_until_its_blocking_dependents_are_gone() {
    let f = Fixture::new();
    let set = f.create(&REPLICA_SETS, "ns", "web", &[]).await;
    let blocking = json!({"metadata": {
        "name": "blocking",
        "finalizers": ["example.com/hold"],
        "ownerReferences": [owned_by("apps/v1", "ReplicaSet", &set, true)],
    }});
    f.h.create(&PODS, "ns", &blocking).await;
    let owner = owned_by("apps/v1", "ReplicaSet", &set, false);
    f.create(&PODS, "ns", "free", &[owner]).await;
    f.work().await;

    f.delete(&REPLICA_SETS, "ns", "web", PropagationPolicy::Foreground)
        .await;
    f.work().await;
    let waiting = f.h.try_get(&REPLICA_SETS, "ns", "web").await.unwrap();
    assert!(waiting.meta.is_deleting());
    assert_eq!(f.names(&PODS, "ns").await, ["blocking"]);
    let held = f.h.try_get(&PODS, "ns", "blocking").await.unwrap();
    assert!(held.meta.is_deleting());
    // The pod has no dependents of its own to wait for.
    let finalizers: Vec<&str> = held.meta.finalizers.iter().map(|f| &**f).collect();
    assert_eq!(finalizers, ["example.com/hold"]);

    f.h.patch(
        &PODS,
        "ns",
        "blocking",
        &json!({"metadata": {"finalizers": null}}),
    )
    .await;
    f.work().await;
    assert!(f.names(&PODS, "ns").await.is_empty());
    assert!(f.names(&REPLICA_SETS, "ns").await.is_empty());
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_dependent_that_no_longer_blocks_frees_an_owner_deleted_in_the_foreground() {
    let f = Fixture::new();
    let set = f.create(&REPLICA_SETS, "ns", "web", &[]).await;
    let blocking = json!({"metadata": {
        "name": "blocking",
        "finalizers": ["example.com/hold"],
        "ownerReferences": [owned_by("apps/v1", "ReplicaSet", &set, true)],
    }});
    f.h.create(&PODS, "ns", &blocking).await;
    f.work().await;
    f.delete(&REPLICA_SETS, "ns", "web", PropagationPolicy::Foreground)
        .await;
    f.work().await;
    assert_eq!(f.names(&REPLICA_SETS, "ns").await, ["web"]);

    let relaxed = owned_by("apps/v1", "ReplicaSet", &set, false);
    f.h.patch(
        &PODS,
        "ns",
        "blocking",
        &json!({"metadata": {"ownerReferences": [relaxed]}}),
    )
    .await;
    f.work().await;
    assert!(f.names(&REPLICA_SETS, "ns").await.is_empty());
    assert_eq!(f.names(&PODS, "ns").await, ["blocking"]);
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn only_references_to_absent_owners_are_removed_while_one_owner_lives() {
    let f = Fixture::new();
    let alive = f.create(&CONFIG_MAPS, "ns", "alive", &[]).await;
    let owners = [
        owned_by("v1", "ConfigMap", &alive, false),
        json!({"apiVersion": "v1", "kind": "ConfigMap", "name": "gone", "uid": "gone-uid"}),
    ];
    f.create(&PODS, "ns", "pod", &owners).await;
    f.work().await;
    let pod = f.h.try_get(&PODS, "ns", "pod").await.unwrap();
    let kept: Vec<&str> = pod.meta.owner_references.iter().map(|r| &*r.name).collect();
    assert_eq!(kept, ["alive"]);

    // With its last owner gone the pod goes too.
    f.delete(&CONFIG_MAPS, "ns", "alive", PropagationPolicy::Background)
        .await;
    f.work().await;
    assert!(f.names(&PODS, "ns").await.is_empty());
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_owner_replaced_by_another_object_of_the_same_name_does_not_count() {
    let f = Fixture::new();
    f.create(&REPLICA_SETS, "ns", "web", &[]).await;
    let stale =
        json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web", "uid": "old-uid"});
    f.create(&PODS, "ns", "pod", &[stale]).await;
    f.work().await;
    assert!(f.names(&PODS, "ns").await.is_empty());
    assert_eq!(f.names(&REPLICA_SETS, "ns").await, ["web"]);
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_owner_in_another_namespace_does_not_count_and_is_reported() {
    let f = Fixture::new();
    let set = f.create(&REPLICA_SETS, "ns1", "web", &[]).await;
    f.work().await;
    let owner = owned_by("apps/v1", "ReplicaSet", &set, true);
    f.create(&PODS, "ns2", "stray", std::slice::from_ref(&owner))
        .await;
    f.create(&PODS, "ns1", "good", &[owner]).await;
    f.work().await;
    assert!(f.names(&PODS, "ns2").await.is_empty());
    assert_eq!(f.names(&PODS, "ns1").await, ["good"]);
    let events = f.h.events().await;
    let expected = format!(
        "ownerRef [apps/v1/ReplicaSet, namespace: ns2, name: web, uid: {}] does not exist in \
         namespace \"ns2\"",
        set.meta.uid
    );
    assert_eq!(events, [("OwnerRefInvalidNamespace".to_owned(), expected)]);
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn cluster_scoped_owners_count_from_any_namespace() {
    let f = Fixture::new();
    let node = f.create(&NODES, "", "node-1", &[]).await;
    let owner = owned_by("v1", "Node", &node, false);
    f.create(&PODS, "ns", "pod", std::slice::from_ref(&owner))
        .await;
    f.create(&CLUSTER_ROLES, "", "role", &[owner]).await;
    f.work().await;
    assert_eq!(f.names(&PODS, "ns").await, ["pod"]);
    assert_eq!(f.names(&CLUSTER_ROLES, "").await, ["role"]);

    f.delete(&NODES, "", "node-1", PropagationPolicy::Background)
        .await;
    f.work().await;
    assert!(f.names(&PODS, "ns").await.is_empty());
    assert!(f.names(&CLUSTER_ROLES, "").await.is_empty());
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_cluster_scoped_object_with_a_namespaced_owner_is_left_alone() {
    let f = Fixture::new();
    let invalid = json!({"apiVersion": "v1", "kind": "ConfigMap", "name": "cm", "uid": "cm-uid"});
    f.create(&CLUSTER_ROLES, "", "role", &[invalid]).await;
    f.work().await;
    assert_eq!(f.names(&CLUSTER_ROLES, "").await, ["role"]);
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_owner_of_a_kind_the_api_does_not_serve_keeps_its_dependents() {
    let f = Fixture::new();
    let unknown =
        json!({"apiVersion": "example.com/v1", "kind": "Gadget", "name": "g", "uid": "g-uid"});
    f.create(&PODS, "ns", "pod", &[unknown]).await;
    f.work().await;
    assert_eq!(f.names(&PODS, "ns").await, ["pod"]);
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn resources_that_start_and_stop_being_served_are_followed() {
    let f = Fixture::new();
    let widget = f.create(&WIDGETS, "ns", "w", &[]).await;
    let owner = owned_by("example.com/v1", "Widget", &widget, true);
    f.create(&WIDGETS, "ns", "part", std::slice::from_ref(&owner))
        .await;
    f.create(&CONFIG_MAPS, "ns", "settings", &[owner]).await;
    f.work().await;
    assert_eq!(
        f.names(&CONFIG_MAPS, "ns").await,
        ["settings"],
        "an unknown kind is not judged"
    );

    f.discovery
        .0
        .lock()
        .unwrap()
        .resources
        .push(served(&WIDGETS, "Widget", true));
    f.h.advance(RESYNC_PERIOD).await;
    f.delete(&WIDGETS, "ns", "w", PropagationPolicy::Background)
        .await;
    f.work().await;
    assert!(f.names(&WIDGETS, "ns").await.is_empty());
    assert!(f.names(&CONFIG_MAPS, "ns").await.is_empty());

    // A resource that is no longer served is no longer followed; what its objects owned
    // stays.
    let widget = f.create(&WIDGETS, "ns", "w2", &[]).await;
    let owner = owned_by("example.com/v1", "Widget", &widget, true);
    f.create(&CONFIG_MAPS, "ns", "settings", &[owner]).await;
    f.work().await;
    f.discovery
        .0
        .lock()
        .unwrap()
        .resources
        .retain(|r| r.gvr != WIDGETS);
    f.h.advance(RESYNC_PERIOD).await;
    f.work().await;
    assert_eq!(f.names(&CONFIG_MAPS, "ns").await, ["settings"]);
    f.stop().await;
}

#[test]
fn the_absent_owner_cache_forgets_its_oldest_entries() {
    let mut graph = Graph::default();
    let kind = graph.kind("v1", "ConfigMap");
    let place = |n: usize| Identity {
        kind: kind.clone(),
        namespace: "ns".into(),
        name: format!("cm-{n}").into(),
        uid: Uid::new(&format!("uid-{n}")),
    };
    let mut absent = AbsentOwners::default();
    for n in 0..=ABSENT_OWNERS {
        absent.add(place(n));
        absent.add(place(n));
    }
    assert_eq!(absent.known.len(), ABSENT_OWNERS);
    assert!(!absent.known.contains(&place(0)));
    assert!(absent.known.contains(&place(1)) && absent.known.contains(&place(ABSENT_OWNERS)));
}

#[tokio::test(start_paused = true)]
async fn an_object_that_panics_a_worker_costs_no_worker_and_is_tried_again() {
    let f = Fixture::new();
    f.h.break_at(Some("broken"));
    let owner = f.create(&REPLICA_SETS, "ns", "web", &[]).await;
    let owned = owned_by("apps/v1", "ReplicaSet", &owner, false);
    f.create(&PODS, "ns", "broken", std::slice::from_ref(&owned))
        .await;
    f.work().await;
    f.delete(&REPLICA_SETS, "ns", "web", PropagationPolicy::Background)
        .await;
    // It has panicked more often by now than there are workers.
    f.work().await;
    f.create(&PODS, "ns", "late", &[owned]).await;
    f.work().await;
    assert_eq!(f.names(&PODS, "ns").await, ["broken"]);

    f.h.break_at(None);
    f.h.advance(Duration::from_secs(60)).await;
    assert!(f.names(&PODS, "ns").await.is_empty());
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn after_a_change_of_leader_dependents_are_orphaned_once_they_are_listed() {
    let f = Fixture::new();
    f.deployment().await;
    f.work().await;
    let h = f.resign().await;
    h.fail_lists(&REPLICA_SETS, None);
    let f = Fixture::on(h);
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.work().await;
    f.assert_waits_for_orphans().await;
    // Also when the rest of the work has begun without this list.
    f.h.advance(INITIAL_SYNC_TIMEOUT * 2).await;
    f.assert_waits_for_orphans().await;

    f.h.answer_lists(&REPLICA_SETS);
    f.work().await;
    f.assert_orphaned().await;
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_resource_that_cannot_be_listed_holds_up_orphaning_alone() {
    let h = Harness::new();
    h.fail_lists(&REPLICA_SETS, Some(Status::internal_error("no conversion")));
    let f = Fixture::on(h);
    f.deployment().await;
    let owner = f.create(&CONFIG_MAPS, "ns", "owner", &[]).await;
    let owned = owned_by("v1", "ConfigMap", &owner, true);
    f.create(&PODS, "ns", "owned", &[owned]).await;
    let gone = json!({"apiVersion": "v1", "kind": "ConfigMap", "name": "gone", "uid": "gone-uid"});
    f.create(&PODS, "ns", "left", &[gone]).await;
    f.work().await;
    assert_eq!(f.names(&PODS, "ns").await, ["left", "owned"]);

    f.h.advance(INITIAL_SYNC_TIMEOUT).await;
    assert_eq!(f.names(&PODS, "ns").await, ["owned"]);
    f.delete(&CONFIG_MAPS, "ns", "owner", PropagationPolicy::Foreground)
        .await;
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.work().await;
    assert!(f.names(&PODS, "ns").await.is_empty());
    assert!(f.names(&CONFIG_MAPS, "ns").await.is_empty());
    f.assert_waits_for_orphans().await;
    let expected = "waiting for the complete list of replicasets.apps".to_owned();
    assert_eq!(
        f.h.events().await,
        [("OrphaningDelayed".to_owned(), expected)]
    );

    f.h.answer_lists(&REPLICA_SETS);
    f.work().await;
    f.assert_orphaned().await;
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn orphaning_waits_for_a_resource_that_is_served_since_a_moment_ago() {
    let f = Fixture::new();
    f.work().await;
    f.h.fail_lists(&WIDGETS, None);
    let widgets = served(&WIDGETS, "Widget", true);
    f.discovery.0.lock().unwrap().resources.push(widgets);
    let owner = f.create(&CONFIG_MAPS, "ns", "owner", &[]).await;
    let owned = owned_by("v1", "ConfigMap", &owner, true);
    f.create(&WIDGETS, "ns", "part", &[owned]).await;
    f.delete(&CONFIG_MAPS, "ns", "owner", PropagationPolicy::Orphan)
        .await;
    f.work().await;
    assert_eq!(f.names(&CONFIG_MAPS, "ns").await, ["owner"]);
    f.h.advance(RESYNC_PERIOD * 2).await;
    assert_eq!(f.names(&CONFIG_MAPS, "ns").await, ["owner"]);

    f.h.answer_lists(&WIDGETS);
    f.work().await;
    assert!(f.names(&CONFIG_MAPS, "ns").await.is_empty());
    let part = f.h.try_get(&WIDGETS, "ns", "part").await.unwrap();
    assert!(part.meta.owner_references.is_empty());
    f.stop().await;
}

fn undiscovered(group_version: &str, cause: Undiscovered) -> DiscoveryFailure {
    DiscoveryFailure {
        group_version: group_version.into(),
        message: "unreachable".into(),
        cause,
    }
}

#[tokio::test(start_paused = true)]
async fn orphaning_waits_for_definitions_that_are_not_loaded_yet() {
    let f = Fixture::new();
    f.deployment().await;
    f.work().await;
    let failure = undiscovered("apiextensions.k8s.io/v1", Undiscovered::Loading);
    f.discovery.0.lock().unwrap().failures.push(failure);
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.h.advance(REMOTE_PATIENCE * 4).await;
    f.assert_waits_for_orphans().await;

    f.discovery.0.lock().unwrap().failures.clear();
    f.h.advance(RESYNC_PERIOD).await;
    f.assert_orphaned().await;
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_extension_api_server_that_is_away_holds_up_orphaning_for_a_while() {
    let f = Fixture::new();
    f.deployment().await;
    f.work().await;
    let failure = undiscovered("metrics.example.com/v1", Undiscovered::Remote(None));
    f.discovery.0.lock().unwrap().failures.push(failure);
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.h.advance(REMOTE_PATIENCE - Duration::from_secs(1)).await;
    f.assert_waits_for_orphans().await;

    f.work().await;
    f.assert_orphaned().await;
    let event = |reason: &str, message: &str| (reason.to_owned(), message.to_owned());
    assert_eq!(
        f.h.events().await,
        [
            event(
                "OrphaningDelayed",
                "waiting for the complete list of metrics.example.com/v1"
            ),
            event(
                "OrphaningIncomplete",
                "dependents were not looked for in metrics.example.com/v1"
            ),
        ]
    );
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_remote_resource_that_cannot_be_listed_holds_up_orphaning_for_a_while() {
    let f = Fixture::new();
    f.h.fail_lists(&GAUGES, Some(Status::internal_error("away")));
    let gauges = served(&GAUGES, "Gauge", true);
    f.discovery.0.lock().unwrap().resources.push(gauges);
    f.deployment().await;
    f.h.advance(INITIAL_SYNC_TIMEOUT).await;
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.h.advance(REMOTE_PATIENCE - Duration::from_secs(1)).await;
    f.assert_waits_for_orphans().await;

    f.work().await;
    f.assert_orphaned().await;
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_group_without_anything_to_follow_does_not_hold_up_orphaning() {
    let f = Fixture::new();
    f.deployment().await;
    f.work().await;
    let mut gauges = served(&GAUGES, "Gauge", true);
    gauges.verbs = Verbs::GET.union(Verbs::LIST);
    let cause = Undiscovered::Remote(Some(vec![gauges]));
    let failure = undiscovered("metrics.example.com/v1", cause);
    f.discovery.0.lock().unwrap().failures.push(failure);
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.work().await;
    f.assert_orphaned().await;
    assert!(f.h.events().await.is_empty());
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_object_that_cannot_be_taken_in_holds_up_orphaning_but_no_other_object() {
    let f = Fixture::new();
    f.collector.state().breaking = Some("web-1".into());
    f.deployment().await;
    let stale = json!({"apiVersion": "v1", "kind": "ConfigMap", "name": "gone", "uid": "gone-uid"});
    f.create(&REPLICA_SETS, "ns", "web-2", &[stale]).await;
    f.h.advance(INITIAL_SYNC_TIMEOUT * 2).await;
    assert_eq!(f.names(&REPLICA_SETS, "ns").await, ["web-1"]);
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.h.advance(RESYNC_PERIOD * 2).await;
    f.assert_waits_for_orphans().await;

    f.collector.state().breaking = None;
    f.h.advance(RESYNC_PERIOD).await;
    f.work().await;
    f.assert_orphaned().await;
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn dependents_whose_events_are_late_are_orphaned() {
    let f = Fixture::new();
    f.work().await;
    f.h.client.hold_events(&REPLICA_SETS);
    f.deployment().await;
    let role = f.create(&CLUSTER_ROLES, "", "role", &[]).await;
    let owner = owned_by("rbac.authorization.k8s.io/v1", "ClusterRole", &role, true);
    f.create(&REPLICA_SETS, "other", "owned", &[owner]).await;
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.delete(&CLUSTER_ROLES, "", "role", PropagationPolicy::Orphan)
        .await;
    f.work().await;
    f.assert_waits_for_orphans().await;
    f.h.advance(EVENTS_TIMEOUT).await;
    f.assert_waits_for_orphans().await;
    let expected = "waiting for the complete list of replicasets.apps".to_owned();
    assert!(
        f.h.events()
            .await
            .contains(&("OrphaningDelayed".to_owned(), expected))
    );

    f.h.client.release_events();
    f.h.advance(RESYNC_PERIOD).await;
    f.assert_orphaned().await;
    assert!(f.names(&CLUSTER_ROLES, "").await.is_empty());
    let left = f.h.try_get(&REPLICA_SETS, "other", "owned").await.unwrap();
    assert!(left.meta.owner_references.is_empty());
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn thousands_of_owners_cost_no_lists_and_few_bookmarks() {
    const OWNERS: usize = 2000;
    // Fewer events at a time than end a watch.
    const BATCH: usize = 250;
    let f = Fixture::new();
    let names: Vec<String> = (0..OWNERS).map(|n| format!("owner-{n}")).collect();
    for batch in names.chunks(BATCH) {
        for name in batch {
            let owner = f.create(&CONFIG_MAPS, "ns", name, &[]).await;
            let owner = owned_by("v1", "ConfigMap", &owner, true);
            f.create(&PODS, "ns", name, &[owner]).await;
        }
        f.h.settle().await;
    }
    f.work().await;
    let (lists, bookmarks) = f.h.asked();
    for batch in names.chunks(BATCH) {
        for name in batch {
            f.delete(&CONFIG_MAPS, "ns", name, PropagationPolicy::Orphan)
                .await;
        }
        f.h.settle().await;
    }
    f.work().await;
    assert!(f.names(&CONFIG_MAPS, "ns").await.is_empty());
    let left = f.h.pods("ns").await;
    assert_eq!(left.len(), OWNERS);
    assert!(left.iter().all(|pod| pod.meta.owner_references.is_empty()));
    let (lists_after, bookmarks_after) = f.h.asked();
    assert_eq!(lists_after, lists);
    let bookmarks = bookmarks_after - bookmarks;
    assert!(bookmarks <= OWNERS / 10, "{bookmarks}");
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_refused_dependent_keeps_its_owner_but_no_other_dependent() {
    let f = Fixture::new();
    f.deployment().await;
    let owner = f.h.try_get(&DEPLOYMENTS, "ns", "web").await.unwrap();
    let owner = owned_by("apps/v1", "Deployment", &owner, true);
    f.create(&PODS, "ns", "second", &[owner]).await;
    f.work().await;
    f.h.fail_patches("web-1", Some(Status::internal_error("refused")));
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.work().await;
    f.assert_waits_for_orphans().await;
    let second = f.h.try_get(&PODS, "ns", "second").await.unwrap();
    assert!(second.meta.owner_references.is_empty());

    f.h.answer_patches();
    f.h.advance(RESYNC_PERIOD).await;
    f.assert_orphaned().await;
    f.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_owner_that_takes_long_does_not_hold_up_the_others() {
    let f = Fixture::new();
    f.deployment().await;
    let role = f.create(&CLUSTER_ROLES, "", "role", &[]).await;
    let owner = owned_by("rbac.authorization.k8s.io/v1", "ClusterRole", &role, true);
    f.create(&PODS, "ns", "slow", &[owner]).await;
    f.work().await;
    f.h.fail_patches("slow", None);
    f.delete(&CLUSTER_ROLES, "", "role", PropagationPolicy::Orphan)
        .await;
    f.work().await;
    assert_eq!(f.names(&CLUSTER_ROLES, "").await, ["role"]);
    f.delete(&DEPLOYMENTS, "ns", "web", PropagationPolicy::Orphan)
        .await;
    f.work().await;
    f.assert_orphaned().await;
    assert_eq!(f.names(&CLUSTER_ROLES, "").await, ["role"]);

    f.h.answer_patches();
    f.work().await;
    assert!(f.names(&CLUSTER_ROLES, "").await.is_empty());
    f.stop().await;
}
