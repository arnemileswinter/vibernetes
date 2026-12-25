use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use serde_json::{Value, json};
use v8s_api::client::BoxFuture;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::selector::labels::Selector;

use super::resource::{PODS, REPLICA_SETS};
use super::testing::{Harness, START, metric, pod_template};
use super::*;

fn pod(name: &str, app: &str, owner_uid: Option<&str>) -> Value {
    let owners: Vec<Value> = owner_uid
        .map(|uid| json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "rs", "uid": uid, "controller": true}))
        .into_iter()
        .collect();
    json!({"apiVersion": "v1", "kind": "Pod", "metadata": {
        "name": name, "labels": {"app": app}, "ownerReferences": owners,
    }})
}

#[tokio::test(start_paused = true)]
async fn one_informer_serves_every_handler_and_index() {
    let h = Harness::new();
    h.create(&PODS, "a", &pod("p1", "web", Some("u1"))).await;
    h.create(&PODS, "a", &pod("p2", "db", None)).await;
    h.create(&PODS, "ab", &pod("p3", "web", Some("u1"))).await;

    let informer = h.ctx.informers.informer(&PODS);
    assert!(Arc::ptr_eq(&informer, &h.ctx.informers.informer(&PODS)));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    informer.on_change(move |change| {
        let kind = match change {
            Change::Added { .. } => "add",
            Change::Updated { .. } => "update",
            Change::Deleted { .. } => "delete",
        };
        log.lock().unwrap().push(format!("{kind} {}", change.key()));
    });
    h.ctx.informers.wait_synced().await;
    assert!(h.ctx.informers.unsynced().is_empty());
    assert_eq!(*seen.lock().unwrap(), ["add a/p1", "add a/p2", "add ab/p3"]);

    let names = |objects: Vec<v8s_api::client::Object>| -> Vec<String> {
        objects
            .iter()
            .map(|o| ObjectKey::of(o).to_string())
            .collect()
    };
    assert_eq!(names(informer.list()), ["a/p1", "a/p2", "ab/p3"]);
    assert_eq!(names(informer.in_namespace("a")), ["a/p1", "a/p2"]);
    assert_eq!(
        names(informer.select("a", &Selector::parse("app=web").unwrap())),
        ["a/p1"]
    );
    assert_eq!(names(informer.controlled_by("u1")), ["a/p1", "ab/p3"]);
    assert!(informer.get("a", "p2").is_some() && informer.get("a", "nope").is_none());

    // A handler that arrives late is told what exists, then what changes.
    let late = Arc::new(AtomicUsize::new(0));
    let count = late.clone();
    informer.on_change(move |_| {
        count.fetch_add(1, Ordering::Relaxed);
    });
    assert_eq!(late.load(Ordering::Relaxed), 3);

    h.patch(
        &PODS,
        "a",
        "p1",
        &json!({"metadata": {"ownerReferences": null}}),
    )
    .await;
    h.delete(&PODS, "ab", "p3").await;
    h.settle().await;
    assert_eq!(seen.lock().unwrap()[3..], ["update a/p1", "delete ab/p3"]);
    assert_eq!(late.load(Ordering::Relaxed), 5);
    assert!(informer.controlled_by("u1").is_empty());
    h.stop().await;
}

/// Keeps one pod per ReplicaSet object, the least a controller can do with the framework.
struct OnePod {
    sets: Arc<Informer>,
    pods: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    pod_control: PodControl,
    fail_once: AtomicUsize,
}

impl Reconciler for OnePod {
    fn name(&self) -> &'static str {
        "one-pod"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.sets]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            if self.fail_once.swap(0, Ordering::Relaxed) == 1 {
                return Err(Error::Invalid("first attempt fails".into()));
            }
            let Some(set) = self.sets.get_key(key) else {
                return Ok(());
            };
            if !self.pods.controlled_by(&set.meta.uid).is_empty() {
                return Ok(());
            }
            let owner = Owner {
                resource: &REPLICA_SETS,
                api_version: "apps/v1",
                kind: "ReplicaSet",
                meta: &set.meta,
            };
            let template = pod_template(&json!({"app": "web"}));
            self.pod_control.create(&owner, &template, |_| {}).await?;
            Ok(())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_reconciler_runs_from_changes_to_pods_and_events() {
    let mut h = Harness::new();
    let controller = Arc::new(OnePod {
        sets: h.ctx.informers.informer(&REPLICA_SETS),
        pods: h.ctx.informers.informer(&PODS),
        queue: WorkQueue::default(),
        pod_control: h.ctx.pod_control("one-pod", "one-pod"),
        fail_once: AtomicUsize::new(1),
    });
    let weak = Arc::downgrade(&controller);
    controller.sets.on_change(move |change| {
        if let Some(controller) = weak.upgrade() {
            controller.queue.add(change.key().clone());
        }
    });
    h.start(controller.clone());

    let set = json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {"name": "web"}});
    h.create(&REPLICA_SETS, "ns", &set).await;
    h.run_until("ns", || async {
        h.run_pending_pods("ns").await == 0 && !h.pods("ns").await.is_empty()
    })
    .await;

    let pods: Vec<Pod> = h.list_as(&PODS, "ns").await;
    assert_eq!(
        pods.len(),
        1,
        "the failed sync was retried, the pod created once"
    );
    let name = pods[0].metadata.name.clone().unwrap();
    assert!(name.starts_with("web-"));
    assert!(is_pod_ready(&pods[0]) && is_pod_active(&pods[0]));
    assert_eq!(
        pods[0].spec.as_ref().unwrap().node_name.as_deref(),
        Some("node-1")
    );
    assert_eq!(
        h.now().as_second(),
        pods[0]
            .status
            .as_ref()
            .unwrap()
            .start_time
            .as_ref()
            .unwrap()
            .0
            .as_second()
    );
    assert_eq!(
        h.events().await,
        [(
            "SuccessfulCreate".to_owned(),
            format!("Created pod: {name}")
        )]
    );

    h.unready_pod("ns", &name).await;
    let unready: Pod = h.get(&PODS, "ns", &name).await;
    assert!(!is_pod_ready(&unready));
    h.finish_pod("ns", &name, "Succeeded").await;
    let finished: Pod = h.get(&PODS, "ns", &name).await;
    assert!(is_pod_terminal(&finished));

    h.advance(Duration::from_secs(60)).await;
    assert!(h.now().as_second() >= START + 60);
    assert!(h.try_get(&PODS, "ns", "missing").await.is_none());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn what_no_event_announced_is_found_by_the_next_resync() {
    let mut h = Harness::new();
    // No handler queues anything.
    let controller = Arc::new(OnePod {
        sets: h.ctx.informers.informer(&REPLICA_SETS),
        pods: h.ctx.informers.informer(&PODS),
        queue: WorkQueue::default(),
        pod_control: h.ctx.pod_control("one-pod", "one-pod"),
        fail_once: AtomicUsize::new(0),
    });
    h.start(controller);
    let set = json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {"name": "web"}});
    h.create(&REPLICA_SETS, "ns", &set).await;
    h.advance(RESYNC / 2).await;
    assert!(h.pods("ns").await.is_empty());

    h.advance(RESYNC * 2).await;
    let pods = h.pods("ns").await;
    assert_eq!(pods.len(), 1);
    h.delete(&PODS, "ns", &pods[0].meta.name).await;
    h.advance(RESYNC).await;
    assert_eq!(h.pods("ns").await.len(), 1, "and by the one after it");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn repeated_events_are_counted_and_floods_are_cut() {
    let h = Harness::new();
    let set = h
        .create(
            &REPLICA_SETS,
            "ns",
            &json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "metadata": {"name": "web"}}),
        )
        .await;
    let owner = Owner {
        resource: &REPLICA_SETS,
        api_version: "apps/v1",
        kind: "ReplicaSet",
        meta: &set.meta,
    };
    let recorder = h.ctx.recorder("test-controller");
    for _ in 0..3 {
        recorder.event(
            &owner,
            EventType::Warning,
            "FailedCreate",
            "Error creating: no",
        );
    }
    recorder.event(
        &owner,
        EventType::Normal,
        "SuccessfulCreate",
        "Created pod: a",
    );
    h.settle().await;

    let events: Vec<Value> = h.list_as(&resource::EVENTS, "ns").await;
    assert_eq!(events.len(), 2);
    let failed = events
        .iter()
        .find(|e| e["reason"] == "FailedCreate")
        .unwrap();
    assert_eq!(failed["count"], 3);
    assert_eq!(failed["type"], "Warning");
    assert_eq!(failed["source"]["component"], "test-controller");
    assert_eq!(failed["involvedObject"]["kind"], "ReplicaSet");
    assert_eq!(failed["involvedObject"]["uid"], &*set.meta.uid);
    assert!(
        failed["metadata"]["name"]
            .as_str()
            .unwrap()
            .starts_with("web.")
    );

    // 25 events at once per object; 4 are spent.
    for i in 0..30 {
        recorder.event(&owner, EventType::Normal, "Flood", format!("event {i}"));
    }
    h.settle().await;
    let floods = h
        .events()
        .await
        .iter()
        .filter(|(reason, _)| reason == "Flood")
        .count();
    assert_eq!(floods, 21);
    h.stop().await;
}

/// Panics on the first sync of each key and counts the syncs that came to an end.
struct PanicsOnce {
    queue: WorkQueue<ObjectKey>,
    panicked: Mutex<Vec<ObjectKey>>,
    synced: AtomicUsize,
}

impl Reconciler for PanicsOnce {
    fn name(&self) -> &'static str {
        "panics-once"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        Vec::new()
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            let first = {
                let mut panicked = self.panicked.lock().unwrap();
                let first = !panicked.contains(key);
                if first {
                    panicked.push(key.clone());
                }
                first
            };
            assert!(!first, "the first sync of {key} panics");
            self.synced.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn a_worker_that_panics_is_replaced_and_counted_and_its_key_comes_back() {
    let mut h = Harness::new();
    let controller = Arc::new(PanicsOnce {
        queue: WorkQueue::default(),
        panicked: Mutex::new(Vec::new()),
        synced: AtomicUsize::new(0),
    });
    let before = metrics::worker_restarts("panics-once");
    h.start(controller.clone());
    // More keys than workers: without replacements the controller would run dry.
    for name in ["a", "b", "c", "d", "e", "f", "g", "h"] {
        controller.queue.add(ObjectKey::new("default", name));
    }
    h.advance(Duration::from_secs(600)).await;
    assert_eq!(controller.synced.load(Ordering::Relaxed), 8);
    assert_eq!(metrics::worker_restarts("panics-once") - before, 8);
    h.stop().await;
}

/// Takes ten seconds for each key.
struct Slow(WorkQueue<ObjectKey>);

impl Reconciler for Slow {
    fn name(&self) -> &'static str {
        "slow"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.0
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        Vec::new()
    }

    fn sync<'a>(&'a self, _: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn the_age_of_the_syncs_under_way_is_measured() {
    // Rounded: the harness waits a moment longer than it is told to.
    let ages = || {
        [
            "workqueue_unfinished_work_seconds",
            "workqueue_longest_running_processor_seconds",
        ]
        .map(|name| metric(&metrics::METRICS, name, &[("name", "slow")]).round() as i64)
    };
    let mut h = Harness::new();
    let controller = Arc::new(Slow(WorkQueue::default()));
    h.start(controller.clone());
    h.settle().await;
    controller.0.add(ObjectKey::new("ns", "first"));
    h.advance(Duration::from_secs(4)).await;
    assert_eq!(ages(), [4, 4]);
    controller.0.add(ObjectKey::new("ns", "second"));
    h.advance(Duration::from_secs(2)).await;
    assert_eq!(ages(), [8, 6]);
    h.advance(Duration::from_secs(20)).await;
    assert_eq!(ages(), [0, 0]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_handler_that_panics_misses_one_change_and_the_others_none() {
    let h = Harness::new();
    let informer = h.ctx.informers.informer(&PODS);
    informer.on_change(|change| {
        assert_ne!(&*change.key().name, "broken", "it breaks its handler");
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    informer.on_change(move |change| log.lock().unwrap().push(change.key().name.to_string()));
    let before = metrics::worker_restarts("/v1, Resource=pods");
    for name in ["a", "broken", "c"] {
        h.create(&PODS, "ns", &pod(name, "web", None)).await;
    }
    h.settle().await;
    let mut names = seen.lock().unwrap().clone();
    names.sort_unstable();
    assert_eq!(names, ["a", "broken", "c"]);
    assert_eq!(metrics::worker_restarts("/v1, Resource=pods"), before);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_follower_that_panics_begins_again_after_growing_waits() {
    let runs = AtomicUsize::new(0);
    restarted_on_panic("follower", || async {
        let run = runs.fetch_add(1, Ordering::Relaxed);
        assert!(run >= 3, "run {run} panics");
    })
    .await;
    assert_eq!(runs.load(Ordering::Relaxed), 4);
    assert_eq!(metrics::worker_restarts("follower"), 3);
}
