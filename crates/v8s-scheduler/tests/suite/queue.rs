use std::collections::BTreeSet;
use std::time::Duration;

use tokio::time::Instant;
use v8s_api::client::cache::ObjectKey;
use v8s_scheduler::plugins::Plugin;
use v8s_scheduler::queue::{ClusterEvent, MAX_UNSCHEDULABLE, Queue};

fn key(name: &str) -> ObjectKey {
    ObjectKey::new("default", name)
}

fn add(queue: &mut Queue, name: &str, priority: i32, now: Instant) {
    queue.upsert(name, key(name), priority, false, now);
}

fn pop(queue: &mut Queue, now: Instant) -> Option<String> {
    queue.pop(now).map(|(uid, _)| uid.to_string())
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn by(plugin: Plugin) -> BTreeSet<Plugin> {
    BTreeSet::from([plugin])
}

#[test]
fn higher_priority_first_then_first_come() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "low-1", 0, t);
    add(&mut queue, "high", 1000, t + secs(1));
    add(&mut queue, "low-2", 0, t + secs(2));
    add(&mut queue, "negative", -5, t);
    let order: Vec<String> = std::iter::from_fn(|| pop(&mut queue, t + secs(3))).collect();
    assert_eq!(order, ["high", "low-1", "low-2", "negative"]);
    assert_eq!(
        queue.len(),
        4,
        "popped pods stay known until their attempt ends"
    );
}

#[test]
fn errors_back_off_from_one_second_to_ten() {
    let mut now = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 0, now);
    for expected in [1, 2, 4, 8, 10, 10] {
        assert_eq!(pop(&mut queue, now).as_deref(), Some("p"));
        queue.done_error("p", now);
        // The second the back-off ends in is served in full.
        let wake = now + secs(expected + 1);
        assert_eq!(queue.next_wake(), Some(wake));
        assert_eq!(pop(&mut queue, wake - Duration::from_millis(1)), None);
        now = wake;
    }
    assert_eq!(pop(&mut queue, now).as_deref(), Some("p"));
    queue.done_scheduled("p");
    assert!(queue.is_empty());
    assert_eq!(queue.next_wake(), None);
}

#[test]
fn unschedulable_pods_wait_for_a_change_that_may_help() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 0, t);
    assert!(pop(&mut queue, t).is_some());
    queue.done_unschedulable("p", by(Plugin::NodeResourcesFit), t);
    assert_eq!(pop(&mut queue, t + secs(30)), None);

    // A new pod elsewhere does nothing for a pod short of resources.
    queue.cluster_changed(ClusterEvent::AssignedPodChanged, t + secs(30));
    queue.cluster_changed(ClusterEvent::ClaimChanged, t + secs(30));
    assert_eq!(pop(&mut queue, t + secs(31)), None);

    queue.cluster_changed(ClusterEvent::AssignedPodRemoved, t + secs(40));
    assert_eq!(pop(&mut queue, t + secs(40)).as_deref(), Some("p"));
}

#[test]
fn a_helped_pod_backs_off_only_while_others_are_ready() {
    let t = Instant::now();
    let ms = |n| t + Duration::from_millis(n);
    let mut queue = Queue::default();
    add(&mut queue, "p", 1000, t);
    assert!(pop(&mut queue, t).is_some());
    queue.done_unschedulable("p", by(Plugin::NodeAffinity), t);
    for name in ["q", "r"] {
        add(&mut queue, name, 0, t);
    }
    queue.cluster_changed(ClusterEvent::NodeChanged, ms(100));
    assert_eq!(queue.counts().get("backoff"), Some(&1));
    assert_eq!(pop(&mut queue, ms(500)).as_deref(), Some("q"));
    assert_eq!(pop(&mut queue, ms(500)).as_deref(), Some("r"));
    assert_eq!(pop(&mut queue, ms(500)).as_deref(), Some("p"));
}

#[test]
fn a_pod_whose_backoff_is_over_competes_by_priority() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 1000, t);
    assert!(pop(&mut queue, t).is_some());
    queue.done_unschedulable("p", by(Plugin::NodeAffinity), t);
    add(&mut queue, "q", 0, t);
    queue.cluster_changed(ClusterEvent::NodeChanged, t);
    assert_eq!(pop(&mut queue, t + secs(2)).as_deref(), Some("p"));
}

#[test]
fn early_tries_go_by_the_second_the_backoff_ends_in_then_by_priority() {
    let t = Instant::now();
    let ms = |n| t + Duration::from_millis(n);
    let mut queue = Queue::default();
    for (name, priority) in [("late", 1000), ("low", 0), ("high", 5)] {
        add(&mut queue, name, priority, t);
    }
    while pop(&mut queue, t).is_some() {}
    queue.done_unschedulable("low", by(Plugin::NodeAffinity), ms(100));
    queue.done_unschedulable("high", by(Plugin::NodeAffinity), ms(900));
    queue.done_unschedulable("late", by(Plugin::NodeAffinity), ms(1100));
    queue.cluster_changed(ClusterEvent::NodeChanged, ms(1200));
    let order: Vec<String> = std::iter::from_fn(|| pop(&mut queue, ms(1200))).collect();
    assert_eq!(order, ["high", "low", "late"]);
}

#[test]
fn a_pod_that_failed_on_an_error_is_not_tried_early() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 0, t);
    assert!(pop(&mut queue, t).is_some());
    queue.done_error("p", t);
    queue.cluster_changed(ClusterEvent::NodeChanged, t);
    assert_eq!(pop(&mut queue, t + secs(1)), None);
    assert_eq!(pop(&mut queue, t + secs(2)).as_deref(), Some("p"));
}

#[test]
fn a_rejection_ends_a_row_of_errors() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 0, t);
    let mut now = t;
    for _ in 0..4 {
        assert!(pop(&mut queue, now).is_some());
        queue.done_error("p", now);
        now += secs(20);
    }
    assert!(pop(&mut queue, now).is_some());
    queue.done_unschedulable("p", by(Plugin::NodeAffinity), now);
    queue.cluster_changed(ClusterEvent::NodeChanged, now);
    assert_eq!(
        queue.next_wake(),
        Some(now + secs(2)),
        "its first rejection"
    );
    assert!(pop(&mut queue, now).is_some());
    queue.done_error("p", now);
    assert_eq!(
        queue.next_wake(),
        Some(now + secs(2)),
        "a new row of errors"
    );
}

#[test]
fn the_backoff_is_configurable() {
    let t = Instant::now();
    let mut queue = Queue::new(secs(3), secs(5));
    add(&mut queue, "p", 0, t);
    let mut now = t;
    for expected in [3, 5, 5] {
        assert!(pop(&mut queue, now).is_some());
        queue.done_error("p", now);
        assert_eq!(queue.next_wake(), Some(now + secs(expected + 1)));
        now += secs(expected + 1);
    }
}

#[test]
fn a_departing_pod_does_not_help_against_node_rules() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 0, t);
    assert!(pop(&mut queue, t).is_some());
    queue.done_unschedulable("p", by(Plugin::TaintToleration), t);
    queue.cluster_changed(ClusterEvent::AssignedPodRemoved, t + secs(5));
    assert_eq!(pop(&mut queue, t + secs(5)), None);
    queue.cluster_changed(ClusterEvent::NodeChanged, t + secs(5));
    assert_eq!(pop(&mut queue, t + secs(5)).as_deref(), Some("p"));
}

#[test]
fn affinity_rejections_are_helped_by_pods_arriving() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 0, t);
    assert!(pop(&mut queue, t).is_some());
    queue.done_unschedulable("p", by(Plugin::InterPodAffinity), t);
    queue.cluster_changed(ClusterEvent::AssignedPodChanged, t + secs(5));
    assert_eq!(pop(&mut queue, t + secs(5)).as_deref(), Some("p"));
}

#[test]
fn a_change_during_the_attempt_makes_the_verdict_stale() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 0, t);
    assert!(pop(&mut queue, t).is_some());
    queue.cluster_changed(ClusterEvent::NodeChanged, t);
    queue.done_unschedulable("p", by(Plugin::NodeResourcesFit), t);
    // Not parked: tried again without any further change.
    assert_eq!(pop(&mut queue, t + secs(1)).as_deref(), Some("p"));

    // A change that helps no plugin that turned the pod down does not count.
    queue.cluster_changed(ClusterEvent::ClaimChanged, t + secs(1));
    queue.done_unschedulable("p", by(Plugin::NodeResourcesFit), t + secs(1));
    assert_eq!(pop(&mut queue, t + secs(30)), None);
    queue.cluster_changed(ClusterEvent::AssignedPodRemoved, t + secs(30));
    assert_eq!(pop(&mut queue, t + secs(30)).as_deref(), Some("p"));

    // A change before the attempt started does not count.
    queue.done_unschedulable("p", by(Plugin::NodeResourcesFit), t + secs(31));
    assert_eq!(pop(&mut queue, t + secs(60)), None);

    // The pod's own change does.
    queue.upsert("p", key("p"), 0, false, t + secs(60));
    assert!(pop(&mut queue, t + secs(60)).is_some());
    queue.upsert("p", key("p"), 0, false, t + secs(60));
    queue.done_unschedulable("p", by(Plugin::NodeAffinity), t + secs(60));
    assert_eq!(pop(&mut queue, t + secs(60)).as_deref(), Some("p"));
}

#[test]
fn parked_pods_are_retried_after_five_minutes() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 0, t);
    assert!(pop(&mut queue, t).is_some());
    queue.done_unschedulable("p", by(Plugin::TaintToleration), t);
    assert_eq!(queue.next_wake(), Some(t + MAX_UNSCHEDULABLE));
    assert_eq!(pop(&mut queue, t + MAX_UNSCHEDULABLE - secs(1)), None);
    assert_eq!(pop(&mut queue, t + MAX_UNSCHEDULABLE).as_deref(), Some("p"));
}

#[test]
fn gated_pods_wait_until_the_gates_are_gone() {
    let t = Instant::now();
    let mut queue = Queue::default();
    queue.upsert("p", key("p"), 0, true, t);
    queue.cluster_changed(ClusterEvent::NodeChanged, t);
    assert_eq!(pop(&mut queue, t + secs(600)), None);
    assert_eq!(queue.counts().get("gated"), Some(&1));
    queue.upsert("p", key("p"), 0, false, t + secs(600));
    assert_eq!(pop(&mut queue, t + secs(600)).as_deref(), Some("p"));
}

#[test]
fn an_updated_pod_is_tried_again_and_a_removed_one_never() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "p", 0, t);
    add(&mut queue, "q", 0, t);
    assert_eq!(pop(&mut queue, t).as_deref(), Some("p"));
    queue.done_unschedulable("p", by(Plugin::NodeAffinity), t);
    queue.upsert("p", key("p"), 7, false, t + secs(20));
    assert_eq!(
        pop(&mut queue, t + secs(20)).as_deref(),
        Some("p"),
        "its new priority puts it first"
    );
    queue.remove("q");
    assert!(!queue.contains("q"));
    assert_eq!(pop(&mut queue, t + secs(20)), None);
}

#[test]
fn failed_pods_queue_behind_their_peers() {
    let t = Instant::now();
    let mut queue = Queue::default();
    add(&mut queue, "a", 0, t);
    add(&mut queue, "b", 0, t + secs(1));
    assert_eq!(pop(&mut queue, t + secs(2)).as_deref(), Some("a"));
    queue.done_error("a", t + secs(2));
    assert_eq!(pop(&mut queue, t + secs(10)).as_deref(), Some("b"));
    assert_eq!(pop(&mut queue, t + secs(10)).as_deref(), Some("a"));
}
