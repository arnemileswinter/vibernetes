use std::time::Duration;

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time as MetaTime;
use k8s_openapi::jiff::Timestamp;
use serde_json::{Value, json};
use v8s_api::intstr::IntOrString;
use v8s_api::time::Time;

use super::model::{
    Annotations, Condition, DESIRED_REPLICAS_ANNOTATION, DeploymentStatus, MAX_REPLICAS_ANNOTATION,
    REVISION_HISTORY_ANNOTATION, ReplicaSetCondition, Resize, RollingUpdate, Strategy,
    find_active_or_latest, resolve_fenceposts,
};
use super::status::{
    AVAILABLE, NEW_RS_AVAILABLE, REPLICA_FAILURE, REPLICA_SET_UPDATED, deployment_progressing,
    deployment_timed_out, remove_condition,
};
use super::*;
use crate::framework::resource::EVENTS;
use crate::framework::testing::{Harness, pod_template};
use crate::replicaset::{Kind, ReplicaSetController};

fn at(secs: i64) -> Timestamp {
    Timestamp::from_second(secs).unwrap()
}

fn deployment(replicas: i32, max_surge: i32, max_unavailable: i32) -> Deployment {
    let mut d = Deployment {
        name: "foo".into(),
        ..Deployment::default()
    };
    d.spec.replicas = replicas;
    d.spec.template = pod_template(&json!({"foo": "bar"}));
    d.spec.progress_deadline_seconds = Some(600);
    d.spec.revision_history_limit = Some(10);
    d.spec.strategy = Strategy {
        type_: Some("RollingUpdate".into()),
        rolling_update: Some(RollingUpdate {
            max_surge: Some(IntOrString::Int(max_surge)),
            max_unavailable: Some(IntOrString::Int(max_unavailable)),
        }),
    };
    d
}

fn rs(name: &str, replicas: i32, created: i64) -> ReplicaSet {
    let mut set = ReplicaSet {
        name: name.into(),
        uid: name.into(),
        created: Some(Time::from_unix(created)),
        ..ReplicaSet::default()
    };
    set.spec.replicas = replicas;
    set
}

fn rs_status(name: &str, spec: i32, status: i32, available: i32) -> ReplicaSet {
    let mut set = rs(name, spec, 0);
    set.status.replicas = status;
    set.status.ready_replicas = available;
    set.status.available_replicas = available;
    set
}

fn annotated(mut set: ReplicaSet, desired: i32, max: i32) -> ReplicaSet {
    set_replicas_annotations(&mut set.annotations, desired, max);
    set
}

fn percent(value: &str) -> IntOrString {
    IntOrString::String(value.into())
}

#[test]
fn resolve_fenceposts_table() {
    let none: Option<&str> = None;
    let cases = [
        (Some("0%"), Some("0%"), 0, (0, 1)),
        (Some("39%"), Some("39%"), 10, (4, 3)),
        (none, Some("39%"), 10, (0, 3)),
        (Some("39%"), none, 10, (4, 0)),
        (none, none, 10, (0, 1)),
    ];
    for (surge, unavailable, desired, want) in cases {
        let surge = surge.map(percent);
        let unavailable = unavailable.map(percent);
        assert_eq!(
            resolve_fenceposts(surge.as_ref(), unavailable.as_ref(), desired),
            want,
            "{surge:?} {unavailable:?}"
        );
    }
}

#[test]
fn defaults_are_a_quarter_rounded_apart() {
    let object = Object::from_bytes(
        json!({"metadata": {"name": "d", "namespace": "ns"}, "spec": {"replicas": 10}})
            .to_string()
            .into(),
    )
    .unwrap();
    let d = Deployment::decode(&object).unwrap();
    assert!(d.is_rolling_update());
    assert_eq!((d.max_surge(), d.max_unavailable()), (3, 2));
    assert_eq!(d.min_available(), 8);
    assert_eq!(
        (d.progress_deadline(), d.history_limit()),
        (Some(600), Some(10))
    );
}

#[test]
fn max_unavailable_table() {
    let with = |replicas, unavailable: IntOrString| {
        let mut d = deployment(replicas, 1, 0);
        d.spec.strategy.rolling_update = Some(RollingUpdate {
            max_surge: Some(IntOrString::Int(1)),
            max_unavailable: Some(unavailable),
        });
        d
    };
    assert_eq!(with(10, IntOrString::Int(3)).max_unavailable(), 3);
    assert_eq!(with(5, IntOrString::Int(10)).max_unavailable(), 5);
    assert_eq!(with(10, percent("50%")).max_unavailable(), 5);
    assert_eq!(with(1, percent("50%")).max_unavailable(), 0);
    assert_eq!(with(0, IntOrString::Int(3)).max_unavailable(), 0);
    let mut recreate = with(10, IntOrString::Int(3));
    recreate.spec.strategy.type_ = Some("Recreate".into());
    assert_eq!((recreate.max_unavailable(), recreate.max_surge()), (0, 0));
    let mut zero = with(10, IntOrString::Int(0));
    zero.spec.strategy.rolling_update = Some(RollingUpdate {
        max_surge: Some(IntOrString::Int(0)),
        max_unavailable: Some(IntOrString::Int(0)),
    });
    assert_eq!(zero.max_unavailable(), 1, "both zero would never progress");
}

#[test]
fn new_rs_new_replicas_table() {
    // (strategy, deployment replicas, new set replicas, max surge, expected)
    let cases = [
        ("RollingUpdate", 1, 5, 1, 5),
        ("RollingUpdate", 6, 2, 10, 6),
        ("Recreate", 3, 1, 1, 3),
    ];
    for (strategy, replicas, new_replicas, surge, want) in cases {
        let mut d = deployment(replicas, surge, 1);
        d.spec.strategy.type_ = Some(strategy.into());
        let other = rs("rs5", 5, 0);
        assert_eq!(new_set_new_replicas(&d, &[&other], new_replicas), want);
    }
}

#[test]
fn reconcile_new_replica_set_table() {
    // (deployment replicas, max surge, old replicas, new replicas, expected new size)
    let cases = [
        (10, 0, 10, 0, 0),
        (10, 2, 10, 0, 2),
        (10, 2, 5, 0, 7),
        (10, 2, 10, 2, 2),
    ];
    for (replicas, surge, old_replicas, new_replicas, want) in cases {
        let d = deployment(replicas, surge, 0);
        let new = rs("new", new_replicas, 0);
        let old = rs("old", old_replicas, 0);
        assert_eq!(new_set_new_replicas(&d, &[&new, &old], new_replicas), want);
    }
}

#[test]
fn scale_table() {
    const NEW: i64 = 7200;
    const OLD: i64 = 3600;
    const OLDER: i64 = 0;
    struct Case {
        name: &'static str,
        d: Deployment,
        was: Deployment,
        new: Option<ReplicaSet>,
        old: Vec<ReplicaSet>,
        want: Vec<(&'static str, i32)>,
        desired: Vec<(&'static str, i32)>,
    }
    let case = |name, d, was, new, old, want| Case {
        name,
        d,
        was,
        new,
        old,
        want,
        desired: vec![],
    };
    let plain = |replicas| deployment(replicas, 0, 0);
    let mut cases = vec![
        case(
            "normal scaling event: 10 -> 12",
            plain(12),
            plain(10),
            Some(rs("v1", 10, NEW)),
            vec![],
            vec![("v1", 12)],
        ),
        case(
            "normal scaling event: 10 -> 5",
            plain(5),
            plain(10),
            Some(rs("v1", 10, NEW)),
            vec![],
            vec![("v1", 5)],
        ),
        case(
            "proportional scaling: 5 -> 10",
            plain(10),
            plain(5),
            Some(rs("v2", 2, NEW)),
            vec![rs("v1", 3, OLD)],
            vec![("v2", 4), ("v1", 6)],
        ),
        case(
            "proportional scaling: 5 -> 3",
            plain(3),
            plain(5),
            Some(rs("v2", 2, NEW)),
            vec![rs("v1", 3, OLD)],
            vec![("v2", 1), ("v1", 2)],
        ),
        case(
            "proportional scaling: 9 -> 4",
            plain(4),
            plain(9),
            Some(rs("v2", 8, NEW)),
            vec![rs("v1", 1, OLD)],
            vec![("v2", 4), ("v1", 0)],
        ),
        case(
            "proportional scaling: 7 -> 10",
            plain(10),
            plain(7),
            Some(rs("v3", 2, NEW)),
            vec![rs("v2", 3, OLD), rs("v1", 2, OLDER)],
            vec![("v3", 3), ("v2", 4), ("v1", 3)],
        ),
        case(
            "proportional scaling: 13 -> 8",
            plain(8),
            plain(13),
            Some(rs("v3", 2, NEW)),
            vec![rs("v2", 8, OLD), rs("v1", 3, OLDER)],
            vec![("v3", 1), ("v2", 5), ("v1", 2)],
        ),
        case(
            "leftover distribution: 3 -> 4 scales up the new replica set",
            plain(4),
            plain(3),
            Some(rs("v3", 1, NEW)),
            vec![rs("v2", 1, OLD), rs("v1", 1, OLDER)],
            vec![("v3", 2), ("v2", 1), ("v1", 1)],
        ),
        case(
            "leftover distribution: 3 -> 2 scales down the oldest replica set",
            plain(2),
            plain(3),
            Some(rs("v3", 1, NEW)),
            vec![rs("v2", 1, OLD), rs("v1", 1, OLDER)],
            vec![("v3", 1), ("v2", 1), ("v1", 0)],
        ),
        case(
            "proportional scaling (no new rs): 4 -> 5 scales up the latest",
            plain(5),
            plain(4),
            None,
            vec![rs("v2", 2, OLD), rs("v1", 2, OLDER)],
            vec![("v2", 3), ("v1", 2)],
        ),
        case(
            "proportional scaling: 6 -> 0",
            plain(0),
            plain(6),
            Some(rs("v3", 3, NEW)),
            vec![rs("v2", 2, OLD), rs("v1", 1, OLDER)],
            vec![("v3", 0), ("v2", 0), ("v1", 0)],
        ),
        case(
            "proportional scaling: 0 -> 6",
            plain(6),
            plain(6),
            Some(rs("v3", 0, NEW)),
            vec![rs("v2", 0, OLD), rs("v1", 0, OLDER)],
            vec![("v3", 6), ("v2", 0), ("v1", 0)],
        ),
        case(
            "deployment with surge pods",
            deployment(20, 2, 0),
            deployment(10, 2, 0),
            Some(rs("v2", 6, NEW)),
            vec![rs("v1", 6, OLD)],
            vec![("v2", 11), ("v1", 11)],
        ),
        case(
            "change both surge and size",
            deployment(50, 6, 0),
            deployment(10, 3, 0),
            Some(rs("v2", 5, NEW)),
            vec![rs("v1", 8, OLD)],
            vec![("v2", 22), ("v1", 34)],
        ),
        case(
            "change both size and template",
            plain(14),
            plain(10),
            None,
            vec![rs("v2", 7, NEW), rs("v1", 3, OLD)],
            vec![("v2", 10), ("v1", 4)],
        ),
        case(
            "saturated but broken new replica set does not affect old pods",
            deployment(2, 1, 1),
            deployment(2, 1, 1),
            Some(rs("v2", 2, NEW)),
            vec![rs("v1", 1, OLD)],
            vec![("v2", 2), ("v1", 1)],
        ),
    ];
    cases.push(Case {
        desired: vec![("v2", 3)],
        ..case(
            "a replica set that missed the last scale catches up",
            plain(5),
            plain(5),
            Some(rs("v3", 2, NEW)),
            vec![rs("v2", 1, OLD), rs("v1", 1, OLDER)],
            vec![("v3", 2), ("v2", 2), ("v1", 1)],
        )
    });

    for case in cases {
        let annotate = |set: ReplicaSet| {
            let desired = case
                .desired
                .iter()
                .find(|(name, _)| *name == set.name)
                .map_or(case.was.spec.replicas, |(_, desired)| *desired);
            annotated(set, desired, desired + case.was.max_surge())
        };
        let new = case.new.clone().map(annotate);
        let old: Vec<ReplicaSet> = case.old.iter().cloned().map(annotate).collect();
        let plan = scale_plan(&case.d, new.as_ref(), &old);
        for (name, want) in &case.want {
            let before = old
                .iter()
                .chain(&new)
                .find(|set| set.name == *name)
                .unwrap();
            let got = plan
                .iter()
                .find(|resize| resize.name == *name)
                .map_or(before.spec.replicas, |resize| resize.replicas);
            assert_eq!(got, *want, "{}: {name}", case.name);
        }
    }
}

#[test]
fn a_saturated_new_set_sends_the_old_ones_to_zero() {
    let d = deployment(3, 1, 0);
    let mut new = annotated(rs("new", 3, 10), 3, 4);
    new.status.available_replicas = 3;
    let old = vec![rs("old", 2, 0), rs("gone", 0, 0)];
    assert_eq!(
        scale_plan(&d, Some(&new), &old),
        vec![Resize {
            name: "old".into(),
            replicas: 0,
            force: false
        }]
    );
}

#[test]
fn scaling_events_are_read_from_the_desired_annotation() {
    let d = deployment(5, 0, 0);
    let same = annotated(rs("a", 2, 0), 5, 5);
    let other = annotated(rs("b", 3, 0), 4, 4);
    let idle = annotated(rs("c", 0, 0), 1, 1);
    let bare = rs("d", 3, 0);
    assert!(!is_scaling_event(&d, &[&same, &idle, &bare]));
    assert!(is_scaling_event(&d, &[&same, &other]));
}

#[test]
fn cleanup_unhealthy_replicas_table() {
    // (old replicas, available, max cleanup, expected scale down)
    let cases = [(10, 10, 1, 0), (10, 9, 3, 1), (10, 8, 1, 1), (0, 0, 3, 0)];
    for (replicas, available, max_cleanup, down) in cases {
        let old = rs_status("old", replicas, replicas, available);
        let scaled = cleanup_unhealthy_replicas(&[&old], max_cleanup);
        let size = scaled.first().map_or(replicas, |(_, size)| *size);
        assert_eq!(replicas - size, down);
    }
}

#[test]
fn scale_down_old_replica_sets_table() {
    // (deployment replicas, max unavailable, available pods, old replicas, expected old size)
    let cases = [
        (10, 0, 10, 10, None),
        (10, 2, 10, 10, Some(8)),
        (10, 2, 5, 5, None),
        (10, 2, 9, 2, Some(1)),
        (10, 0, 12, 4, Some(2)),
    ];
    for (replicas, unavailable, available, old_replicas, want) in cases {
        let d = deployment(replicas, 1, unavailable);
        let old = rs_status("old", old_replicas, old_replicas, old_replicas);
        let scaled =
            scale_down_old_replica_sets(&[&old], available, replicas - d.max_unavailable());
        assert_eq!(
            scaled.first().map(|(_, size)| *size),
            want,
            "{replicas} {available}"
        );
    }
}

#[test]
fn old_sets_go_down_oldest_first() {
    let a = rs_status("a", 3, 3, 3);
    let mut b = rs_status("b", 3, 3, 3);
    b.created = Some(Time::from_unix(50));
    let empty = rs_status("empty", 0, 0, 0);
    assert_eq!(
        scale_down_old_replica_sets(&[&b, &empty, &a], 10, 6),
        vec![("a".to_owned(), 0), ("b".to_owned(), 2)]
    );
}

#[test]
fn reconcile_old_replica_sets_table() {
    // (deployment replicas, max unavailable, old replicas, new replicas, ready old, ready new,
    //  expected budget)
    let cases = [
        (10, 0, 10, 0, 10, 0, 0),
        (10, 2, 10, 0, 10, 0, 2),
        (10, 2, 10, 0, 8, 0, 2),
        (10, 2, 10, 0, 0, 0, 2),
        (10, 2, 10, 0, 9, 0, 2),
        (10, 2, 8, 2, 8, 0, 0),
        (10, 2, 8, 2, 8, 2, 2),
        (10, 2, 8, 2, 8, 1, 1),
    ];
    for (replicas, unavailable, old_replicas, new_replicas, ready_old, ready_new, want) in cases {
        let d = deployment(replicas, 1, unavailable);
        let old = rs_status("old", old_replicas, old_replicas, ready_old);
        let new = rs_status("new", new_replicas, new_replicas, ready_new);
        assert_eq!(max_scale_down(&d, &[&old, &new], &new), want);
    }
}

#[test]
fn the_new_set_is_the_oldest_with_the_deployments_template() {
    let d = deployment(1, 0, 1);
    let with_template = |name: &str, created, template: Value| {
        let mut set = rs(name, 1, created);
        set.spec.template = template;
        set
    };
    let mut hashed = d.spec.template.clone();
    hashed["metadata"]["labels"]["pod-template-hash"] = "abc".into();
    let mut other = d.spec.template.clone();
    other["spec"]["containers"][0]["image"] = "other".into();
    let sets = [
        with_template("late", 20, d.spec.template.clone()),
        with_template("early", 10, hashed),
        with_template("old", 5, other),
    ];
    assert_eq!(find_new_replica_set(&d, &sets).unwrap().name, "early");
    let old: Vec<String> = find_old_replica_sets(&d, &sets)
        .into_iter()
        .map(|set| set.name)
        .collect();
    assert_eq!(old, ["late", "old"]);

    let none = [with_template("old", 5, json!({"spec": {}}))];
    assert!(find_new_replica_set(&d, &none).is_none());
    assert_eq!(find_old_replica_sets(&d, &none).len(), 1);
}

#[test]
fn templates_compare_without_the_hash_label() {
    let labels =
        |labels: Value| json!({"metadata": {"labels": labels}, "spec": {"containers": []}});
    let cases = [
        (
            labels(json!({"pod-template-hash": "1", "a": "b"})),
            labels(json!({"a": "b"})),
            true,
        ),
        (
            labels(json!({"pod-template-hash": "1"})),
            json!({"spec": {"containers": []}}),
            true,
        ),
        (labels(json!({"a": "b"})), labels(json!({"a": "c"})), false),
        (
            labels(json!({"pod-template-hash": "1"})),
            labels(json!({"pod-template-hash": "2"})),
            true,
        ),
        (
            labels(json!({})),
            json!({"metadata": {"name": "x"}, "spec": {"containers": []}}),
            false,
        ),
    ];
    for (a, b, want) in cases {
        assert_eq!(equal_ignore_hash(&a, &b), want, "{a} / {b}");
        assert_eq!(equal_ignore_hash(&b, &a), want);
    }
}

#[test]
fn find_active_or_latest_table() {
    let now = 1000;
    let active = |name: &str, created| rs(name, 1, created);
    let idle = |name: &str, created| rs(name, 0, created);
    let pick = |new: Option<&ReplicaSet>, old: &[ReplicaSet]| {
        find_active_or_latest(new, old).map(|set| set.name.clone())
    };
    assert_eq!(pick(None, &[active("a", 0)]), Some("a".into()));
    assert_eq!(
        pick(Some(&active("n", now)), &[idle("a", 0)]),
        Some("n".into())
    );
    assert_eq!(
        pick(Some(&idle("n", now)), &[idle("a", 0)]),
        Some("n".into())
    );
    assert_eq!(pick(None, &[idle("a", 0), idle("b", 5)]), Some("b".into()));
    assert_eq!(pick(Some(&active("n", now)), &[active("a", 0)]), None);
    assert_eq!(pick(None, &[]), None);
}

#[test]
fn revisions() {
    let with_revision = |name: &str, revision: &str| {
        let mut set = rs(name, 0, 0);
        set.annotations
            .insert(REVISION_ANNOTATION.into(), revision.into());
        set
    };
    let sets = [
        with_revision("a", "3"),
        with_revision("b", "7"),
        with_revision("c", "x"),
        rs("d", 0, 0),
    ];
    assert_eq!(max_revision(&sets), 7);
    assert_eq!(last_revision(&sets), 3);
    assert_eq!(last_revision(&sets[..1]), 0);
    assert_eq!(max_revision(&[]), 0);
    assert_eq!(sets[2].revision(), None);
    assert_eq!(sets[3].revision(), Some(0));

    let mut sorted = [
        with_revision("b", "2"),
        with_revision("a", "10"),
        with_revision("c", "1"),
    ];
    sorted.sort_by(by_revision);
    let names: Vec<&str> = sorted.iter().map(|set| set.name.as_str()).collect();
    assert_eq!(names, ["c", "b", "a"]);
}

#[test]
fn new_replica_set_annotations() {
    let mut d = deployment(3, 1, 0);
    d.annotations = [
        ("team", "blue"),
        ("kubectl.kubernetes.io/last-applied-configuration", "{}"),
        (REVISION_ANNOTATION, "5"),
        (ROLLBACK_TO_ANNOTATION, "2"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect();

    let mut fresh = Annotations::new();
    assert!(set_new_replica_set_annotations(
        &d, &mut fresh, "1", false, 2000
    ));
    let want: Annotations = [
        ("team", "blue"),
        (REVISION_ANNOTATION, "1"),
        (DESIRED_REPLICAS_ANNOTATION, "3"),
        (MAX_REPLICAS_ANNOTATION, "4"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect();
    assert_eq!(fresh, want);
    assert!(!set_new_replica_set_annotations(
        &d, &mut fresh, "1", true, 2000
    ));

    // A set that becomes the new one again remembers the revisions it had.
    assert!(set_new_replica_set_annotations(
        &d, &mut fresh, "3", true, 2000
    ));
    assert_eq!(fresh[REVISION_ANNOTATION], "3");
    assert_eq!(fresh[REVISION_HISTORY_ANNOTATION], "1");
    assert!(set_new_replica_set_annotations(
        &d, &mut fresh, "6", true, 2000
    ));
    assert_eq!(fresh[REVISION_HISTORY_ANNOTATION], "1,3");
    // A lower revision changes nothing.
    assert!(!set_new_replica_set_annotations(
        &d, &mut fresh, "4", true, 2000
    ));
    assert_eq!(fresh[REVISION_ANNOTATION], "6");
}

#[test]
fn revision_history_is_cut_from_the_front() {
    let d = deployment(1, 0, 1);
    // (history, current revision, limit, expected history)
    let cases = [
        ("1,2,3", "4", 7, "1,2,3,4"),
        ("1,2,3", "4", 6, "2,3,4"),
        ("100,200", "300", 7, "200,300"),
        ("100", "2000", 3, "100"),
    ];
    for (history, current, limit, want) in cases {
        let mut annotations: Annotations = [
            (REVISION_ANNOTATION.to_owned(), current.to_owned()),
            (REVISION_HISTORY_ANNOTATION.to_owned(), history.to_owned()),
        ]
        .into();
        set_new_replica_set_annotations(&d, &mut annotations, "9000", true, limit);
        assert_eq!(
            annotations[REVISION_HISTORY_ANNOTATION], want,
            "{history} + {current} in {limit}"
        );
    }
}

#[test]
fn rollback_takes_the_sets_annotations_but_keeps_rollout_state() {
    let pairs = |pairs: &[(&str, &str)]| -> Annotations {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    };
    let d = pairs(&[("team", "blue"), ("gone", "x"), (REVISION_ANNOTATION, "5")]);
    let set = pairs(&[
        ("team", "red"),
        (REVISION_ANNOTATION, "2"),
        (DESIRED_REPLICAS_ANNOTATION, "3"),
    ]);
    assert_eq!(
        rollback_annotations(&d, &set),
        pairs(&[("team", "red"), (REVISION_ANNOTATION, "5")])
    );
}

#[test]
fn replica_set_names_fit() {
    assert_eq!(replica_set_name("web", "5d4f8c"), "web-5d4f8c");
    let long = "a".repeat(253);
    let name = replica_set_name(&long, "5d4f8c");
    assert_eq!(name.len(), 253);
    assert!(name.ends_with("a-5d4f8c"));
}

fn status(replicas: i32, updated: i32, ready: i32, available: i32) -> DeploymentStatus {
    DeploymentStatus {
        replicas,
        updated_replicas: updated,
        ready_replicas: ready,
        available_replicas: available,
        ..DeploymentStatus::default()
    }
}

#[test]
fn deployment_complete_table() {
    // (desired, current, updated, available, max unavailable, max surge, complete)
    let cases = [
        (5, 5, 5, 5, 0, 0, true),
        (5, 5, 5, 4, 1, 0, false),
        (5, 3, 3, 3, 0, 0, false),
        (5, 5, 2, 5, 0, 0, false),
        (5, 10, 5, 5, 0, 0, false),
    ];
    for (desired, current, updated, available, unavailable, surge, want) in cases {
        let d = deployment(desired, surge, unavailable);
        let new = status(current, updated, available, available);
        assert_eq!(deployment_complete(&d, &new), want);
    }
    let mut stale = deployment(5, 0, 0);
    stale.generation = 2;
    let mut observed = status(5, 5, 5, 5);
    observed.observed_generation = 1;
    assert!(
        !deployment_complete(&stale, &observed),
        "the spec was not seen yet"
    );
}

#[test]
fn deployment_progressing_table() {
    // ((replicas, updated, ready, available) before, after, progressing)
    let cases = [
        ((10, 0, 0, 0), (10, 2, 0, 0), true),
        ((10, 2, 0, 0), (9, 2, 0, 0), true),
        ((10, 2, 0, 0), (10, 2, 1, 0), true),
        ((10, 2, 1, 0), (10, 2, 1, 1), true),
        ((10, 2, 1, 1), (10, 2, 1, 1), false),
        ((10, 3, 2, 1), (10, 2, 2, 1), false),
        ((10, 2, 2, 1), (10, 2, 1, 1), false),
        ((10, 2, 2, 2), (10, 2, 2, 1), false),
    ];
    for (before, after, want) in cases {
        let mut d = deployment(10, 0, 0);
        d.status = status(before.0, before.1, before.2, before.3);
        let new = status(after.0, after.1, after.2, after.3);
        assert_eq!(
            deployment_progressing(&d, &new),
            want,
            "{before:?} -> {after:?}"
        );
    }
}

fn progressing(reason: &str, updated: i64) -> Condition {
    let mut condition = new_condition(PROGRESSING, "True", reason, "", at(updated));
    condition.last_transition_time = Some(MetaTime(at(0)));
    condition
}

#[test]
fn deployment_timed_out_table() {
    let now = at(1000);
    // (deadline, condition, timed out)
    let cases = [
        (Some(10), None, false),
        (Some(10), Some(progressing(REPLICA_SET_UPDATED, 985)), true),
        (Some(10), Some(progressing(REPLICA_SET_UPDATED, 995)), false),
        (Some(10), Some(progressing(NEW_RS_AVAILABLE, 0)), false),
        (Some(10), Some(progressing(TIMED_OUT, 999)), true),
        (
            Some(i32::MAX),
            Some(progressing(REPLICA_SET_UPDATED, 0)),
            false,
        ),
    ];
    for (deadline, condition, want) in cases {
        let mut d = deployment(1, 0, 1);
        d.spec.progress_deadline_seconds = deadline;
        let mut new = DeploymentStatus::default();
        new.conditions.extend(condition);
        assert_eq!(deployment_timed_out(&d, &new, now), want);
    }
}

#[test]
fn stuck_deployments_are_rechecked_at_the_deadline() {
    let now = at(1000);
    // (deadline, condition, complete, expected recheck)
    let cases = [
        (
            Some(i32::MAX),
            Some(progressing(REPLICA_SET_UPDATED, 990)),
            false,
            None,
        ),
        (Some(30), None, false, None),
        (
            Some(30),
            Some(progressing(REPLICA_SET_UPDATED, 990)),
            true,
            None,
        ),
        (Some(30), Some(progressing(TIMED_OUT, 990)), false, None),
        (
            Some(30),
            Some(progressing(REPLICA_SET_UPDATED, 990)),
            false,
            Some(Duration::from_secs(21)),
        ),
        (
            Some(30),
            Some(progressing(REPLICA_SET_UPDATED, 950)),
            false,
            Some(Duration::ZERO),
        ),
    ];
    for (deadline, condition, complete, want) in cases {
        let mut d = deployment(3, 0, 0);
        d.spec.progress_deadline_seconds = deadline;
        d.status.conditions.extend(condition);
        let new = if complete {
            status(3, 3, 3, 3)
        } else {
            status(3, 1, 1, 1)
        };
        assert_eq!(stuck_recheck(&d, &new, now), want);
    }
}

#[test]
fn conditions_keep_their_transition_time_while_the_status_holds() {
    let mut status = DeploymentStatus::default();
    set_condition(
        &mut status,
        new_condition(AVAILABLE, "False", "a", "", at(1)),
    );
    set_condition(
        &mut status,
        new_condition(PROGRESSING, "True", "p", "", at(1)),
    );

    set_condition(
        &mut status,
        new_condition(AVAILABLE, "False", "a", "later", at(5)),
    );
    assert_eq!(
        get_condition(&status, AVAILABLE).unwrap().message,
        "",
        "same status and reason: kept"
    );

    set_condition(
        &mut status,
        new_condition(AVAILABLE, "False", "b", "", at(7)),
    );
    let condition = get_condition(&status, AVAILABLE).unwrap();
    assert_eq!(condition.reason, "b");
    assert_eq!(condition.last_transition_time, Some(MetaTime(at(1))));
    assert_eq!(condition.last_update_time, Some(MetaTime(at(7))));

    set_condition(
        &mut status,
        new_condition(AVAILABLE, "True", "b", "", at(9)),
    );
    assert_eq!(
        get_condition(&status, AVAILABLE)
            .unwrap()
            .last_transition_time,
        Some(MetaTime(at(9)))
    );
    assert_eq!(status.conditions.len(), 2);
    remove_condition(&mut status, PROGRESSING);
    assert!(get_condition(&status, PROGRESSING).is_none());
}

#[test]
fn status_sums_the_replica_sets() {
    let d = deployment(5, 1, 1);
    let mut old = rs_status("old", 3, 3, 2);
    old.status.terminating_replicas = Some(1);
    old.status.observed_generation = 1;
    let mut new = rs_status("new", 3, 2, 1);
    new.status.terminating_replicas = Some(0);
    new.status.observed_generation = 1;
    let got = calculate_status(&[&old, &new], Some(&new), &d, at(10));
    assert_eq!(
        (
            got.replicas,
            got.updated_replicas,
            got.ready_replicas,
            got.available_replicas,
            got.unavailable_replicas
        ),
        (5, 2, 3, 3, 3)
    );
    assert_eq!(got.terminating_replicas, Some(1));
    assert_eq!(get_condition(&got, AVAILABLE).unwrap().status, "False");

    // An observed set that does not report terminating pods makes the sum unknown; one
    // that was never observed counts as none.
    new.status.terminating_replicas = None;
    assert_eq!(
        calculate_status(&[&old, &new], Some(&new), &d, at(10)).terminating_replicas,
        None
    );
    new.status.observed_generation = 0;
    assert_eq!(
        calculate_status(&[&old, &new], Some(&new), &d, at(10)).terminating_replicas,
        Some(1)
    );

    new.status.available_replicas = 2;
    let got = calculate_status(&[&old, &new], Some(&new), &d, at(10));
    assert_eq!(get_condition(&got, AVAILABLE).unwrap().status, "True");
}

#[test]
fn rollout_status_tracks_progress() {
    let now = at(1000);
    let mut d = deployment(3, 1, 0);
    d.generation = 1;
    let new = rs_status("foo-new", 1, 1, 0);
    let old = rs_status("foo-old", 3, 3, 3);

    // First sight of an updated pod: progressing.
    let got = rollout_status(&[&old, &new], Some(&new), &d, now);
    let condition = get_condition(&got, PROGRESSING).unwrap();
    assert_eq!(
        (condition.status.as_str(), condition.reason.as_str()),
        ("True", REPLICA_SET_UPDATED)
    );
    assert_eq!(condition.message, "ReplicaSet \"foo-new\" is progressing.");

    // Further progress refreshes the update time only.
    d.status = got;
    let new = rs_status("foo-new", 1, 1, 1);
    let got = rollout_status(&[&old, &new], Some(&new), &d, at(1100));
    let condition = get_condition(&got, PROGRESSING).unwrap();
    assert_eq!(condition.last_update_time, Some(MetaTime(at(1100))));
    assert_eq!(condition.last_transition_time, Some(MetaTime(now)));

    // No progress within the deadline: nothing changes; past it: timed out.
    d.status = got;
    let got = rollout_status(&[&old, &new], Some(&new), &d, at(1200));
    assert_eq!(got, d.status);
    let got = rollout_status(&[&old, &new], Some(&new), &d, at(1701));
    let condition = get_condition(&got, PROGRESSING).unwrap();
    assert_eq!(
        (condition.status.as_str(), condition.reason.as_str()),
        ("False", TIMED_OUT)
    );
    assert_eq!(
        condition.message,
        "ReplicaSet \"foo-new\" has timed out progressing."
    );

    // Complete.
    d.status = got;
    let new = rs_status("foo-new", 3, 3, 3);
    let old = rs_status("foo-old", 0, 0, 0);
    let got = rollout_status(&[&old, &new], Some(&new), &d, at(1800));
    let condition = get_condition(&got, PROGRESSING).unwrap();
    assert_eq!(
        (condition.status.as_str(), condition.reason.as_str()),
        ("True", NEW_RS_AVAILABLE)
    );
    assert_eq!(
        condition.message,
        "ReplicaSet \"foo-new\" has successfully progressed."
    );

    // Once complete, a pod that turns unready later does not restart the clock.
    d.status = got;
    let new = rs_status("foo-new", 3, 3, 2);
    let got = rollout_status(&[&old, &new], Some(&new), &d, at(9000));
    assert_eq!(
        get_condition(&got, PROGRESSING).unwrap().reason,
        NEW_RS_AVAILABLE
    );

    // Without a deadline there is no Progressing condition.
    d.spec.progress_deadline_seconds = Some(i32::MAX);
    let got = rollout_status(&[&old, &new], Some(&new), &d, at(9000));
    assert!(get_condition(&got, PROGRESSING).is_none());
}

#[test]
fn replica_failures_surface_and_clear() {
    let mut d = deployment(3, 1, 0);
    let mut new = rs_status("new", 3, 0, 0);
    new.status.conditions.push(ReplicaSetCondition {
        type_: REPLICA_FAILURE.into(),
        status: "True".into(),
        last_transition_time: Some(MetaTime(at(5))),
        reason: "FailedCreate".into(),
        message: "quota".into(),
    });
    let got = rollout_status(&[&new], Some(&new), &d, at(10));
    let failure = get_condition(&got, REPLICA_FAILURE).unwrap();
    assert_eq!(
        (failure.reason.as_str(), failure.message.as_str()),
        ("FailedCreate", "quota")
    );
    assert_eq!(failure.last_transition_time, Some(MetaTime(at(5))));

    d.status = got;
    new.status.conditions.clear();
    let got = rollout_status(&[&new], Some(&new), &d, at(20));
    assert!(get_condition(&got, REPLICA_FAILURE).is_none());
}

#[test]
fn recreate_waits_for_old_pods() {
    let new = rs_status("new", 0, 0, 0);
    let old = [rs_status("old", 0, 0, 0)];
    let pods = |uid: &str, phases: &[&str]| {
        vec![(
            uid.to_owned(),
            phases.iter().map(|phase| (*phase).to_owned()).collect(),
        )]
    };
    assert!(!old_pods_running(Some(&new), &old, &[]));
    assert!(old_pods_running(
        Some(&new),
        &[rs_status("old", 0, 1, 0)],
        &[]
    ));
    assert!(old_pods_running(
        Some(&new),
        &old,
        &pods("old", &["Running"])
    ));
    assert!(old_pods_running(
        Some(&new),
        &old,
        &pods("old", &["Pending"])
    ));
    assert!(old_pods_running(
        Some(&new),
        &old,
        &pods("old", &["Unknown"])
    ));
    assert!(!old_pods_running(
        Some(&new),
        &old,
        &pods("old", &["Failed", "Succeeded"])
    ));
    assert!(!old_pods_running(
        Some(&new),
        &old,
        &pods("new", &["Running"])
    ));
    assert!(old_pods_running(None, &old, &pods("new", &["Running"])));
}

fn web(replicas: i32) -> Value {
    json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "annotations": {"team": "blue"}},
        "spec": {
            "replicas": replicas,
            "selector": {"matchLabels": {"app": "web"}},
            "template": pod_template(&json!({"app": "web"})),
        },
    })
}

fn image(tag: &str) -> Value {
    json!({"spec": {"template": {"spec": {"containers": [
        {"name": "main", "image": format!("registry.example/app:{tag}")},
    ]}}}})
}

fn start() -> Harness {
    let mut h = Harness::new();
    h.start(ReplicaSetController::new(&h.ctx, Kind::ReplicaSet));
    h.start(DeploymentController::new(&h.ctx));
    h
}

async fn view(h: &Harness) -> Deployment {
    Deployment::decode(&h.try_get(&DEPLOYMENTS, "ns", "web").await.unwrap()).unwrap()
}

/// The ReplicaSets of the namespace, lowest revision first.
async fn sets(h: &Harness) -> Vec<ReplicaSet> {
    let mut sets: Vec<ReplicaSet> = h
        .list(&REPLICA_SETS, "ns")
        .await
        .iter()
        .map(|set| ReplicaSet::decode(set).unwrap())
        .collect();
    sets.sort_by(by_revision);
    sets
}

fn sizes(sets: &[ReplicaSet]) -> Vec<i32> {
    sets.iter().map(|set| set.spec.replicas).collect()
}

fn reason(d: &Deployment, type_: &str) -> (String, String) {
    get_condition(&d.status, type_)
        .map(|condition| (condition.status.clone(), condition.reason.clone()))
        .unwrap_or_default()
}

async fn complete(h: &Harness) -> bool {
    let d = view(h).await;
    deployment_complete(&d, &d.status) && reason(&d, PROGRESSING).1 == NEW_RS_AVAILABLE
}

#[tokio::test(start_paused = true)]
async fn a_deployment_creates_its_replica_set_and_reports() {
    let h = start();
    let created = h.create(&DEPLOYMENTS, "ns", &web(3)).await;
    h.settle().await;

    let all = sets(&h).await;
    assert_eq!(sizes(&all), [3]);
    let set = &all[0];
    let object = set.object.as_ref().unwrap();
    let hash = object
        .meta
        .labels
        .get(POD_TEMPLATE_HASH_LABEL)
        .unwrap()
        .to_owned();
    assert_eq!(set.name, format!("web-{hash}"));
    assert_eq!(object.meta.labels.get("app"), Some("web"));
    let reference = object.meta.controller().unwrap();
    assert_eq!(
        (&*reference.kind, &*reference.uid),
        ("Deployment", &*created.meta.uid)
    );
    assert!(reference.block_owner_deletion);
    let body: Value = object.decode().unwrap();
    assert_eq!(
        body["spec"]["selector"]["matchLabels"],
        json!({"app": "web", "pod-template-hash": hash})
    );
    assert_eq!(
        body["spec"]["template"]["metadata"]["labels"]["pod-template-hash"],
        json!(hash)
    );
    assert_eq!(set.annotations[REVISION_ANNOTATION], "1");
    assert_eq!(set.annotations[DESIRED_REPLICAS_ANNOTATION], "3");
    assert_eq!(set.annotations[MAX_REPLICAS_ANNOTATION], "4");
    assert_eq!(set.annotations["team"], "blue");

    let pods = h.pods("ns").await;
    assert_eq!(pods.len(), 3);
    assert!(
        pods.iter()
            .all(|pod| pod.meta.labels.get(POD_TEMPLATE_HASH_LABEL) == Some(&*hash))
    );

    let d = view(&h).await;
    assert_eq!(d.annotations[REVISION_ANNOTATION], "1");
    assert_eq!(
        (
            d.status.replicas,
            d.status.updated_replicas,
            d.status.available_replicas,
            d.status.unavailable_replicas
        ),
        (3, 3, 0, 3)
    );
    assert_eq!(
        reason(&d, AVAILABLE),
        ("False".into(), "MinimumReplicasUnavailable".into())
    );
    assert_eq!(reason(&d, PROGRESSING).0, "True");

    h.run_until("ns", || complete(&h)).await;
    let d = view(&h).await;
    assert_eq!(d.status.observed_generation, 1);
    assert_eq!(
        (d.status.ready_replicas, d.status.unavailable_replicas),
        (3, 0)
    );
    assert_eq!(d.status.terminating_replicas, Some(0));
    assert_eq!(
        reason(&d, AVAILABLE),
        ("True".into(), "MinimumReplicasAvailable".into())
    );
    let events = h.events().await;
    assert!(events.contains(&(
        "ScalingReplicaSet".into(),
        format!("Scaled up replica set web-{hash} from 0 to 3")
    )));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_rolling_update_never_drops_below_the_minimum() {
    let h = start();
    h.create(&DEPLOYMENTS, "ns", &web(4)).await;
    h.run_until("ns", || complete(&h)).await;

    h.patch(&DEPLOYMENTS, "ns", "web", &image("2")).await;
    h.settle().await;
    // 25% of 4: one surge pod, one may be unavailable.
    let all = sets(&h).await;
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].annotations[REVISION_ANNOTATION], "2");
    assert_eq!(
        sizes(&all),
        [3, 2],
        "old down by maxUnavailable, new up to the surge limit"
    );

    for _ in 0..40 {
        let all = sets(&h).await;
        assert!(spec_replicas(&all) <= 5, "{:?}", sizes(&all));
        assert!(available_replicas(&all) >= 3, "{:?}", sizes(&all));
        if complete(&h).await {
            break;
        }
        h.run_pending_pods("ns").await;
        h.settle().await;
    }
    assert!(complete(&h).await);
    assert_eq!(sizes(&sets(&h).await), [0, 4]);
    let d = view(&h).await;
    assert_eq!(d.annotations[REVISION_ANNOTATION], "2");
    assert_eq!(d.status.observed_generation, 2);
    assert_eq!((d.status.replicas, d.status.updated_replicas), (4, 4));
    assert_eq!(h.pods("ns").await.len(), 4);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn recreate_takes_the_old_pods_down_first() {
    let h = start();
    let mut body = web(2);
    body["spec"]["strategy"] = json!({"type": "Recreate"});
    h.create(&DEPLOYMENTS, "ns", &body).await;
    h.run_until("ns", || complete(&h)).await;
    assert_eq!(sets(&h).await[0].annotations[MAX_REPLICAS_ANNOTATION], "2");

    // The old pods linger: the new ReplicaSet must not appear.
    for pod in h.pods("ns").await {
        h.patch(
            &PODS,
            "ns",
            &pod.meta.name,
            &json!({"metadata": {"finalizers": ["test/hold"]}}),
        )
        .await;
    }
    h.patch(&DEPLOYMENTS, "ns", "web", &image("2")).await;
    h.settle().await;
    let all = sets(&h).await;
    assert_eq!(sizes(&all), [0]);
    let pods = h.pods("ns").await;
    assert_eq!(pods.len(), 2);
    assert!(pods.iter().all(|pod| pod.meta.is_deleting()));

    for pod in pods {
        h.patch(
            &PODS,
            "ns",
            &pod.meta.name,
            &json!({"metadata": {"finalizers": null}}),
        )
        .await;
    }
    h.run_until("ns", || complete(&h)).await;
    assert_eq!(sizes(&sets(&h).await), [0, 2]);
    assert_eq!(view(&h).await.annotations[REVISION_ANNOTATION], "2");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn scaling_in_the_middle_of_a_rollout_is_proportional() {
    let h = start();
    let mut body = web(8);
    body["spec"]["strategy"] = json!({"rollingUpdate": {"maxSurge": 2, "maxUnavailable": 2}});
    h.create(&DEPLOYMENTS, "ns", &body).await;
    h.run_until("ns", || complete(&h)).await;

    h.patch(&DEPLOYMENTS, "ns", "web", &image("2")).await;
    h.settle().await;
    assert_eq!(sizes(&sets(&h).await), [6, 4]);

    // New pods never become ready; the Deployment doubles.
    h.patch(
        &DEPLOYMENTS,
        "ns",
        "web",
        &json!({"spec": {"replicas": 16}}),
    )
    .await;
    h.settle().await;
    let all = sets(&h).await;
    assert_eq!(spec_replicas(&all), 18, "{:?}", sizes(&all));
    assert_eq!(sizes(&all), [11, 7]);
    for set in &all {
        assert_eq!(set.annotations[DESIRED_REPLICAS_ANNOTATION], "16");
        assert_eq!(set.annotations[MAX_REPLICAS_ANNOTATION], "18");
    }
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_paused_deployment_scales_but_does_not_roll_out() {
    let h = start();
    h.create(&DEPLOYMENTS, "ns", &web(2)).await;
    h.run_until("ns", || complete(&h)).await;

    let mut patch = image("2");
    patch["spec"]["paused"] = true.into();
    patch["spec"]["replicas"] = 3.into();
    h.patch(&DEPLOYMENTS, "ns", "web", &patch).await;
    h.run_until("ns", || async {
        view(&h).await.status.available_replicas == 3
    })
    .await;
    assert_eq!(sizes(&sets(&h).await), [3], "scaled, not rolled out");
    let d = view(&h).await;
    assert_eq!(reason(&d, PROGRESSING), ("Unknown".into(), PAUSED.into()));
    assert_eq!(d.status.updated_replicas, 0);
    assert_eq!(d.status.observed_generation, 2);

    h.patch(
        &DEPLOYMENTS,
        "ns",
        "web",
        &json!({"spec": {"paused": false}}),
    )
    .await;
    h.settle().await;
    assert_eq!(sets(&h).await.len(), 2);
    h.run_until("ns", || complete(&h)).await;
    assert_eq!(sizes(&sets(&h).await), [0, 3]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn old_replica_sets_beyond_the_history_limit_go() {
    let h = start();
    let mut body = web(1);
    body["spec"]["revisionHistoryLimit"] = 1.into();
    h.create(&DEPLOYMENTS, "ns", &body).await;
    h.run_until("ns", || complete(&h)).await;
    for tag in ["2", "3", "4"] {
        h.patch(&DEPLOYMENTS, "ns", "web", &image(tag)).await;
        h.settle().await;
        h.run_until("ns", || complete(&h)).await;
        h.settle().await;
    }
    let all = sets(&h).await;
    let revisions: Vec<&str> = all
        .iter()
        .map(|set| set.annotations[REVISION_ANNOTATION].as_str())
        .collect();
    assert_eq!(revisions, ["3", "4"]);
    assert_eq!(sizes(&all), [0, 1]);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn going_back_to_an_old_template_reuses_its_replica_set() {
    let h = start();
    h.create(&DEPLOYMENTS, "ns", &web(1)).await;
    h.run_until("ns", || complete(&h)).await;
    let first = sets(&h).await[0].name.clone();
    h.patch(&DEPLOYMENTS, "ns", "web", &image("2")).await;
    h.settle().await;
    h.run_until("ns", || complete(&h)).await;

    h.patch(&DEPLOYMENTS, "ns", "web", &image("1")).await;
    h.settle().await;
    h.run_until("ns", || complete(&h)).await;
    let all = sets(&h).await;
    assert_eq!(all.len(), 2);
    let reused = all.iter().find(|set| set.name == first).unwrap();
    assert_eq!(reused.annotations[REVISION_ANNOTATION], "3");
    assert_eq!(reused.annotations[REVISION_HISTORY_ANNOTATION], "1");
    assert_eq!(reused.spec.replicas, 1);
    assert_eq!(view(&h).await.annotations[REVISION_ANNOTATION], "3");
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_rollback_annotation_restores_a_revision() {
    let h = start();
    h.create(&DEPLOYMENTS, "ns", &web(1)).await;
    h.run_until("ns", || complete(&h)).await;
    h.patch(&DEPLOYMENTS, "ns", "web", &image("2")).await;
    h.settle().await;
    h.run_until("ns", || complete(&h)).await;

    let rollback = |to: &str| json!({"metadata": {"annotations": {ROLLBACK_TO_ANNOTATION: to}}});
    h.patch(&DEPLOYMENTS, "ns", "web", &rollback("0")).await;
    h.settle().await;
    h.run_until("ns", || complete(&h)).await;
    let d = view(&h).await;
    assert_eq!(
        d.spec.template["spec"]["containers"][0]["image"],
        "registry.example/app:1"
    );
    assert!(
        d.spec.template["metadata"]["labels"]
            .get(POD_TEMPLATE_HASH_LABEL)
            .is_none()
    );
    assert!(!d.annotations.contains_key(ROLLBACK_TO_ANNOTATION));
    assert_eq!(d.annotations[REVISION_ANNOTATION], "3");
    assert_eq!(d.annotations["team"], "blue");

    h.patch(&DEPLOYMENTS, "ns", "web", &rollback("7")).await;
    h.settle().await;
    h.patch(&DEPLOYMENTS, "ns", "web", &rollback("3")).await;
    h.settle().await;
    let d = view(&h).await;
    assert!(!d.annotations.contains_key(ROLLBACK_TO_ANNOTATION));
    let events = h.events().await;
    let reasons: Vec<&str> = events
        .iter()
        .map(|(reason, _)| reason.as_str())
        .filter(|reason| reason.starts_with("DeploymentRollback"))
        .collect();
    assert_eq!(
        reasons,
        [
            "DeploymentRollback",
            "DeploymentRollbackRevisionNotFound",
            "DeploymentRollbackTemplateUnchanged"
        ]
    );
    assert!(events.contains(&(
        "DeploymentRollback".into(),
        "Rolled back deployment \"web\" to revision 1".into()
    )));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_stuck_rollout_times_out_at_the_deadline() {
    let h = start();
    let mut body = web(2);
    body["spec"]["progressDeadlineSeconds"] = 60.into();
    h.create(&DEPLOYMENTS, "ns", &body).await;
    h.settle().await;
    assert_eq!(reason(&view(&h).await, PROGRESSING).0, "True");

    h.advance(Duration::from_secs(50)).await;
    assert_eq!(reason(&view(&h).await, PROGRESSING).0, "True");
    h.advance(Duration::from_secs(15)).await;
    let d = view(&h).await;
    assert_eq!(reason(&d, PROGRESSING), ("False".into(), TIMED_OUT.into()));

    // Pods finally start: the rollout completes all the same.
    h.run_until("ns", || complete(&h)).await;
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn matching_orphan_replica_sets_are_adopted_and_strays_released() {
    let h = start();
    let mut template = pod_template(&json!({"app": "web"}));
    template["metadata"]["labels"][POD_TEMPLATE_HASH_LABEL] = "legacy".into();
    let orphan = json!({
        "apiVersion": "apps/v1",
        "kind": "ReplicaSet",
        "metadata": {"name": "web-legacy", "labels": {"app": "web", "pod-template-hash": "legacy"}},
        "spec": {
            "replicas": 2,
            "selector": {"matchLabels": {"app": "web", "pod-template-hash": "legacy"}},
            "template": template,
        },
    });
    h.create(&REPLICA_SETS, "ns", &orphan).await;
    let created = h.create(&DEPLOYMENTS, "ns", &web(2)).await;
    h.settle().await;

    let all = sets(&h).await;
    assert_eq!(
        all.len(),
        1,
        "the orphan has the template: it is the new ReplicaSet"
    );
    let object = all[0].object.as_ref().unwrap();
    assert_eq!(&*object.meta.controller().unwrap().uid, &*created.meta.uid);
    assert_eq!(all[0].annotations[REVISION_ANNOTATION], "1");
    assert_eq!(all[0].annotations["team"], "blue");

    h.patch(
        &REPLICA_SETS,
        "ns",
        "web-legacy",
        &json!({"metadata": {"labels": {"app": "other"}}}),
    )
    .await;
    h.settle().await;
    let all = h.list(&REPLICA_SETS, "ns").await;
    assert_eq!(all.len(), 2, "released and replaced");
    let released = all
        .iter()
        .find(|set| &*set.meta.name == "web-legacy")
        .unwrap();
    assert!(released.meta.owner_references.is_empty());
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_name_collision_bumps_the_collision_count() {
    let h = start();
    let body = web(1);
    let hash = template_hash(&body["spec"]["template"], None);
    let squatter = json!({
        "apiVersion": "apps/v1",
        "kind": "ReplicaSet",
        "metadata": {"name": format!("web-{hash}"), "labels": {"app": "squatter"}},
        "spec": {
            "replicas": 0,
            "selector": {"matchLabels": {"app": "squatter"}},
            "template": pod_template(&json!({"app": "squatter"})),
        },
    });
    h.create(&REPLICA_SETS, "ns", &squatter).await;
    h.create(&DEPLOYMENTS, "ns", &body).await;
    h.advance(Duration::from_secs(5)).await;

    let d = view(&h).await;
    assert_eq!(d.status.collision_count, Some(1));
    let next = template_hash(&body["spec"]["template"], Some(1));
    assert_ne!(next, hash);
    assert!(
        h.try_get(&REPLICA_SETS, "ns", &format!("web-{next}"))
            .await
            .is_some()
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_replica_set_create_is_reported() {
    let h = start();
    h.fail_creates(Some((
        &REPLICA_SETS,
        v8s_api::status::Status::forbidden(
            &v8s_api::ident::GroupResource::new("apps", "replicasets"),
            "",
            "quota exceeded",
        ),
    )));
    h.create(&DEPLOYMENTS, "ns", &web(1)).await;
    h.settle().await;
    let d = view(&h).await;
    assert_eq!(
        reason(&d, PROGRESSING),
        ("False".into(), FAILED_RS_CREATE.into())
    );
    assert!(
        h.events()
            .await
            .iter()
            .any(|(reason, _)| reason == FAILED_RS_CREATE)
    );

    h.fail_creates(None);
    h.advance(Duration::from_secs(30)).await;
    h.run_until("ns", || complete(&h)).await;
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_empty_selector_is_refused() {
    let h = start();
    let mut body = web(1);
    body["spec"]["selector"] = json!({});
    h.create(&DEPLOYMENTS, "ns", &body).await;
    h.settle().await;
    assert!(h.list(&REPLICA_SETS, "ns").await.is_empty());
    assert_eq!(view(&h).await.status.observed_generation, 1);
    assert!(
        h.events()
            .await
            .iter()
            .any(|(reason, _)| reason == "SelectingAll")
    );
    assert!(!h.list(&EVENTS, "").await.is_empty());
    h.stop().await;
}
