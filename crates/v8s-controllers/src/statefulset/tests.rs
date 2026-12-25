use std::collections::BTreeMap;
use std::time::Duration;

use k8s_openapi::api::core::v1::{PodCondition, PodStatus};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::SignedDuration;
use serde_json::json;
use v8s_api::meta::StringMap;

use super::claims::pod_claim_is_stale;
use super::control::{PROGRESSING, Phase, RECREATE_COMPLETED};
use super::set::{
    POD_INDEX_LABEL, POD_NAME_LABEL, REVISION_LABEL, Strategy, is_running_and_ready,
    parent_and_ordinal,
};
use super::*;
use crate::framework::equal_revision;
use crate::framework::testing::{Harness, START, pod_template};

const NS: &str = "ns";
const SET_UID: &str = "set-uid";

fn now() -> Timestamp {
    Timestamp::from_second(START).unwrap()
}

fn object(value: &Value) -> Object {
    Object::from_bytes(Bytes::from(value.to_string())).unwrap()
}

/// What the API defaults in these tests beyond what [`set_body`] holds.
fn set_defaults(set: &mut Value) {
    let spec = &mut set["spec"]["template"]["spec"];
    if spec["dnsPolicy"].is_null() {
        spec["dnsPolicy"] = "ClusterFirst".into();
    }
}

/// A set as the API stores it, defaults filled in.
fn set_body(name: &str, replicas: i32) -> Value {
    json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {"name": name, "namespace": NS},
        "spec": {
            "replicas": replicas,
            "serviceName": "svc",
            "selector": {"matchLabels": {"app": "web"}},
            "podManagementPolicy": "OrderedReady",
            "updateStrategy": {"type": "RollingUpdate", "rollingUpdate": {"partition": 0}},
            "revisionHistoryLimit": 10,
            "template": pod_template(&json!({"app": "web"})),
        },
    })
}

fn with(mut body: Value, pointer: &str, value: Value) -> Value {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    body.pointer_mut(parent).unwrap()[key] = value;
    body
}

fn with_claims(body: Value, when_scaled: &str, when_deleted: &str) -> Value {
    let body = with(
        body,
        "/spec/volumeClaimTemplates",
        json!([
            {"metadata": {"name": "data"}, "spec": {"accessModes": ["ReadWriteOnce"]}},
            {"metadata": {"name": "logs", "labels": {"tier": "log"}}, "spec": {}},
        ]),
    );
    with(
        body,
        "/spec/persistentVolumeClaimRetentionPolicy",
        json!({"whenScaled": when_scaled, "whenDeleted": when_deleted}),
    )
}

fn decode(body: &Value) -> Set {
    let body = with(body.clone(), "/metadata/uid", SET_UID.into());
    Set::decode(&object(&with(body, "/metadata/generation", 1.into()))).unwrap()
}

fn web(replicas: i32) -> Set {
    decode(&set_body("web", replicas))
}

/// A running, ready pod of the set.
fn pod(set: &Set, ordinal: i32, revision: &str) -> Pod {
    let mut pod = set.missing_pod(ordinal, revision);
    pod.metadata.uid = Some(format!("pod-uid-{ordinal}"));
    pod.metadata
        .labels
        .get_or_insert_default()
        .insert("app".into(), "web".into());
    running(&mut pod, now());
    pod
}

fn running(pod: &mut Pod, since: Timestamp) {
    pod.status = Some(PodStatus {
        phase: Some("Running".into()),
        conditions: Some(vec![PodCondition {
            type_: "Ready".into(),
            status: "True".into(),
            last_transition_time: Some(Time(since)),
            ..PodCondition::default()
        }]),
        ..PodStatus::default()
    });
}

fn phase(mut pod: Pod, phase: &str) -> Pod {
    pod.status = Some(PodStatus {
        phase: Some(phase.into()),
        ..PodStatus::default()
    });
    pod
}

fn terminating(mut pod: Pod) -> Pod {
    pod.metadata.deletion_timestamp = Some(Time(now()));
    pod
}

fn names(pods: &[Pod]) -> Vec<&str> {
    pods.iter().map(pod_name).collect()
}

#[test]
fn pod_names_split_into_parent_and_ordinal() {
    for (name, want) in [
        ("web-0", ("web", 0)),
        ("web-12", ("web", 12)),
        ("my-web-3", ("my-web", 3)),
        ("web-007", ("web", 7)),
        ("-1", ("", 1)),
        ("web", ("", -1)),
        ("web-", ("", -1)),
        ("web-a1", ("", -1)),
        ("web-1a", ("", -1)),
        ("web-+1", ("", -1)),
        ("web-99999999999", ("web", -1)),
    ] {
        assert_eq!(parent_and_ordinal(name), want, "{name}");
    }
}

#[test]
fn membership_goes_by_the_exact_name() {
    let set = web(3);
    assert!(set.is_member("web-0"));
    assert!(set.is_member("web-17"));
    assert!(!set.is_member("web-01"));
    assert!(!set.is_member("other-0"));
    assert!(!set.is_member("web"));
    assert!(!set.is_member("my-web-0"));
}

#[test]
fn ordinals_start_where_the_set_says() {
    let set = decode(&with(
        set_body("web", 3),
        "/spec/ordinals",
        json!({"start": 5}),
    ));
    assert_eq!((set.start_ordinal(), set.end_ordinal()), (5, 7));
    assert!(!set.in_ordinal_range(4));
    assert!(set.in_ordinal_range(5) && set.in_ordinal_range(7));
    assert!(!set.in_ordinal_range(8));
    let set = web(0);
    assert_eq!((set.start_ordinal(), set.end_ordinal()), (0, -1));
    assert!(!set.in_ordinal_range(0));
}

#[test]
fn absent_fields_read_as_their_defaults() {
    let set = Set::decode(&object(&json!({
        "metadata": {"name": "web", "namespace": NS},
        "spec": {"updateStrategy": null, "volumeClaimTemplates": null},
        "status": null,
    })))
    .unwrap();
    assert_eq!(set.replicas(), 1);
    assert_eq!(set.strategy(), Strategy::RollingUpdate);
    assert!(!set.allows_burst());
    assert_eq!(set.revision_history_limit(), 10);
    assert_eq!(set.status, Status::default());
}

#[test]
fn identity_is_name_namespace_and_name_label() {
    let set = web(3);
    let good = pod(&set, 1, "r1");
    assert!(set.identity_matches(&good));
    let mut other_namespace = good.clone();
    other_namespace.metadata.namespace = Some("elsewhere".into());
    assert!(!set.identity_matches(&other_namespace));
    let mut unlabelled = good.clone();
    unlabelled.metadata.labels = None;
    assert!(!set.identity_matches(&unlabelled));
    let mut renamed = good;
    renamed.metadata.name = Some("web-x".into());
    assert!(!set.identity_matches(&renamed));
}

fn typed(pod: &Value) -> Pod {
    serde_json::from_value(pod.clone()).unwrap()
}

fn new_pod(set: &Set, ordinal: i32) -> Value {
    set.new_pod(&owner(&set.meta), &set.spec.template, ordinal, "web-rev")
        .unwrap()
}

#[test]
fn a_new_pod_has_the_identity_of_its_ordinal() {
    let set = web(3);
    let pod = new_pod(&set, 2);
    assert_eq!(pod["metadata"]["name"], "web-2");
    assert_eq!(pod["metadata"]["generateName"], "web-");
    assert_eq!(pod["metadata"]["namespace"], NS);
    assert_eq!(
        pod["metadata"]["labels"],
        json!({
            "app": "web",
            POD_NAME_LABEL: "web-2",
            POD_INDEX_LABEL: "2",
            REVISION_LABEL: "web-rev",
        })
    );
    assert_eq!(
        pod["metadata"]["ownerReferences"],
        json!([{
            "apiVersion": "apps/v1", "kind": "StatefulSet", "name": "web", "uid": SET_UID,
            "controller": true, "blockOwnerDeletion": true,
        }])
    );
    assert_eq!(pod["spec"]["hostname"], "web-2");
    assert_eq!(pod["spec"]["subdomain"], "svc");
    assert_eq!(
        pod["spec"]["containers"],
        set.spec.template["spec"]["containers"]
    );
    assert!(pod["spec"].get("volumes").is_none());
    let pod = typed(&pod);
    assert!(set.identity_matches(&pod) && set.storage_matches(&pod));
}

#[test]
fn a_new_pod_mounts_the_claims_of_its_ordinal() {
    let mut body = with_claims(set_body("web", 3), "Retain", "Retain");
    body["spec"]["template"]["spec"]["volumes"] = json!([
        {"name": "data", "emptyDir": {}},
        {"name": "scratch", "emptyDir": {}},
    ]);
    let set = decode(&body);
    let pod = new_pod(&set, 1);
    assert_eq!(
        pod["spec"]["volumes"],
        json!([
            {"name": "data", "persistentVolumeClaim": {"claimName": "data-web-1"}},
            {"name": "logs", "persistentVolumeClaim": {"claimName": "logs-web-1"}},
            {"name": "scratch", "emptyDir": {}},
        ])
    );
    assert!(set.storage_matches(&typed(&pod)));

    let mut elsewhere = pod.clone();
    elsewhere["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"] = "data-web-0".into();
    assert!(!set.storage_matches(&typed(&elsewhere)));
    let mut missing = pod.clone();
    missing["spec"]["volumes"] = json!([]);
    assert!(!set.storage_matches(&typed(&missing)));
    let mut other_source = pod;
    other_source["spec"]["volumes"][1] = json!({"name": "logs", "emptyDir": {}});
    assert!(!set.storage_matches(&typed(&other_source)));
}

#[test]
fn claims_are_named_placed_and_labelled_after_the_set() {
    let set = decode(&with_claims(set_body("web", 3), "Retain", "Retain"));
    let claims = set.claims(4);
    assert_eq!(
        claims
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["data", "logs"]
    );
    assert_eq!(
        claims[0].1,
        json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "data-web-4", "namespace": NS, "labels": {"app": "web"}},
            "spec": {"accessModes": ["ReadWriteOnce"]},
        })
    );
    assert_eq!(
        claims[1].1["metadata"],
        json!({"name": "logs-web-4", "namespace": NS, "labels": {"app": "web", "tier": "log"}})
    );
}

fn reference(api_version: &str, kind: &str, name: &str, uid: &str, controller: bool) -> Value {
    json!({"apiVersion": api_version, "kind": kind, "name": name, "uid": uid, "controller": controller})
}

fn set_ref() -> Value {
    reference("apps/v1", "StatefulSet", "web", SET_UID, true)
}

fn pod_ref(ordinal: i32) -> Value {
    let (name, uid) = (format!("web-{ordinal}"), format!("pod-uid-{ordinal}"));
    reference("v1", "Pod", &name, &uid, true)
}

fn claim(name: &str, owners: &[Value]) -> Object {
    object(&json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": name, "namespace": NS, "uid": format!("{name}-uid"),
            "resourceVersion": "7", "ownerReferences": owners,
        },
    }))
}

fn claim_pod(ordinal: i32) -> (String, String) {
    (format!("web-{ordinal}"), format!("pod-uid-{ordinal}"))
}

fn up_to_date(set: &Set, owners: &[Value], ordinal: i32) -> bool {
    let (name, uid) = claim_pod(ordinal);
    let pod = ClaimPod {
        name: &name,
        uid: &uid,
        ordinal,
    };
    is_claim_owner_up_to_date(&claim("data-web", owners).meta, set, pod)
}

fn updated(set: &Set, owners: &[Value], ordinal: i32) -> Vec<Value> {
    let (name, uid) = claim_pod(ordinal);
    let pod = ClaimPod {
        name: &name,
        uid: &uid,
        ordinal,
    };
    let mut references = updated_owner_refs(&claim("data-web", owners), set, pod).unwrap();
    for reference in &mut references {
        reference
            .as_object_mut()
            .unwrap()
            .remove("blockOwnerDeletion");
    }
    references
}

fn policy_set(when_scaled: &str, when_deleted: &str) -> Set {
    decode(&with_claims(set_body("web", 3), when_scaled, when_deleted))
}

#[test]
fn claim_owners_follow_the_retention_policy() {
    // (whenScaled, whenDeleted), then for a pod in range and one scaled away: the owners
    // wanted.
    let cases: [(&str, &str, Vec<Value>, Vec<Value>); 4] = [
        ("Retain", "Retain", vec![], vec![]),
        ("Retain", "Delete", vec![set_ref()], vec![set_ref()]),
        ("Delete", "Retain", vec![], vec![pod_ref(5)]),
        ("Delete", "Delete", vec![set_ref()], vec![pod_ref(5)]),
    ];
    let candidates = |ordinal: i32| {
        [
            vec![],
            vec![set_ref()],
            vec![pod_ref(ordinal)],
            vec![set_ref(), pod_ref(ordinal)],
        ]
    };
    for (when_scaled, when_deleted, in_range, scaled_away) in cases {
        let set = policy_set(when_scaled, when_deleted);
        for (ordinal, wanted) in [(1, &in_range), (5, &scaled_away)] {
            for owners in candidates(ordinal) {
                let case = format!("{when_scaled}/{when_deleted} ordinal {ordinal} {owners:?}");
                assert_eq!(
                    up_to_date(&set, &owners, ordinal),
                    owners == *wanted,
                    "{case}"
                );
                assert_eq!(updated(&set, &owners, ordinal), *wanted, "{case}");
            }
        }
    }
}

#[test]
fn foreign_owners_of_a_claim_stay() {
    let set = policy_set("Delete", "Delete");
    let foreign = reference("v1", "ConfigMap", "cm", "cm-uid", false);
    assert!(!up_to_date(&set, std::slice::from_ref(&foreign), 1));
    assert_eq!(
        updated(&set, std::slice::from_ref(&foreign), 1),
        [foreign.clone(), set_ref()]
    );
    assert!(up_to_date(&set, &[foreign, set_ref()], 1));
}

#[test]
fn a_claim_owned_without_control_is_taken_under_control() {
    let set = policy_set("Retain", "Delete");
    let loose = reference("apps/v1", "StatefulSet", "web", SET_UID, false);
    assert!(!up_to_date(&set, std::slice::from_ref(&loose), 1));
    assert_eq!(updated(&set, &[loose], 1), [set_ref()]);
}

#[test]
fn a_claim_under_another_controller_is_left_to_it() {
    let other = reference("example.com/v1", "Operator", "op", "op-uid", true);
    for (when_scaled, when_deleted) in [
        ("Retain", "Delete"),
        ("Delete", "Retain"),
        ("Delete", "Delete"),
    ] {
        let set = policy_set(when_scaled, when_deleted);
        let (name, uid) = claim_pod(1);
        let pod = ClaimPod {
            name: &name,
            uid: &uid,
            ordinal: 1,
        };
        let lone = claim("data-web", std::slice::from_ref(&other));
        assert!(has_unexpected_controller(&lone.meta, &set, pod));
        // Nothing of ours on it: fine as it is.
        assert!(up_to_date(&set, std::slice::from_ref(&other), 1));
        // Our reference next to the other controller goes.
        let loose = reference("apps/v1", "StatefulSet", "web", SET_UID, false);
        assert!(!up_to_date(&set, &[other.clone(), loose.clone()], 1));
        assert_eq!(
            updated(&set, &[other.clone(), loose], 1),
            std::slice::from_ref(&other)
        );
    }
    // Without a policy that deletes, nobody's control matters.
    let set = policy_set("Retain", "Retain");
    let (name, uid) = claim_pod(1);
    let pod = ClaimPod {
        name: &name,
        uid: &uid,
        ordinal: 1,
    };
    assert!(!has_unexpected_controller(
        &claim("data-web", &[other]).meta,
        &set,
        pod
    ));
}

#[test]
fn references_to_earlier_objects_of_the_same_name_are_stale() {
    let set = policy_set("Delete", "Delete");
    let old_set = reference("apps/v1", "StatefulSet", "web", "old-set-uid", true);
    let old_pod = reference("v1", "Pod", "web-1", "old-pod-uid", true);
    // Stale references are left for the garbage collector.
    assert!(up_to_date(&set, std::slice::from_ref(&old_set), 1));
    assert!(up_to_date(&set, std::slice::from_ref(&old_pod), 1));

    let claims = Claims::from([("data-web-1".to_owned(), claim("data-web-1", &[old_pod]))]);
    let new = ClaimPod {
        name: "web-1",
        uid: "",
        ordinal: 1,
    };
    assert!(pod_claim_is_stale(&set, &claims, new));
    assert!(!pod_claim_is_stale(
        &policy_set("Retain", "Delete"),
        &claims,
        new
    ));
    let other = ClaimPod {
        name: "web-2",
        uid: "",
        ordinal: 2,
    };
    assert!(!pod_claim_is_stale(&set, &claims, other));
}

fn revision_of(set: &Set, number: i64) -> ControllerRevision {
    propose(&owner(&set.meta), set, &StringMap::default(), number, 0).unwrap()
}

fn with_image(body: Value, image: &str) -> Value {
    with(body, "/spec/template/spec/containers/0/image", image.into())
}

#[test]
fn a_revision_holds_the_template_as_a_replacing_patch() {
    let set = web(3);
    let annotations: StringMap = [("kubernetes.io/change-cause", "because")]
        .into_iter()
        .collect();
    let revision = propose(&owner(&set.meta), &set, &annotations, 4, 0).unwrap();
    assert_eq!(revision.revision, Some(4));
    let mut template = set.spec.template.clone();
    template["$patch"] = "replace".into();
    assert_eq!(revision.data.0, json!({"spec": {"template": template}}));
    assert_eq!(template_of(&revision), set.spec.template);
    assert!(revision_name(&revision).starts_with("web-"));
    let labels = revision.metadata.labels.as_ref().unwrap();
    assert_eq!(labels["app"], "web");
    assert_eq!(
        revision.metadata.annotations.as_ref().unwrap()["kubernetes.io/change-cause"],
        "because"
    );
    let owners = revision.metadata.owner_references.as_ref().unwrap();
    assert_eq!(
        (owners[0].uid.as_str(), owners[0].controller),
        (SET_UID, Some(true))
    );

    // Only the template makes a revision.
    let scaled = decode(&set_body("web", 7));
    assert!(equal_revision(&revision, &revision_of(&scaled, 9)));
    let changed = decode(&with_image(set_body("web", 3), "registry.example/app:2"));
    assert!(!equal_revision(&revision, &revision_of(&changed, 9)));
    assert_ne!(
        revision_name(&revision),
        revision_name(&revision_of(&changed, 4))
    );
}

#[test]
fn the_update_revision_is_the_newest_an_older_one_renumbered_or_new() {
    let v1 = revision_of(&web(3), 1);
    let v2 = revision_of(&decode(&with_image(set_body("web", 3), "app:2")), 2);
    let v3 = revision_of(&decode(&with_image(set_body("web", 3), "app:3")), 3);
    assert_eq!(choose(&[], &v1), Choice::Create);
    assert_eq!(choose(std::slice::from_ref(&v1), &v1), Choice::Newest);
    assert_eq!(choose(&[v1.clone(), v2.clone()], &v2), Choice::Newest);
    assert_eq!(choose(&[v1.clone(), v2.clone()], &v3), Choice::Create);
    // A rollback.
    assert_eq!(choose(&[v1.clone(), v2.clone()], &v1), Choice::Renumber(0));
    // Of several equal ones the newest counts.
    let mut again = v1.clone();
    again.metadata.name = Some("web-again".into());
    assert_eq!(
        choose(&[v1.clone(), again.clone(), v2.clone()], &v1),
        Choice::Renumber(1)
    );
    assert_eq!(choose(&[v1.clone(), v2, again], &v1), Choice::Newest);
}

#[test]
fn history_beyond_the_limit_expires_oldest_first() {
    let revisions: Vec<ControllerRevision> = (1..=6)
        .map(|n| {
            let mut revision = ControllerRevision {
                revision: Some(n),
                ..ControllerRevision::default()
            };
            revision.metadata.name = Some(format!("r{n}"));
            revision
        })
        .collect();
    let expired_names = |live: &[&str], limit: i32| -> Vec<String> {
        expired(&revisions, &live.iter().copied().collect(), limit)
            .into_iter()
            .map(|revision| revision_name(revision).to_owned())
            .collect()
    };
    assert_eq!(expired_names(&["r5", "r6"], 2), ["r1", "r2"]);
    assert_eq!(expired_names(&["r1", "r6"], 2), ["r2", "r3"]);
    assert_eq!(expired_names(&["r1", "r3", "r6"], 0), ["r2", "r4", "r5"]);
    assert!(expired_names(&["r5", "r6"], 4).is_empty());
    assert!(expired_names(&[], 6).is_empty());
    assert!(expired_names(&[], -1).is_empty());
}

/// A cluster reduced to what the plan reads, on which the plan's actions are applied as
/// they would be by the API: a created pod is pending, a deleted pod is gone.
struct World {
    body: Value,
    pods: Vec<Pod>,
    claims: Claims,
    update: String,
    status: Status,
    now: Timestamp,
}

impl World {
    fn new(body: Value) -> Self {
        Self {
            body,
            pods: Vec::new(),
            claims: Claims::new(),
            update: "r1".into(),
            status: Status::default(),
            now: now(),
        }
    }

    /// A world in which every replica runs revision `r1`.
    fn settled(body: Value) -> Self {
        let mut world = Self::new(body);
        let set = world.set();
        world.pods = (0..set.replicas())
            .map(|index| pod(&set, set.start_ordinal() + index, "r1"))
            .collect();
        assert!(world.step().is_empty());
        world
    }

    fn set(&self) -> Set {
        let mut set = decode(&self.body);
        set.status = self.status.clone();
        set
    }

    fn plan(&self) -> Plan {
        let set = self.set();
        let current = if self.status.current_revision.is_empty() {
            &self.update
        } else {
            &self.status.current_revision
        };
        plan(&Observed {
            set: &set,
            current,
            update: &self.update,
            collision_count: 0,
            pods: &self.pods,
            claims: &self.claims,
            now: self.now,
        })
    }

    fn step(&mut self) -> Vec<Action> {
        let set = self.set();
        let plan = self.plan();
        assert_eq!(plan.failure, None);
        let mut status = plan.status;
        let actions: Vec<Action> = plan
            .phases
            .into_iter()
            .flat_map(|phase| phase.units.into_iter().flatten())
            .collect();
        for action in &actions {
            match action {
                Action::Create { ordinal, revision } => {
                    let revision = match revision {
                        Revision::Current => status.current_revision.clone(),
                        Revision::Update => status.update_revision.clone(),
                    };
                    assert!(!self.pods.iter().any(|pod| super::ordinal(pod) == *ordinal));
                    self.pods
                        .push(phase(pod(&set, *ordinal, &revision), "Pending"));
                }
                Action::Delete { pod, for_update } => {
                    self.pods.retain(|candidate| pod_name(candidate) != pod);
                    status.current_replicas -= i32::from(*for_update);
                }
                Action::Progressing { message } => {
                    set_progressing(&mut status, "True", RECREATE_IN_PROGRESS, message, self.now);
                }
                Action::CreateClaims { .. }
                | Action::UpdateClaimOwners { .. }
                | Action::Update { .. } => {}
            }
        }
        complete_update(&set, &mut status, self.now);
        self.status = status;
        actions
    }

    fn pod_mut(&mut self, name: &str) -> &mut Pod {
        self.pods
            .iter_mut()
            .find(|pod| pod_name(pod) == name)
            .unwrap()
    }

    fn run(&mut self, name: &str) {
        let now = self.now;
        running(self.pod_mut(name), now);
    }

    fn run_all(&mut self) {
        let now = self.now;
        for pod in &mut self.pods {
            if !is_running_and_ready(pod) {
                running(pod, now);
            }
        }
    }

    fn unready(&mut self, name: &str) {
        let pod = self.pod_mut(name);
        *pod = phase(pod.clone(), "Running");
    }

    fn revisions(&self) -> Vec<(&str, &str)> {
        let mut pods: Vec<&Pod> = self.pods.iter().collect();
        pods.sort_by_key(|pod| super::ordinal(pod));
        pods.into_iter()
            .map(|pod| (pod_name(pod), pod_revision(pod)))
            .collect()
    }

    /// Steps and runs what was created until a step does nothing. Returns every action.
    fn converge(&mut self) -> Vec<Action> {
        let mut all = Vec::new();
        for _ in 0..100 {
            self.run_all();
            let actions = self.step();
            if actions.is_empty() {
                return all;
            }
            all.extend(actions);
        }
        panic!("no convergence");
    }
}

fn create(ordinal: i32) -> Action {
    Action::Create {
        ordinal,
        revision: Revision::Update,
    }
}

fn delete(pod: &str) -> Action {
    Action::Delete {
        pod: pod.into(),
        for_update: false,
    }
}

fn replace(pod: &str) -> Action {
    Action::Delete {
        pod: pod.into(),
        for_update: true,
    }
}

#[test]
fn replicas_come_up_one_by_one_each_after_the_last_is_ready() {
    let mut world = World::new(set_body("web", 3));
    assert_eq!(world.step(), [create(0)]);
    assert_eq!((world.status.replicas, world.status.ready_replicas), (0, 0));
    // Pending: nothing moves.
    assert!(world.step().is_empty());
    assert_eq!(world.status.replicas, 1);
    world.run("web-0");
    assert_eq!(world.step(), [create(1)]);
    world.run("web-1");
    assert_eq!(world.step(), [create(2)]);
    assert_eq!(world.status.current_revision, "r1");
    world.run("web-2");
    assert!(world.step().is_empty());
    let status = &world.status;
    assert_eq!(
        (
            status.replicas,
            status.ready_replicas,
            status.available_replicas,
            status.current_replicas,
            status.updated_replicas,
        ),
        (3, 3, 3, 3, 3)
    );
    assert_eq!(
        (status.observed_generation, status.collision_count),
        (1, Some(0))
    );
    assert_eq!(
        (
            status.current_revision.as_str(),
            status.update_revision.as_str()
        ),
        ("r1", "r1")
    );
}

#[test]
fn an_unready_replica_halts_the_scale_up() {
    let mut world = World::new(set_body("web", 3));
    world.step();
    world.run("web-0");
    world.step();
    world.run("web-1");
    world.unready("web-0");
    assert!(world.step().is_empty());
    world.run("web-0");
    assert_eq!(world.step(), [create(2)]);
}

#[test]
fn a_gap_is_filled_before_anything_else() {
    let mut world = World::settled(set_body("web", 3));
    world.pods.retain(|pod| pod_name(pod) != "web-1");
    assert_eq!(world.step(), [create(1)]);
}

#[test]
fn ordinals_start_at_the_configured_start() {
    let mut world = World::new(with(
        set_body("web", 2),
        "/spec/ordinals",
        json!({"start": 3}),
    ));
    assert_eq!(world.converge(), [create(3), create(4)]);
    assert_eq!(names(&world.pods), ["web-3", "web-4"]);
    // Moving the range condemns what falls out of it, once the replicas are up.
    world.body["spec"]["ordinals"]["start"] = 4.into();
    assert_eq!(world.converge(), [create(5), delete("web-3")]);
}

#[test]
fn scale_down_goes_from_the_highest_ordinal_one_at_a_time() {
    let mut world = World::settled(set_body("web", 4));
    world.body["spec"]["replicas"] = 1.into();
    assert_eq!(world.step(), [delete("web-3")]);
    assert_eq!(world.step(), [delete("web-2")]);
    assert_eq!(world.step(), [delete("web-1")]);
    assert!(world.step().is_empty());
    assert_eq!(world.status.replicas, 1);
}

#[test]
fn scale_down_waits_for_a_terminating_pod() {
    let mut world = World::settled(set_body("web", 3));
    world.body["spec"]["replicas"] = 1.into();
    let pod = world.pod_mut("web-2");
    *pod = terminating(pod.clone());
    assert!(world.step().is_empty());
}

#[test]
fn scale_down_halts_on_unhealthy_pods_but_removes_the_first_of_them() {
    let mut world = World::settled(set_body("web", 4));
    world.body["spec"]["replicas"] = 1.into();
    world.unready("web-0");
    // An unhealthy replica: nothing is removed.
    assert!(world.step().is_empty());
    world.run("web-0");

    world.unready("web-1");
    world.unready("web-2");
    assert_eq!(world.step(), [delete("web-3")]);
    // web-2 is unhealthy, but not the first unhealthy pod: wait.
    assert!(world.step().is_empty());
    world.run("web-2");
    assert_eq!(world.step(), [delete("web-2")]);
    // web-1 is the first unhealthy pod, and may go.
    assert_eq!(world.step(), [delete("web-1")]);
}

fn parallel(body: Value) -> Value {
    with(body, "/spec/podManagementPolicy", "Parallel".into())
}

#[test]
fn burst_scaling_ignores_order_and_health() {
    let mut world = World::new(parallel(set_body("web", 3)));
    let plan = world.plan();
    assert_eq!(
        plan.phases,
        [Phase {
            burst: true,
            units: vec![vec![create(0)], vec![create(1)], vec![create(2)]],
        }]
    );
    world.step();
    assert!(world.step().is_empty());
    world.body["spec"]["replicas"] = 5.into();
    assert_eq!(world.step(), [create(3), create(4)]);

    world.body["spec"]["replicas"] = 1.into();
    let pod = world.pod_mut("web-3");
    *pod = terminating(pod.clone());
    assert_eq!(
        world.step(),
        [delete("web-4"), delete("web-2"), delete("web-1")]
    );
}

#[test]
fn burst_scale_down_comes_before_missing_replicas() {
    let mut world = World::settled(parallel(set_body("web", 3)));
    world.pods.retain(|pod| pod_name(pod) != "web-0");
    world.body["spec"]["replicas"] = 2.into();
    let plan = world.plan();
    let phases: Vec<_> = plan.phases.iter().map(|phase| &phase.units).collect();
    assert_eq!(
        phases,
        [&vec![vec![delete("web-2")]], &vec![vec![create(0)]]]
    );
}

#[test]
fn finished_pods_are_deleted_to_be_made_anew() {
    for policy in ["OrderedReady", "Parallel"] {
        for end in ["Failed", "Succeeded"] {
            let mut world = World::settled(with(
                set_body("web", 3),
                "/spec/podManagementPolicy",
                policy.into(),
            ));
            let pod = world.pod_mut("web-1");
            *pod = phase(pod.clone(), end);
            assert_eq!(world.step(), [delete("web-1")], "{policy} {end}");
            assert_eq!(world.step(), [create(1)], "{policy} {end}");
        }
    }
    // One on its way out is waited for.
    let mut world = World::settled(set_body("web", 3));
    let pod = world.pod_mut("web-1");
    *pod = terminating(phase(pod.clone(), "Failed"));
    assert!(world.step().is_empty());
}

#[test]
fn a_set_being_deleted_only_reports() {
    let mut world = World::new(with(
        set_body("web", 3),
        "/metadata/deletionTimestamp",
        "2026-01-01T00:00:00Z".into(),
    ));
    let set = world.set();
    world.pods = vec![pod(&set, 0, "r1")];
    assert!(world.step().is_empty());
    assert_eq!((world.status.replicas, world.status.ready_replicas), (1, 1));
}

#[test]
fn a_rolling_update_replaces_pods_from_the_highest_ordinal_down() {
    let mut world = World::settled(set_body("web", 3));
    world.update = "r2".into();
    assert_eq!(world.step(), [replace("web-2")]);
    assert_eq!(
        (world.status.current_replicas, world.status.updated_replicas),
        (2, 0)
    );
    assert_eq!(world.step(), [create(2)]);
    // Not before the new pod is ready.
    assert!(world.step().is_empty());
    world.run("web-2");
    assert_eq!(world.step(), [replace("web-1")]);
    assert_eq!(world.status.current_revision, "r1");
    assert_eq!(world.converge(), [create(1), replace("web-0"), create(0)]);
    assert_eq!(
        world.revisions(),
        [("web-0", "r2"), ("web-1", "r2"), ("web-2", "r2")]
    );
    let status = &world.status;
    assert_eq!(status.current_revision, "r2");
    assert_eq!((status.current_replicas, status.updated_replicas), (3, 3));
}

#[test]
fn a_rolling_update_waits_for_an_unhealthy_pod_wherever_it_is() {
    let mut world = World::settled(set_body("web", 3));
    world.update = "r2".into();
    world.unready("web-0");
    assert!(world.step().is_empty());
}

#[test]
fn a_partition_holds_lower_ordinals_at_the_current_revision() {
    let mut world = World::settled(with(
        set_body("web", 3),
        "/spec/updateStrategy/rollingUpdate/partition",
        2.into(),
    ));
    world.update = "r2".into();
    assert_eq!(world.converge(), [replace("web-2"), create(2)]);
    assert_eq!(
        world.revisions(),
        [("web-0", "r1"), ("web-1", "r1"), ("web-2", "r2")]
    );
    assert_eq!(world.status.current_revision, "r1");
    assert_eq!(
        (world.status.current_replicas, world.status.updated_replicas),
        (2, 1)
    );

    // A pod below the partition comes back as it was.
    world.pods.retain(|pod| pod_name(pod) != "web-0");
    let current = Action::Create {
        ordinal: 0,
        revision: Revision::Current,
    };
    assert_eq!(world.converge(), [current]);
    assert_eq!(world.revisions()[0], ("web-0", "r1"));

    // Lowering the partition phases the rollout.
    world.body["spec"]["updateStrategy"]["rollingUpdate"]["partition"] = 1.into();
    assert_eq!(world.converge(), [replace("web-1"), create(1)]);
    world.body["spec"]["updateStrategy"]["rollingUpdate"]["partition"] = 0.into();
    assert_eq!(world.converge(), [replace("web-0"), create(0)]);
    assert_eq!(world.status.current_revision, "r2");

    // A partition beyond the replicas updates nothing.
    world.body["spec"]["updateStrategy"]["rollingUpdate"]["partition"] = 9.into();
    world.update = "r3".into();
    assert!(world.converge().is_empty());
}

fn max_unavailable_body(replicas: i32, max_unavailable: Value) -> Value {
    with(
        set_body("web", replicas),
        "/spec/updateStrategy/rollingUpdate/maxUnavailable",
        max_unavailable,
    )
}

#[test]
fn max_unavailable_lets_several_pods_go_at_once() {
    let mut world = World::settled(max_unavailable_body(5, 2.into()));
    world.update = "r2".into();
    assert_eq!(world.step(), [replace("web-4"), replace("web-3")]);
    // Both are down: the budget is spent. They come back in order.
    assert_eq!(world.step(), [create(3)]);
    assert!(world.step().is_empty());
    world.run("web-3");
    assert_eq!(world.step(), [create(4)]);
    assert_eq!(
        world.converge(),
        [
            replace("web-2"),
            replace("web-1"),
            create(1),
            create(2),
            replace("web-0"),
            create(0),
        ]
    );

    let mut world = World::settled(max_unavailable_body(10, "50%".into()));
    world.update = "r2".into();
    assert_eq!(world.step().len(), 5);
    // Of the replicas above the partition, rounded down, but never none.
    world.body["spec"]["updateStrategy"]["rollingUpdate"]["partition"] = 7.into();
    let mut world = World::settled(world.body.clone());
    world.update = "r2".into();
    assert_eq!(world.step(), [replace("web-9")]);
}

#[test]
fn max_unavailable_is_at_least_one_and_scales_with_the_update_range() {
    let value = |replicas: i32, partition: i32, max: Value| {
        let body = with(
            max_unavailable_body(replicas, max),
            "/spec/updateStrategy/rollingUpdate/partition",
            partition.into(),
        );
        World::new(body).plan_max_unavailable()
    };
    assert_eq!(value(10, 0, 3.into()), Ok(3));
    assert_eq!(value(10, 0, 0.into()), Ok(1));
    assert_eq!(value(10, 0, "25%".into()), Ok(2));
    assert_eq!(value(10, 0, "100%".into()), Ok(10));
    assert_eq!(value(10, 0, "1%".into()), Ok(1));
    assert_eq!(value(10, 6, "50%".into()), Ok(2));
    assert_eq!(value(3, 5, "50%".into()), Ok(1));
    assert!(value(10, 0, "many".into()).is_err());
    let plan = World::settled_plan(max_unavailable_body(3, "many".into()));
    assert!(plan.failure.is_some());
}

impl World {
    fn plan_max_unavailable(&self) -> Result<i32, String> {
        super::control::max_unavailable(&self.set())
    }

    fn settled_plan(body: Value) -> Plan {
        let mut world = Self::new(body);
        let set = world.set();
        world.pods = (0..set.replicas()).map(|n| pod(&set, n, "r1")).collect();
        world.plan()
    }
}

#[test]
fn a_parallel_update_first_replaces_outdated_pods_that_are_down_anyway() {
    let mut world = World::settled(parallel(max_unavailable_body(4, 2.into())));
    world.update = "r2".into();
    world.unready("web-1");
    // web-1 costs nothing; one more fits the budget of two.
    assert_eq!(world.step(), [replace("web-1"), replace("web-3")]);
    assert_eq!(world.step(), [create(1), create(3)]);
    // The new pods are pending and take the whole budget.
    assert!(world.step().is_empty());
    world.run("web-3");
    assert_eq!(world.step(), [replace("web-2")]);
    world.converge();
    assert!(
        world
            .revisions()
            .iter()
            .all(|(_, revision)| *revision == "r2")
    );
}

#[test]
fn a_parallel_update_does_not_wait_for_an_outdated_pod_to_recover() {
    let mut world = World::settled(parallel(set_body("web", 3)));
    world.update = "r2".into();
    world.unready("web-0");
    world.unready("web-2");
    assert_eq!(world.step(), [replace("web-2"), replace("web-0")]);
}

#[test]
fn on_delete_updates_only_what_somebody_deletes() {
    let mut world = World::settled(with(
        set_body("web", 3),
        "/spec/updateStrategy",
        json!({"type": "OnDelete"}),
    ));
    world.update = "r2".into();
    assert!(world.converge().is_empty());
    assert_eq!(
        (world.status.current_replicas, world.status.updated_replicas),
        (3, 0)
    );
    world.pods.retain(|pod| pod_name(pod) != "web-1");
    assert_eq!(world.converge(), [create(1)]);
    assert_eq!(
        world.revisions(),
        [("web-0", "r1"), ("web-1", "r2"), ("web-2", "r1")]
    );
    assert_eq!(world.status.current_revision, "r1");
    world.pods.retain(|pod| pod_name(pod) == "web-1");
    world.converge();
    assert_eq!(world.status.current_revision, "r2");
}

fn progressing_condition(status: &Status) -> Option<(&str, &str, &str)> {
    status
        .conditions
        .iter()
        .find(|condition| condition.type_ == PROGRESSING)
        .map(|condition| {
            (
                condition.status.as_str(),
                condition.reason.as_str(),
                condition.message.as_str(),
            )
        })
}

#[test]
fn recreate_deletes_every_old_pod_before_it_creates_new_ones() {
    let mut world = World::settled(with(
        set_body("web", 3),
        "/spec/updateStrategy",
        json!({"type": "Recreate"}),
    ));
    assert_eq!(progressing_condition(&world.status), None);
    world.update = "r2".into();
    let pod = world.pod_mut("web-1");
    *pod = terminating(pod.clone());
    let plan = world.plan();
    assert_eq!(
        plan.phases[0],
        Phase {
            burst: true,
            units: vec![vec![delete("web-0")], vec![delete("web-2")]],
        }
    );
    let deleting = Action::Progressing {
        message: "Deleting old revision pods",
    };
    assert_eq!(
        world.step(),
        [delete("web-0"), delete("web-2"), deleting.clone()]
    );
    assert_eq!(
        progressing_condition(&world.status),
        Some(("True", RECREATE_IN_PROGRESS, "Deleting old revision pods"))
    );
    // The terminating pod is still there: no new pod yet.
    assert_eq!(world.step(), [deleting]);
    world.pods.clear();

    let waiting = Action::Progressing {
        message: "Waiting for new-revision pods to be created",
    };
    assert_eq!(world.step(), [waiting.clone(), create(0)]);
    assert_eq!(
        progressing_condition(&world.status),
        Some((
            "True",
            RECREATE_IN_PROGRESS,
            "Waiting for new-revision pods to be created"
        ))
    );
    world.run_all();
    assert_eq!(world.step(), [waiting.clone(), create(1)]);
    world.run_all();
    assert_eq!(world.step(), [waiting.clone(), create(2)]);
    world.run_all();
    assert_eq!(world.step(), [waiting]);
    assert_eq!(world.status.current_revision, "r2");
    assert_eq!(
        progressing_condition(&world.status),
        Some((
            "False",
            RECREATE_COMPLETED,
            "All pods recreated successfully"
        ))
    );
    assert!(world.step().is_empty());
    assert_eq!(
        world.revisions(),
        [("web-0", "r2"), ("web-1", "r2"), ("web-2", "r2")]
    );
}

#[test]
fn the_progressing_condition_keeps_its_time_while_its_status_stays() {
    let mut status = Status::default();
    let later = now() + SignedDuration::from_secs(60);
    set_progressing(&mut status, "True", "A", "a", now());
    set_progressing(&mut status, "True", "B", "b", later);
    let condition = &status.conditions[0];
    assert_eq!(condition.reason, "B");
    assert_eq!(condition.last_transition_time, Some(Time(now())));
    set_progressing(&mut status, "False", "C", "c", later);
    assert_eq!(status.conditions.len(), 1);
    assert_eq!(status.conditions[0].last_transition_time, Some(Time(later)));
}

#[test]
fn an_update_completes_when_every_replica_is_updated_and_ready() {
    let set = web(3);
    let counted = |replicas, ready, updated| Status {
        replicas,
        ready_replicas: ready,
        updated_replicas: updated,
        current_replicas: 1,
        current_revision: "r1".into(),
        update_revision: "r2".into(),
        ..Status::default()
    };
    for (replicas, ready, updated, complete) in [
        (3, 3, 3, true),
        (3, 2, 3, false),
        (3, 3, 2, false),
        (4, 3, 3, false),
    ] {
        let mut status = counted(replicas, ready, updated);
        complete_update(&set, &mut status, now());
        let moved = status.current_revision == "r2" && status.current_replicas == 3;
        assert_eq!(moved, complete, "{replicas} {ready} {updated}");
        // Without a Recreate rollout there is no condition to close.
        assert!(status.conditions.is_empty());
    }
}

#[test]
fn only_a_changed_status_is_worth_a_write() {
    let mut set = web(3);
    set.status = Status {
        observed_generation: 1,
        replicas: 3,
        current_revision: "r1".into(),
        collision_count: Some(0),
        ..Status::default()
    };
    assert!(!inconsistent_status(&set, &set.status));
    let mut older = set.status.clone();
    older.observed_generation = 0;
    assert!(!inconsistent_status(&set, &older));
    let changes: [fn(&mut Status); 8] = [
        |s| s.observed_generation = 2,
        |s| s.replicas = 2,
        |s| s.ready_replicas = 1,
        |s| s.current_replicas = 1,
        |s| s.updated_replicas = 1,
        |s| s.available_replicas = 1,
        |s| s.current_revision = "r2".into(),
        |s| s.update_revision = "r2".into(),
    ];
    for change in changes {
        let mut status = set.status.clone();
        change(&mut status);
        assert!(inconsistent_status(&set, &status));
    }
    let mut status = set.status.clone();
    set_progressing(&mut status, "True", "A", "a", now());
    assert!(inconsistent_status(&set, &status));
}

#[test]
fn min_ready_seconds_holds_back_scaling_and_updates_until_pods_are_available() {
    let mut world = World::new(with(set_body("web", 2), "/spec/minReadySeconds", 30.into()));
    world.step();
    world.run("web-0");
    assert!(world.step().is_empty());
    assert_eq!(
        (world.status.ready_replicas, world.status.available_replicas),
        (1, 0)
    );
    world.now += SignedDuration::from_secs(30);
    assert_eq!(world.step(), [create(1)]);
    assert_eq!(world.status.available_replicas, 1);
    world.run("web-1");
    world.update = "r2".into();
    // web-1 is ready but not yet available: the update waits.
    assert!(world.step().is_empty());
    world.now += SignedDuration::from_secs(30);
    assert_eq!(world.step(), [replace("web-1")]);

    // Scaling down waits likewise.
    let mut world = World::settled(with(set_body("web", 3), "/spec/minReadySeconds", 30.into()));
    assert_eq!(world.status.available_replicas, 0);
    world.body["spec"]["replicas"] = 2.into();
    world.now += SignedDuration::from_secs(29);
    assert!(world.step().is_empty());
    world.now += SignedDuration::from_secs(1);
    assert_eq!(world.step(), [delete("web-2")]);
}

fn claims_world(replicas: i32, when_scaled: &str, when_deleted: &str) -> World {
    let mut world = World::new(with_claims(
        set_body("web", replicas),
        when_scaled,
        when_deleted,
    ));
    let set = world.set();
    world.pods = (0..replicas)
        .map(|ordinal| {
            let template = set.spec.template.clone();
            let mut pod = typed(
                &set.new_pod(&owner(&set.meta), &template, ordinal, "r1")
                    .unwrap(),
            );
            pod.metadata.uid = Some(format!("pod-uid-{ordinal}"));
            running(&mut pod, now());
            pod
        })
        .collect();
    world
}

fn add_claims(world: &mut World, ordinal: i32, owners: &[Value]) {
    for template in ["data", "logs"] {
        let name = format!("{template}-web-{ordinal}");
        world.claims.insert(name.clone(), claim(&name, owners));
    }
}

fn update(pod: &str) -> Action {
    Action::Update { pod: pod.into() }
}

#[test]
fn a_pending_pod_gets_its_missing_claims() {
    let mut world = claims_world(2, "Retain", "Retain");
    add_claims(&mut world, 0, &[]);
    add_claims(&mut world, 1, &[]);
    assert!(world.step().is_empty());
    let pod = world.pod_mut("web-0");
    *pod = phase(pod.clone(), "Pending");
    let claims = Action::CreateClaims {
        pod: "web-0".into(),
    };
    assert_eq!(world.step(), std::slice::from_ref(&claims));
    // In a burst every replica is looked at.
    world.body = parallel(world.body.clone());
    world.body["spec"]["persistentVolumeClaimRetentionPolicy"]["whenDeleted"] = "Delete".into();
    assert_eq!(world.step(), [claims, update("web-0"), update("web-1")]);
}

#[test]
fn claims_of_healthy_replicas_get_the_owners_the_policy_asks_for() {
    let mut world = claims_world(2, "Retain", "Delete");
    add_claims(&mut world, 0, &[]);
    add_claims(&mut world, 1, &[set_ref()]);
    assert_eq!(world.step(), [update("web-0")]);
    add_claims(&mut world, 0, &[set_ref()]);
    assert!(world.step().is_empty());
}

#[test]
fn a_replica_without_its_identity_or_volumes_is_updated() {
    let mut world = claims_world(2, "Retain", "Retain");
    world
        .pod_mut("web-0")
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .remove(POD_NAME_LABEL);
    world.pod_mut("web-1").spec.as_mut().unwrap().volumes = None;
    assert_eq!(world.step(), [update("web-0"), update("web-1")]);
}

#[test]
fn claims_of_condemned_pods_pass_to_the_pod_before_it_goes() {
    let mut world = claims_world(3, "Delete", "Retain");
    for ordinal in 0..3 {
        add_claims(&mut world, ordinal, &[]);
    }
    assert!(world.step().is_empty());
    world.body["spec"]["replicas"] = 1.into();
    let owners = |pod: &str| Action::UpdateClaimOwners { pod: pod.into() };
    assert_eq!(
        world.step(),
        [owners("web-2"), owners("web-1"), delete("web-2")]
    );
    add_claims(&mut world, 1, &[pod_ref(1)]);
    assert_eq!(world.step(), [delete("web-1")]);

    let mut world = claims_world(3, "Delete", "Retain");
    world.body = parallel(world.body.clone());
    world.body["spec"]["replicas"] = 1.into();
    add_claims(&mut world, 2, &[]);
    let plan = world.plan();
    let phases: Vec<_> = plan.phases.iter().map(|phase| &phase.units).collect();
    assert_eq!(
        phases,
        [
            &vec![vec![owners("web-2")]],
            &vec![vec![delete("web-2")], vec![delete("web-1")]],
        ]
    );
}

#[test]
fn a_replica_is_not_created_while_its_claim_belongs_to_its_predecessor() {
    let mut world = claims_world(2, "Delete", "Retain");
    world.pods.retain(|pod| pod_name(pod) != "web-1");
    let old_pod = reference("v1", "Pod", "web-1", "old-pod-uid", true);
    add_claims(&mut world, 1, &[old_pod]);
    assert!(world.step().is_empty());
    world.claims.clear();
    assert_eq!(world.step(), [create(1)]);
}

// The controller against the fake API.

fn start() -> Harness {
    let mut h = Harness::new();
    h.start(StatefulSetController::new(&h.ctx, set_defaults));
    h
}

async fn pod_names(h: &Harness) -> Vec<String> {
    let mut names: Vec<String> = h
        .pods(NS)
        .await
        .iter()
        .map(|pod| pod.meta.name.to_string())
        .collect();
    names.sort();
    names
}

async fn stored_status(h: &Harness, name: &str) -> Status {
    let set = h.try_get(&STATEFUL_SETS, NS, name).await.unwrap();
    Set::decode(&set).unwrap().status
}

async fn revisions(h: &Harness) -> Vec<ControllerRevision> {
    let mut revisions: Vec<ControllerRevision> = h.list_as(&CONTROLLER_REVISIONS, NS).await;
    sort_revisions(&mut revisions);
    revisions
}

/// Runs pods as they come until the set reports every replica updated and ready.
async fn rolled_out(h: &Harness, name: &str, replicas: i32) {
    h.run_until(NS, || async {
        let status = stored_status(h, name).await;
        status.replicas == replicas
            && status.ready_replicas == replicas
            && status.updated_replicas == replicas
            && status.current_revision == status.update_revision
            && !status.update_revision.is_empty()
    })
    .await;
}

async fn pod_images(h: &Harness) -> BTreeMap<String, (String, String)> {
    let pods: Vec<Value> = h.list_as(&PODS, NS).await;
    pods.iter()
        .map(|pod| {
            let text = |pointer: &str| {
                pod.pointer(pointer)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            };
            (
                text("/metadata/name"),
                (
                    text("/spec/containers/0/image"),
                    text("/metadata/labels/controller-revision-hash"),
                ),
            )
        })
        .collect()
}

fn image_patch(image: &str) -> Value {
    json!({"spec": {"template": {"spec": {"containers": [{"name": "main", "image": image}]}}}})
}

#[tokio::test(start_paused = true)]
async fn pods_are_created_in_order_and_reported() {
    let h = start();
    h.create(&STATEFUL_SETS, NS, &set_body("web", 3)).await;
    h.settle().await;
    assert_eq!(pod_names(&h).await, ["web-0"]);
    let status = stored_status(&h, "web").await;
    assert_eq!((status.replicas, status.ready_replicas), (1, 0));

    h.run_pod(NS, "web-0").await;
    h.settle().await;
    assert_eq!(pod_names(&h).await, ["web-0", "web-1"]);
    h.run_pod(NS, "web-1").await;
    h.settle().await;
    h.run_pod(NS, "web-2").await;
    h.settle().await;
    assert_eq!(pod_names(&h).await, ["web-0", "web-1", "web-2"]);

    let revisions = revisions(&h).await;
    assert_eq!(revisions.len(), 1);
    let revision = revision_name(&revisions[0]).to_owned();
    assert_eq!(revisions[0].revision, Some(1));
    assert_eq!(revisions[0].data.0["spec"]["template"]["$patch"], "replace");

    let set = h.try_get(&STATEFUL_SETS, NS, "web").await.unwrap();
    let status = Set::decode(&set).unwrap().status;
    assert_eq!(
        status,
        Status {
            observed_generation: set.meta.generation,
            replicas: 3,
            ready_replicas: 3,
            current_replicas: 3,
            updated_replicas: 3,
            available_replicas: 3,
            current_revision: revision.clone(),
            update_revision: revision.clone(),
            collision_count: Some(0),
            conditions: Vec::new(),
        }
    );

    let pod: Value = h.get(&PODS, NS, "web-1").await;
    assert_eq!(pod["spec"]["hostname"], "web-1");
    assert_eq!(pod["spec"]["subdomain"], "svc");
    assert_eq!(pod["metadata"]["labels"][POD_NAME_LABEL], "web-1");
    assert_eq!(pod["metadata"]["labels"][POD_INDEX_LABEL], "1");
    assert_eq!(pod["metadata"]["labels"][REVISION_LABEL], revision.as_str());
    let owner = &pod["metadata"]["ownerReferences"][0];
    assert_eq!(owner["kind"], "StatefulSet");
    assert_eq!(owner["controller"], true);
    assert_eq!(owner["uid"], &*set.meta.uid);

    let events = h.events().await;
    for ordinal in 0..3 {
        let message = format!("Create Pod web-{ordinal} in StatefulSet web successful");
        assert_eq!(
            events
                .iter()
                .filter(|(reason, text)| reason == "SuccessfulCreate" && *text == message)
                .count(),
            1,
            "{events:?}"
        );
    }
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_template_change_rolls_out_and_rolls_back() {
    let h = start();
    h.create(&STATEFUL_SETS, NS, &set_body("web", 3)).await;
    rolled_out(&h, "web", 3).await;
    let first = stored_status(&h, "web").await.current_revision;

    h.patch(
        &STATEFUL_SETS,
        NS,
        "web",
        &image_patch("registry.example/app:2"),
    )
    .await;
    h.settle().await;
    // The highest ordinal goes first, alone.
    let status = stored_status(&h, "web").await;
    assert_eq!(status.current_revision, first);
    assert_ne!(status.update_revision, first);
    assert_eq!((status.current_replicas, status.updated_replicas), (2, 1));
    let second = status.update_revision;
    let images = pod_images(&h).await;
    assert_eq!(
        [&images["web-0"].1, &images["web-1"].1, &images["web-2"].1],
        [&first, &first, &second]
    );

    rolled_out(&h, "web", 3).await;
    let images = pod_images(&h).await;
    assert_eq!(images.len(), 3);
    for (image, revision) in images.values() {
        assert_eq!(
            (image.as_str(), revision),
            ("registry.example/app:2", &second)
        );
    }
    let stored = revisions(&h).await;
    assert_eq!(
        stored
            .iter()
            .map(|r| (revision_name(r), r.revision))
            .collect::<Vec<_>>(),
        [(first.as_str(), Some(1)), (second.as_str(), Some(2))]
    );
    let events = h.events().await;
    assert!(events.contains(&(
        "SuccessfulDelete".into(),
        "Delete Pod web-2 in StatefulSet web successful".into()
    )));

    // Back to the first template: its revision becomes the newest again.
    h.patch(
        &STATEFUL_SETS,
        NS,
        "web",
        &image_patch("registry.example/app:1"),
    )
    .await;
    h.settle().await;
    assert_eq!(stored_status(&h, "web").await.update_revision, first);
    rolled_out(&h, "web", 3).await;
    for (image, revision) in pod_images(&h).await.values() {
        assert_eq!(
            (image.as_str(), revision),
            ("registry.example/app:1", &first)
        );
    }
    let stored = revisions(&h).await;
    assert_eq!(
        stored
            .iter()
            .map(|r| (revision_name(r), r.revision))
            .collect::<Vec<_>>(),
        [(second.as_str(), Some(2)), (first.as_str(), Some(3))]
    );
    assert_eq!(stored_status(&h, "web").await.collision_count, Some(0));
    h.stop().await;
}

#[test]
fn a_revision_stands_for_the_template_its_defaults_lead_to() {
    let old = set_body("web", 1);
    let revision = revision_of(&decode(&old), 1);
    let mut defaulted = old.clone();
    set_defaults(&mut defaulted);
    assert_ne!(defaulted, old);
    assert!(restores_template(
        &revision,
        defaulted.clone(),
        set_defaults
    ));
    let pointer = "/spec/template/spec/dnsPolicy";
    let chosen = with(defaulted, pointer, "Default".into());
    assert!(!restores_template(&revision, chosen, set_defaults));
}

#[tokio::test(start_paused = true)]
async fn a_default_that_is_new_rolls_nothing_out() {
    let h = start();
    h.create(&STATEFUL_SETS, NS, &set_body("web", 2)).await;
    rolled_out(&h, "web", 2).await;
    let before = stored_status(&h, "web").await;
    let pods = |pods: Vec<Object>| -> Vec<String> {
        pods.iter().map(|pod| pod.meta.uid.to_string()).collect()
    };
    let running = pods(h.pods(NS).await);

    // What a write by an API server that defaults one field more makes of the set.
    let template = json!({"spec": {"dnsPolicy": "ClusterFirst"}});
    let defaulted = json!({"spec": {"template": template}});
    h.patch(&STATEFUL_SETS, NS, "web", &defaulted).await;
    h.settle().await;
    assert_eq!(revisions(&h).await.len(), 1);
    let after = stored_status(&h, "web").await;
    assert_eq!(after.update_revision, before.update_revision);
    assert_eq!(pods(h.pods(NS).await), running);

    let chosen = json!({"spec": {"template": {"spec": {"dnsPolicy": "Default"}}}});
    h.patch(&STATEFUL_SETS, NS, "web", &chosen).await;
    h.settle().await;
    assert_eq!(revisions(&h).await.len(), 2);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_partition_makes_a_canary_and_a_phased_rollout() {
    let h = start();
    let body = with(
        set_body("web", 3),
        "/spec/updateStrategy/rollingUpdate/partition",
        2.into(),
    );
    h.create(&STATEFUL_SETS, NS, &body).await;
    rolled_out(&h, "web", 3).await;
    let first = stored_status(&h, "web").await.current_revision;

    h.patch(
        &STATEFUL_SETS,
        NS,
        "web",
        &image_patch("registry.example/app:2"),
    )
    .await;
    h.run_until(NS, || async {
        let status = stored_status(&h, "web").await;
        status.updated_replicas == 1 && status.ready_replicas == 3
    })
    .await;
    h.settle().await;
    let status = stored_status(&h, "web").await;
    let second = status.update_revision.clone();
    assert_eq!(status.current_revision, first);
    assert_eq!((status.current_replicas, status.updated_replicas), (2, 1));
    let images = pod_images(&h).await;
    assert_eq!(images["web-0"].1, first);
    assert_eq!(images["web-1"].1, first);
    assert_eq!(
        images["web-2"],
        ("registry.example/app:2".to_owned(), second.clone())
    );

    // A pod below the partition is restored at the current revision.
    h.delete(&PODS, NS, "web-0").await;
    h.run_until(NS, || async {
        stored_status(&h, "web").await.ready_replicas == 3
    })
    .await;
    assert_eq!(
        pod_images(&h).await["web-0"],
        ("registry.example/app:1".to_owned(), first.clone())
    );

    let partition =
        |n: i32| json!({"spec": {"updateStrategy": {"rollingUpdate": {"partition": n}}}});
    h.patch(&STATEFUL_SETS, NS, "web", &partition(0)).await;
    rolled_out(&h, "web", 3).await;
    assert!(
        pod_images(&h)
            .await
            .values()
            .all(|(_, revision)| *revision == second)
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn parallel_sets_scale_in_bursts() {
    let h = start();
    h.create(&STATEFUL_SETS, NS, &parallel(set_body("web", 3)))
        .await;
    h.settle().await;
    assert_eq!(pod_names(&h).await, ["web-0", "web-1", "web-2"]);
    // Nothing is ready, and still the set grows and shrinks.
    h.patch(&STATEFUL_SETS, NS, "web", &json!({"spec": {"replicas": 5}}))
        .await;
    h.settle().await;
    assert_eq!(pod_names(&h).await.len(), 5);
    h.patch(&STATEFUL_SETS, NS, "web", &json!({"spec": {"replicas": 1}}))
        .await;
    h.settle().await;
    assert_eq!(pod_names(&h).await, ["web-0"]);
    let status = stored_status(&h, "web").await;
    assert_eq!((status.replicas, status.ready_replicas), (1, 0));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn ordered_scaling_halts_while_a_pod_is_unhealthy() {
    let h = start();
    h.create(&STATEFUL_SETS, NS, &set_body("web", 3)).await;
    rolled_out(&h, "web", 3).await;

    h.unready_pod(NS, "web-0").await;
    h.patch(&STATEFUL_SETS, NS, "web", &json!({"spec": {"replicas": 5}}))
        .await;
    h.settle().await;
    h.advance(Duration::from_secs(60)).await;
    assert_eq!(pod_names(&h).await.len(), 3);
    assert_eq!(stored_status(&h, "web").await.ready_replicas, 2);
    h.patch(&STATEFUL_SETS, NS, "web", &json!({"spec": {"replicas": 1}}))
        .await;
    h.advance(Duration::from_secs(60)).await;
    assert_eq!(pod_names(&h).await.len(), 3);

    h.run_pod(NS, "web-0").await;
    h.settle().await;
    assert_eq!(pod_names(&h).await, ["web-0"]);
    let events = h.events().await;
    let deleted: Vec<&str> = events
        .iter()
        .filter(|(reason, _)| reason == "SuccessfulDelete")
        .map(|(_, message)| message.as_str())
        .collect();
    assert_eq!(
        deleted,
        [
            "Delete Pod web-2 in StatefulSet web successful",
            "Delete Pod web-1 in StatefulSet web successful",
        ]
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn scale_down_waits_for_each_pod_to_be_gone() {
    let h = start();
    let body = with(
        set_body("web", 3),
        "/spec/template/metadata/finalizers",
        json!(["example.com/hold"]),
    );
    h.create(&STATEFUL_SETS, NS, &body).await;
    rolled_out(&h, "web", 3).await;
    h.patch(&STATEFUL_SETS, NS, "web", &json!({"spec": {"replicas": 0}}))
        .await;
    h.advance(Duration::from_secs(60)).await;
    let pods = h.pods(NS).await;
    let terminating: Vec<&str> = pods
        .iter()
        .filter(|pod| pod.meta.is_deleting())
        .map(|pod| &*pod.meta.name)
        .collect();
    assert_eq!(terminating, ["web-2"]);
    assert_eq!(pods.len(), 3);

    for name in ["web-2", "web-1", "web-0"] {
        h.settle().await;
        h.patch(&PODS, NS, name, &json!({"metadata": {"finalizers": null}}))
            .await;
    }
    h.settle().await;
    assert!(h.pods(NS).await.is_empty());
    assert_eq!(stored_status(&h, "web").await.replicas, 0);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn failed_pods_are_replaced() {
    let h = start();
    h.create(&STATEFUL_SETS, NS, &set_body("web", 2)).await;
    rolled_out(&h, "web", 2).await;
    let before = h
        .try_get(&PODS, NS, "web-0")
        .await
        .unwrap()
        .meta
        .uid
        .clone();
    h.finish_pod(NS, "web-0", "Failed").await;
    rolled_out(&h, "web", 2).await;
    h.settle().await;
    let after = h
        .try_get(&PODS, NS, "web-0")
        .await
        .unwrap()
        .meta
        .uid
        .clone();
    assert_ne!(before, after);
    let pod: Value = h.get(&PODS, NS, "web-0").await;
    assert_eq!(pod["status"]["phase"], "Running");
    assert!(h.events().await.contains(&(
        "SuccessfulDelete".into(),
        "Delete Pod web-0 in StatefulSet web successful".into()
    )));
    h.stop().await;
}

fn orphan(name: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": NS, "labels": {"app": "web"}},
        "spec": {"containers": [{"name": "main", "image": "registry.example/app:1"}]},
    })
}

#[tokio::test(start_paused = true)]
async fn matching_orphans_are_adopted_and_strays_released() {
    let h = start();
    h.create(&PODS, NS, &orphan("web-0")).await;
    h.create(&PODS, NS, &orphan("web-x")).await;
    h.create(&PODS, NS, &orphan("other-0")).await;
    h.run_pending_pods(NS).await;
    let body = with(
        set_body("web", 1),
        "/spec/updateStrategy",
        json!({"type": "OnDelete"}),
    );
    let set = h.create(&STATEFUL_SETS, NS, &body).await;
    h.settle().await;

    let pod: Value = h.get(&PODS, NS, "web-0").await;
    assert_eq!(pod["metadata"]["ownerReferences"][0]["uid"], &*set.meta.uid);
    assert_eq!(pod["metadata"]["labels"][POD_NAME_LABEL], "web-0");
    assert_eq!(pod["metadata"]["labels"][POD_INDEX_LABEL], "0");
    for stranger in ["web-x", "other-0"] {
        let pod = h.try_get(&PODS, NS, stranger).await.unwrap();
        assert!(pod.meta.owner_references.is_empty(), "{stranger}");
    }
    assert!(h.events().await.contains(&(
        "SuccessfulUpdate".into(),
        "Update Pod web-0 in StatefulSet web successful".into()
    )));
    assert_eq!(stored_status(&h, "web").await.replicas, 1);

    // A pod whose labels stop matching is let go.
    h.patch(
        &PODS,
        NS,
        "web-0",
        &json!({"metadata": {"labels": {"app": "stray"}}}),
    )
    .await;
    h.settle().await;
    let pod = h.try_get(&PODS, NS, "web-0").await.unwrap();
    assert!(pod.meta.owner_references.is_empty());
    assert_eq!(stored_status(&h, "web").await.replicas, 0);
    // And taken back when they match again.
    h.patch(
        &PODS,
        NS,
        "web-0",
        &json!({"metadata": {"labels": {"app": "web"}}}),
    )
    .await;
    h.settle().await;
    let pod = h.try_get(&PODS, NS, "web-0").await.unwrap();
    assert!(is_controlled_by(&pod.meta, &set.meta.uid));
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn orphan_revisions_are_adopted_and_history_is_cut_at_the_limit() {
    let h = start();
    let stray = json!({
        "apiVersion": "apps/v1",
        "kind": "ControllerRevision",
        "metadata": {"name": "web-stray", "namespace": NS, "labels": {"app": "web"}},
        "data": {"spec": {"template": {"$patch": "replace"}}},
        "revision": 1,
    });
    h.create(&CONTROLLER_REVISIONS, NS, &stray).await;
    let body = with(set_body("web", 1), "/spec/revisionHistoryLimit", 1.into());
    let set = h.create(&STATEFUL_SETS, NS, &body).await;
    rolled_out(&h, "web", 1).await;
    let stored = revisions(&h).await;
    assert_eq!(stored.len(), 2);
    assert_eq!(revision_name(&stored[0]), "web-stray");
    let owners = stored[0].metadata.owner_references.as_ref().unwrap();
    assert_eq!(owners[0].uid.as_str(), &*set.meta.uid);
    assert_eq!(stored[1].revision, Some(2));

    for image in ["app:2", "app:3", "app:4"] {
        h.patch(&STATEFUL_SETS, NS, "web", &image_patch(image))
            .await;
        h.settle().await;
        rolled_out(&h, "web", 1).await;
        h.settle().await;
    }
    let stored = revisions(&h).await;
    let numbers: Vec<_> = stored.iter().map(|revision| revision.revision).collect();
    assert_eq!(numbers, [Some(4), Some(5)]);
    assert_eq!(
        revision_name(&stored[1]),
        stored_status(&h, "web").await.current_revision
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn min_ready_seconds_delays_the_next_pod_until_the_last_is_available() {
    let h = start();
    h.create(
        &STATEFUL_SETS,
        NS,
        &with(set_body("web", 2), "/spec/minReadySeconds", 30.into()),
    )
    .await;
    h.settle().await;
    h.run_pod(NS, "web-0").await;
    h.advance(Duration::from_secs(20)).await;
    assert_eq!(pod_names(&h).await, ["web-0"]);
    let status = stored_status(&h, "web").await;
    assert_eq!((status.ready_replicas, status.available_replicas), (1, 0));
    // No event tells of the pod turning available; the controller comes back by itself.
    h.advance(Duration::from_secs(10)).await;
    assert_eq!(pod_names(&h).await, ["web-0", "web-1"]);
    assert_eq!(stored_status(&h, "web").await.available_replicas, 1);
    h.stop().await;
}

async fn claim_owners(h: &Harness, name: &str) -> Vec<(String, String)> {
    let claim = h
        .try_get(&PERSISTENT_VOLUME_CLAIMS, NS, name)
        .await
        .unwrap();
    claim
        .meta
        .owner_references
        .iter()
        .map(|owner| (owner.kind.to_string(), owner.name.to_string()))
        .collect()
}

#[tokio::test(start_paused = true)]
async fn claims_are_created_with_the_pods_and_owned_as_the_policy_says() {
    let h = start();
    let body = with_claims(set_body("web", 2), "Delete", "Delete");
    h.create(&STATEFUL_SETS, NS, &body).await;
    h.settle().await;
    let claims: Vec<Value> = h.list_as(&PERSISTENT_VOLUME_CLAIMS, NS).await;
    let mut names: Vec<&str> = claims
        .iter()
        .map(|c| c["metadata"]["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["data-web-0", "logs-web-0"]);
    let data: Value = h.get(&PERSISTENT_VOLUME_CLAIMS, NS, "data-web-0").await;
    assert_eq!(data["metadata"]["labels"], json!({"app": "web"}));
    assert_eq!(data["spec"], json!({"accessModes": ["ReadWriteOnce"]}));
    let pod: Value = h.get(&PODS, NS, "web-0").await;
    assert_eq!(
        pod["spec"]["volumes"],
        json!([
            {"name": "data", "persistentVolumeClaim": {"claimName": "data-web-0"}},
            {"name": "logs", "persistentVolumeClaim": {"claimName": "logs-web-0"}},
        ])
    );
    let events = h.events().await;
    assert!(events.contains(&(
        "SuccessfulCreate".into(),
        "Create Claim data-web-0 Pod web-0 in StatefulSet web success".into()
    )));

    rolled_out(&h, "web", 2).await;
    h.settle().await;
    let set_owner = vec![("StatefulSet".to_owned(), "web".to_owned())];
    for claim in ["data-web-0", "logs-web-0", "data-web-1", "logs-web-1"] {
        assert_eq!(claim_owners(&h, claim).await, set_owner, "{claim}");
    }

    // A pod scaled away takes its claims along: they pass from the set to the pod.
    h.patch(&STATEFUL_SETS, NS, "web", &json!({"spec": {"replicas": 1}}))
        .await;
    h.settle().await;
    assert_eq!(pod_names(&h).await, ["web-0"]);
    assert_eq!(
        claim_owners(&h, "data-web-1").await,
        [("Pod".to_owned(), "web-1".to_owned())]
    );
    assert_eq!(claim_owners(&h, "data-web-0").await, set_owner);

    // While the claim waits to be collected with the old pod, no new pod takes it.
    h.patch(&STATEFUL_SETS, NS, "web", &json!({"spec": {"replicas": 2}}))
        .await;
    h.advance(Duration::from_secs(30)).await;
    assert_eq!(pod_names(&h).await, ["web-0"]);
    h.delete(&PERSISTENT_VOLUME_CLAIMS, NS, "data-web-1").await;
    h.delete(&PERSISTENT_VOLUME_CLAIMS, NS, "logs-web-1").await;
    h.settle().await;
    h.patch(
        &STATEFUL_SETS,
        NS,
        "web",
        &json!({"metadata": {"labels": {"poke": "1"}}}),
    )
    .await;
    h.settle().await;
    assert_eq!(pod_names(&h).await, ["web-0", "web-1"]);
    assert_eq!(claim_owners(&h, "data-web-1").await, set_owner);
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_pending_pod_gets_a_claim_that_went_missing() {
    let h = start();
    h.create(
        &STATEFUL_SETS,
        NS,
        &with_claims(set_body("web", 1), "Retain", "Retain"),
    )
    .await;
    h.settle().await;
    assert!(claim_owners(&h, "data-web-0").await.is_empty());
    h.delete(&PERSISTENT_VOLUME_CLAIMS, NS, "data-web-0").await;
    h.settle().await;
    h.patch(&PODS, NS, "web-0", &json!({"status": {"phase": "Pending"}}))
        .await;
    h.settle().await;
    assert!(
        h.try_get(&PERSISTENT_VOLUME_CLAIMS, NS, "data-web-0")
            .await
            .is_some()
    );
    h.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_create_is_reported_and_retried() {
    let h = start();
    let refusal = v8s_api::status::Status::forbidden(
        &v8s_api::ident::GroupResource::new("", "pods"),
        "web-0",
        "quota exceeded",
    );
    h.fail_creates(Some((&PODS, refusal)));
    h.create(&STATEFUL_SETS, NS, &set_body("web", 1)).await;
    h.settle().await;
    assert!(h.pods(NS).await.is_empty());
    let events = h.events().await;
    let failed = events
        .iter()
        .find(|(reason, _)| reason == "FailedCreate")
        .unwrap();
    assert!(
        failed
            .1
            .starts_with("Create Pod web-0 in StatefulSet web failed error: "),
        "{failed:?}"
    );
    // The status is reported all the same.
    assert!(!stored_status(&h, "web").await.update_revision.is_empty());

    h.fail_creates(None);
    h.advance(Duration::from_secs(60)).await;
    assert_eq!(pod_names(&h).await, ["web-0"]);
    h.stop().await;
}
