use v8s_api::meta::OwnerReference;
use v8s_api::time::Time;

use super::*;

const RS: (&str, &str) = ("apps/v1", "ReplicaSet");
const POD: (&str, &str) = ("v1", "Pod");
const NODE: (&str, &str) = ("v1", "Node");

fn reference(kind: (&str, &str), name: &str, uid: &str, blocks: bool) -> OwnerReference {
    OwnerReference {
        api_version: kind.0.into(),
        kind: kind.1.into(),
        name: name.into(),
        uid: uid.into(),
        controller: true,
        block_owner_deletion: blocks,
    }
}

fn object(namespace: &str, name: &str, uid: &str, owners: &[OwnerReference]) -> ObjectMeta {
    ObjectMeta {
        namespace: namespace.into(),
        name: name.into(),
        uid: uid.into(),
        owner_references: owners.into(),
        ..ObjectMeta::default()
    }
}

fn deleting(mut object: ObjectMeta, finalizers: &[&str]) -> ObjectMeta {
    object.deletion_timestamp = Some(Time::from_unix(1));
    object.finalizers = finalizers.iter().map(|f| (*f).into()).collect();
    object
}

struct Fixture {
    graph: Graph,
}

impl Fixture {
    fn new() -> Self {
        Self {
            graph: Graph::default(),
        }
    }

    fn observe(&mut self, kind: (&str, &str), object: &ObjectMeta) -> Vec<Effect> {
        let kind = self.graph.kind(kind.0, kind.1);
        let mut effects = Vec::new();
        self.graph.observe(&kind, object, &mut effects);
        effects
    }

    fn place(&mut self, kind: (&str, &str), namespace: &str, name: &str, uid: &str) -> Identity {
        let kind = self.graph.kind(kind.0, kind.1);
        self.graph
            .identity_of(&kind, &object(namespace, name, uid, &[]))
    }

    fn remove(&mut self, place: &Identity, verified_absent: bool) -> Vec<Effect> {
        let mut effects = Vec::new();
        self.graph.remove(place, verified_absent, &mut effects);
        effects
    }

    fn node(&self, uid: &str) -> Option<Snapshot> {
        self.graph.snapshot(&Uid::new(uid))
    }

    fn dependents(&self, uid: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .graph
            .dependents(&Uid::new(uid))
            .iter()
            .map(|d| d.identity.name.to_string())
            .collect();
        names.sort();
        names
    }
}

fn attempt(uid: &str) -> Effect {
    Effect::AttemptToDelete(Uid::new(uid))
}

#[test]
fn uids_keep_their_text() {
    let uuid = "0f6a3c1e-9b7d-4e2a-8c5f-1234567890ab";
    assert!(matches!(Uid::new(uuid), Uid::Uuid(_)));
    assert_eq!(Uid::new(uuid).to_string(), uuid);
    for other in [
        "",
        "rs-1",
        "0F6A3C1E-9B7D-4E2A-8C5F-1234567890AB",
        "0f6a3c1e09b7d-4e2a-8c5f-1234567890ab",
        "0f6a3c1e-9b7d-4e2a-8c5f-1234567890a",
        "0f6a3c1e-9b7d-4e2a-8c5f-1234567890abc",
        "0f6a3c1e-9b7d-4e2a-8c5f-1234567890ag",
    ] {
        assert!(matches!(Uid::new(other), Uid::Other(_)), "{other}");
        assert_eq!(Uid::new(other).to_string(), other);
    }
    assert_ne!(
        Uid::new(uuid),
        Uid::new("0f6a3c1e-9b7d-4e2a-8c5f-1234567890ac")
    );
}

#[test]
fn an_owner_seen_first_needs_no_check() {
    let mut f = Fixture::new();
    assert!(f.observe(RS, &object("ns", "rs", "rs-1", &[])).is_empty());
    let pod = object("ns", "pod", "pod-1", &[reference(RS, "rs", "rs-1", true)]);
    assert!(f.observe(POD, &pod).is_empty());
    assert!(f.observe(POD, &pod).is_empty());
    assert_eq!(f.dependents("rs-1"), ["pod"]);
}

#[test]
fn an_owner_not_seen_yet_is_virtual_until_observed() {
    let mut f = Fixture::new();
    let pod = object("ns", "pod", "pod-1", &[reference(RS, "rs", "rs-1", true)]);
    assert_eq!(f.observe(POD, &pod), [attempt("rs-1")]);
    let owner = f.node("rs-1").unwrap();
    assert!(owner.is_virtual);
    assert_eq!(
        (&*owner.identity.namespace, &*owner.identity.name),
        ("ns", "rs")
    );

    assert!(f.observe(RS, &object("ns", "rs", "rs-1", &[])).is_empty());
    assert!(!f.node("rs-1").unwrap().is_virtual);
    assert_eq!(f.dependents("rs-1"), ["pod"]);
}

#[test]
fn deleting_an_owner_sends_its_dependents_to_be_checked() {
    let mut f = Fixture::new();
    f.observe(RS, &object("ns", "rs", "rs-1", &[]));
    for (name, uid) in [("a", "pod-a"), ("b", "pod-b")] {
        f.observe(
            POD,
            &object("ns", name, uid, &[reference(RS, "rs", "rs-1", true)]),
        );
    }
    let place = f.place(RS, "ns", "rs", "rs-1");
    assert_eq!(
        f.remove(&place, false),
        [
            Effect::Absent(place.clone()),
            attempt("pod-a"),
            attempt("pod-b")
        ]
    );
    assert!(f.node("rs-1").is_none());
    // Nothing more comes of a second deletion.
    assert!(f.remove(&place, false).is_empty());

    // An object without dependents leaves no trace.
    let pod = f.place(POD, "ns", "a", "pod-a");
    assert!(f.remove(&pod, false).is_empty());
}

#[test]
fn foreground_deletion_starts_once_and_ends_with_the_last_blocking_dependent() {
    let mut f = Fixture::new();
    f.observe(RS, &object("ns", "rs", "rs-1", &[]));
    f.observe(
        POD,
        &object("ns", "a", "pod-a", &[reference(RS, "rs", "rs-1", true)]),
    );
    f.observe(
        POD,
        &object("ns", "b", "pod-b", &[reference(RS, "rs", "rs-1", false)]),
    );

    let going = deleting(object("ns", "rs", "rs-1", &[]), &["foregroundDeletion"]);
    assert_eq!(
        f.observe(RS, &going),
        [attempt("pod-a"), attempt("pod-b"), attempt("rs-1")]
    );
    assert!(f.observe(RS, &going).is_empty());
    let owner = f.node("rs-1").unwrap();
    assert!(owner.being_deleted && owner.deleting_dependents);
    let blocking: Vec<_> = f
        .graph
        .blocking_dependents(&Uid::new("rs-1"))
        .iter()
        .map(|d| d.identity.name.to_string())
        .collect();
    assert_eq!(blocking, ["a"]);

    let pod = f.place(POD, "ns", "a", "pod-a");
    assert_eq!(f.remove(&pod, false), [attempt("rs-1")]);
    assert!(f.graph.blocking_dependents(&Uid::new("rs-1")).is_empty());
}

#[test]
fn a_detached_object_is_linked_and_judged_anew() {
    let mut f = Fixture::new();
    f.observe(RS, &object("ns", "rs", "rs-1", &[]));
    let owned = [reference(RS, "rs", "rs-1", true)];
    let going = deleting(object("ns", "p", "pod-1", &owned), &["orphan"]);
    f.observe(POD, &going);
    assert_eq!(f.dependents("rs-1"), ["pod-1"]);

    let mut effects = Vec::new();
    f.graph.detach(&Uid::new("pod-1"), &mut effects);
    assert_eq!(effects, [attempt("pod-1"), attempt("rs-1")]);
    assert!(f.dependents("rs-1").is_empty());
    assert_eq!(
        f.observe(POD, &going),
        [Effect::AttemptToOrphan(Uid::new("pod-1"))]
    );
    assert_eq!(f.dependents("rs-1"), ["pod-1"]);
}

#[test]
fn orphaning_starts_once() {
    let mut f = Fixture::new();
    f.observe(RS, &object("ns", "rs", "rs-1", &[]));
    let going = deleting(object("ns", "rs", "rs-1", &[]), &["orphan"]);
    assert_eq!(
        f.observe(RS, &going),
        [Effect::AttemptToOrphan(Uid::new("rs-1"))]
    );
    assert!(f.observe(RS, &going).is_empty());
    let owner = f.node("rs-1").unwrap();
    assert!(owner.being_deleted && !owner.deleting_dependents);

    // Plain deletion marks the node and asks for nothing.
    f.observe(POD, &object("ns", "p", "pod-1", &[]));
    assert!(
        f.observe(POD, &deleting(object("ns", "p", "pod-1", &[]), &["other"]))
            .is_empty()
    );
    assert!(f.node("pod-1").unwrap().being_deleted);
}

#[test]
fn changed_owner_references_move_the_dependent_and_unblock_owners() {
    let mut f = Fixture::new();
    f.observe(RS, &object("ns", "one", "rs-1", &[]));
    f.observe(RS, &object("ns", "two", "rs-2", &[]));
    let blocking = reference(RS, "one", "rs-1", true);
    f.observe(
        POD,
        &object("ns", "pod", "pod-1", std::slice::from_ref(&blocking)),
    );

    // No longer blocking: the owner may be free to go.
    let relaxed = reference(RS, "one", "rs-1", false);
    assert_eq!(
        f.observe(
            POD,
            &object("ns", "pod", "pod-1", std::slice::from_ref(&relaxed))
        ),
        [attempt("rs-1")]
    );
    // A non-blocking reference going asks for nothing; a new owner gains the dependent.
    let adopted = reference(RS, "two", "rs-2", true);
    assert!(
        f.observe(
            POD,
            &object("ns", "pod", "pod-1", std::slice::from_ref(&adopted))
        )
        .is_empty()
    );
    assert!(f.dependents("rs-1").is_empty());
    assert_eq!(f.dependents("rs-2"), ["pod"]);
    // A blocking reference going frees its owner; an unknown new owner is to be verified.
    let unknown = reference(RS, "three", "rs-3", true);
    assert_eq!(
        f.observe(POD, &object("ns", "pod", "pod-1", &[unknown])),
        [attempt("rs-2"), attempt("rs-3")]
    );
    assert!(f.node("rs-3").unwrap().is_virtual);
    assert_eq!(f.dependents("rs-3"), ["pod"]);
}

#[test]
fn a_dependent_in_another_namespace_than_its_observed_owner_is_reported() {
    let mut f = Fixture::new();
    f.observe(RS, &object("ns1", "rs", "rs-1", &[]));
    let stray = object("ns2", "pod", "pod-1", &[reference(RS, "rs", "rs-1", true)]);
    let dependent = f.place(POD, "ns2", "pod", "pod-1");
    assert_eq!(
        f.observe(POD, &stray),
        [
            Effect::InvalidNamespace {
                dependent,
                owner: Uid::new("rs-1")
            },
            attempt("pod-1")
        ]
    );
}

#[test]
fn a_virtual_owner_observed_elsewhere_exposes_the_dependents_that_disagree() {
    let mut f = Fixture::new();
    let reference = reference(RS, "rs", "rs-1", true);
    f.observe(
        POD,
        &object("ns2", "stray", "pod-2", std::slice::from_ref(&reference)),
    );
    f.observe(POD, &object("ns1", "good", "pod-1", &[reference]));
    assert_eq!(&*f.node("rs-1").unwrap().identity.namespace, "ns2");

    let dependent = f.place(POD, "ns2", "stray", "pod-2");
    assert_eq!(
        f.observe(RS, &object("ns1", "rs", "rs-1", &[])),
        [
            Effect::InvalidNamespace {
                dependent,
                owner: Uid::new("rs-1")
            },
            attempt("pod-2")
        ]
    );
    let owner = f.node("rs-1").unwrap();
    assert!(!owner.is_virtual);
    assert_eq!(&*owner.identity.namespace, "ns1");
}

#[test]
fn a_reference_with_other_coordinates_than_the_owner_is_checked_quietly() {
    let mut f = Fixture::new();
    f.observe(RS, &object("ns", "rs", "rs-1", &[]));
    let misnamed = object("ns", "a", "pod-a", &[reference(RS, "other", "rs-1", true)]);
    assert_eq!(f.observe(POD, &misnamed), [attempt("pod-a")]);
    let other_version = reference(("apps/v1beta2", "ReplicaSet"), "rs", "rs-1", true);
    assert_eq!(
        f.observe(POD, &object("ns", "b", "pod-b", &[other_version])),
        [attempt("pod-b")]
    );
}

#[test]
fn a_namespaced_dependent_of_a_virtual_cluster_scoped_owner_is_checked() {
    let mut f = Fixture::new();
    // A cluster-scoped object names the owner first, so the virtual node has no namespace.
    let reference = reference(RS, "rs", "rs-1", true);
    assert_eq!(
        f.observe(
            NODE,
            &object("", "node", "node-1", std::slice::from_ref(&reference))
        ),
        [attempt("rs-1")]
    );
    assert_eq!(
        f.observe(POD, &object("ns", "pod", "pod-1", &[reference])),
        [attempt("pod-1")]
    );
}

#[test]
fn a_virtual_owner_verified_absent_goes_when_all_dependents_agree() {
    let mut f = Fixture::new();
    f.observe(
        POD,
        &object("ns", "pod", "pod-1", &[reference(RS, "rs", "rs-1", true)]),
    );
    let place = f.place(RS, "ns", "rs", "rs-1");
    assert_eq!(
        f.remove(&place, true),
        [Effect::Absent(place.clone()), attempt("pod-1")]
    );
    assert!(f.node("rs-1").is_none());
}

#[test]
fn a_virtual_owner_absent_in_one_place_moves_to_where_other_dependents_expect_it() {
    let mut f = Fixture::new();
    let reference = reference(RS, "rs", "rs-1", true);
    f.observe(
        POD,
        &object("ns1", "a", "pod-a", std::slice::from_ref(&reference)),
    );
    f.observe(POD, &object("ns2", "b", "pod-b", &[reference]));

    let absent = f.place(RS, "ns1", "rs", "rs-1");
    assert_eq!(
        f.remove(&absent, true),
        [
            Effect::Absent(absent.clone()),
            attempt("pod-a"),
            attempt("rs-1")
        ]
    );
    let owner = f.node("rs-1").unwrap();
    assert!(owner.is_virtual);
    assert_eq!(&*owner.identity.namespace, "ns2");
    assert_eq!(f.dependents("rs-1"), ["a", "b"]);
}

#[test]
fn an_observed_owner_is_not_removed_for_being_absent_elsewhere() {
    let mut f = Fixture::new();
    f.observe(RS, &object("ns1", "rs", "rs-1", &[]));
    let reference = reference(RS, "rs", "rs-1", true);
    f.observe(
        POD,
        &object("ns1", "good", "pod-1", std::slice::from_ref(&reference)),
    );
    f.observe(POD, &object("ns2", "stray", "pod-2", &[reference]));

    let absent = f.place(RS, "ns2", "rs", "rs-1");
    assert_eq!(
        f.remove(&absent, true),
        [Effect::Absent(absent.clone()), attempt("pod-2")]
    );
    assert!(f.node("rs-1").is_some());
    // Absent where it was observed, it goes like any deleted object.
    let place = f.place(RS, "ns1", "rs", "rs-1");
    assert_eq!(f.remove(&place, true).len(), 3);
    assert!(f.node("rs-1").is_none());
}

#[test]
fn observed_objects_are_listed_by_kind() {
    let mut f = Fixture::new();
    f.observe(
        POD,
        &object("ns", "a", "pod-a", &[reference(RS, "rs", "rs-1", true)]),
    );
    f.observe(POD, &object("ns", "b", "pod-b", &[]));
    let pod = f.graph.kind(POD.0, POD.1);
    let rs = f.graph.kind(RS.0, RS.1);
    let mut pods = f.graph.observed_of(&pod);
    pods.sort();
    assert_eq!(pods, [Uid::new("pod-a"), Uid::new("pod-b")]);
    assert!(
        f.graph.observed_of(&rs).is_empty(),
        "virtual nodes are not observed"
    );
}

#[test]
fn kinds_and_namespaces_no_longer_in_use_are_swept() {
    let mut f = Fixture::new();
    f.observe(POD, &object("keep", "kept", "kept", &[]));
    for round in 0..=SWEEP_FLOOR {
        let namespace = format!("ns-{round}");
        let uid = format!("pod-{round}");
        let owner = reference(
            ("example.com/v1", &format!("Kind{round}")),
            "o",
            &uid,
            false,
        );
        // The owner reference names the object itself, so no virtual node stays behind.
        f.observe(POD, &object(&namespace, "pod", &uid, &[owner]));
        let place = f.place(POD, &namespace, "pod", &uid);
        f.remove(&place, false);
    }
    assert_eq!(f.graph.nodes.len(), 1);
    // What is in use, and at most what the removal that swept and the one after it held.
    assert!(f.graph.namespaces.len() <= 3);
    assert!(f.graph.kinds.len() <= 3);
}
