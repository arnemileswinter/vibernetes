//! Who owns the claims of a set's pods, as the set's retention policy has it: the set when
//! claims go with the set, the pod when they go with a pod scaled away.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::Pod;
use serde_json::{Value, json};
use v8s_api::client::Object;
use v8s_api::meta::{ObjectMeta, OwnerReference};

use super::set::{Set, ordinal, pod_name};
use crate::framework::Error;

const SET_API_VERSION: &str = "apps/v1";
const SET_KIND: &str = "StatefulSet";
const POD_API_VERSION: &str = "v1";
const POD_KIND: &str = "Pod";
const DELETE: &str = "Delete";

/// The claims of a namespace by name.
pub(super) type Claims = BTreeMap<String, Object>;

/// A pod as the owner of its claims. One that does not exist yet has an empty UID.
#[derive(Debug, Clone, Copy)]
pub(super) struct ClaimPod<'a> {
    pub name: &'a str,
    pub uid: &'a str,
    pub ordinal: i32,
}

impl<'a> ClaimPod<'a> {
    pub(super) fn of(pod: &'a Pod) -> Self {
        Self {
            name: pod_name(pod),
            uid: pod.metadata.uid.as_deref().unwrap_or_default(),
            ordinal: ordinal(pod),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Policy {
    delete_when_scaled: bool,
    delete_when_deleted: bool,
}

fn policy(set: &Set) -> Policy {
    let policy = set.spec.persistent_volume_claim_retention_policy.as_ref();
    Policy {
        delete_when_scaled: policy.is_some_and(|p| p.when_scaled == DELETE),
        delete_when_deleted: policy.is_some_and(|p| p.when_deleted == DELETE),
    }
}

fn refers_to_set(reference: &OwnerReference, set: &Set) -> bool {
    &*reference.api_version == SET_API_VERSION
        && &*reference.kind == SET_KIND
        && &*reference.name == set.name()
}

fn refers_to_pod(reference: &OwnerReference, pod: ClaimPod<'_>) -> bool {
    &*reference.api_version == POD_API_VERSION
        && &*reference.kind == POD_KIND
        && &*reference.name == pod.name
}

/// A reference by name to an earlier object of that name.
fn has_stale_set_ref(claim: &ObjectMeta, set: &Set) -> bool {
    claim
        .owner_references
        .iter()
        .find(|reference| refers_to_set(reference, set))
        .is_some_and(|reference| reference.uid != set.meta.uid)
}

fn has_stale_pod_ref(claim: &ObjectMeta, pod: ClaimPod<'_>) -> bool {
    claim
        .owner_references
        .iter()
        .find(|reference| refers_to_pod(reference, pod))
        .is_some_and(|reference| &*reference.uid != pod.uid)
}

fn has_owner(claim: &ObjectMeta, uid: &str) -> bool {
    claim
        .owner_references
        .iter()
        .any(|reference| &*reference.uid == uid)
}

/// Whether the claim is controlled by something other than this set and this pod, which
/// then decides what becomes of it.
pub(super) fn has_unexpected_controller(claim: &ObjectMeta, set: &Set, pod: ClaimPod<'_>) -> bool {
    let policy = policy(set);
    if !policy.delete_when_scaled && !policy.delete_when_deleted {
        return false;
    }
    claim.owner_references.iter().any(|reference| {
        if refers_to_set(reference, set) {
            reference.uid != set.meta.uid
        } else if refers_to_pod(reference, pod) {
            &*reference.uid != pod.uid
        } else {
            reference.controller
        }
    })
}

fn has_non_controller_owner(claim: &ObjectMeta, set: &Set, pod: ClaimPod<'_>) -> bool {
    claim.owner_references.iter().any(|reference| {
        (reference.uid == set.meta.uid || &*reference.uid == pod.uid) && !reference.controller
    })
}

/// Whether the claim's owners are what the retention policy asks for. A claim with stale
/// references or under another controller is left alone and counts as up to date.
pub(super) fn is_claim_owner_up_to_date(claim: &ObjectMeta, set: &Set, pod: ClaimPod<'_>) -> bool {
    if has_stale_set_ref(claim, set) || has_stale_pod_ref(claim, pod) {
        return true;
    }
    let owned_by_set = has_owner(claim, &set.meta.uid);
    let owned_by_pod = has_owner(claim, pod.uid);
    if has_unexpected_controller(claim, set, pod) {
        return !(owned_by_set || owned_by_pod);
    }
    if has_non_controller_owner(claim, set, pod) {
        return false;
    }
    let scaled_down = !set.in_ordinal_range(pod.ordinal);
    let policy = policy(set);
    match (policy.delete_when_scaled, policy.delete_when_deleted) {
        (false, false) => !owned_by_set && !owned_by_pod,
        (false, true) => owned_by_set && !owned_by_pod,
        (true, false) => !owned_by_set && scaled_down == owned_by_pod,
        (true, true) => scaled_down != owned_by_set && scaled_down == owned_by_pod,
    }
}

fn controller_ref(api_version: &str, kind: &str, name: &str, uid: &str) -> Value {
    json!({
        "apiVersion": api_version,
        "kind": kind,
        "name": name,
        "uid": uid,
        "controller": true,
        "blockOwnerDeletion": true,
    })
}

fn add_controller_ref(references: &mut Vec<Value>, reference: Value) {
    if !references
        .iter()
        .any(|present| present["uid"] == reference["uid"])
    {
        references.push(reference);
    }
}

/// The owner references the retention policy asks for on a claim: those to the set and the
/// pod are dropped and written anew, others stay.
pub(super) fn updated_owner_refs(
    claim: &Object,
    set: &Set,
    pod: ClaimPod<'_>,
) -> Result<Vec<Value>, Error> {
    let mut value: Value = claim.decode()?;
    let mut references = match value.pointer_mut("/metadata/ownerReferences") {
        Some(Value::Array(references)) => std::mem::take(references),
        _ => Vec::new(),
    };
    references.retain(|reference| {
        let names = |api_version: &str, kind: &str, name: &str| {
            reference["apiVersion"] == api_version
                && reference["kind"] == kind
                && reference["name"] == name
        };
        !names(SET_API_VERSION, SET_KIND, set.name()) && !names(POD_API_VERSION, POD_KIND, pod.name)
    });
    if has_unexpected_controller(&claim.meta, set, pod) {
        return Ok(references);
    }
    let scaled_down = !set.in_ordinal_range(pod.ordinal);
    let policy = policy(set);
    let set_ref = || controller_ref(SET_API_VERSION, SET_KIND, set.name(), &set.meta.uid);
    let pod_ref = || controller_ref(POD_API_VERSION, POD_KIND, pod.name, pod.uid);
    match (policy.delete_when_scaled, policy.delete_when_deleted) {
        (false, false) => {}
        (false, true) => add_controller_ref(&mut references, set_ref()),
        (true, false) if scaled_down => add_controller_ref(&mut references, pod_ref()),
        (true, false) => {}
        (true, true) if scaled_down => add_controller_ref(&mut references, pod_ref()),
        (true, true) => add_controller_ref(&mut references, set_ref()),
    }
    Ok(references)
}

/// Whether every claim of the pod that exists has the owners the retention policy asks for.
pub(super) fn claims_match_retention_policy(set: &Set, claims: &Claims, pod: ClaimPod<'_>) -> bool {
    set.claim_template_names().all(|template| {
        claims
            .get(&set.claim_name(template, pod.ordinal))
            .is_none_or(|claim| is_claim_owner_up_to_date(&claim.meta, set, pod))
    })
}

/// Whether a claim of the pod still belongs to an earlier pod of the same name and waits to
/// be collected with it. The new pod must not take such a claim.
pub(super) fn pod_claim_is_stale(set: &Set, claims: &Claims, pod: ClaimPod<'_>) -> bool {
    if !policy(set).delete_when_scaled {
        return false;
    }
    set.claim_template_names().any(|template| {
        claims
            .get(&set.claim_name(template, pod.ordinal))
            .is_some_and(|claim| has_stale_pod_ref(&claim.meta, pod))
    })
}
