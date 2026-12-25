//! What the scheduler knows of the cluster's ResourceClaims, ResourceSlices,
//! DeviceClasses and DeviceTaintRules. Cheap to clone: a scheduling attempt works on
//! its own copy.

use std::collections::BTreeMap;
use std::sync::Arc;

use v8s_api::client::Object;
use v8s_api::meta::ObjectMeta;
use v8s_api::time::Time;
use v8s_api::value::Value;

use super::slice::Slice;
use super::{AllocatedState, ClaimSpec, Class, Selectors, api};
use crate::model::ModelError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    Claim,
    Slice,
    Class,
    TaintRule,
}

#[derive(Debug, Clone)]
pub struct Claim {
    /// Made by a scheduler for a pod's extended resources.
    pub extended: bool,
    pub meta: Arc<ObjectMeta>,
    pub spec: ClaimSpec,
    pub status: api::ResourceClaimStatus,
}

/// The name of the resource that stands for one device of the class called as what
/// follows the prefix.
pub const DEVICE_CLASS_RESOURCE_PREFIX: &str = "deviceclass.resource.kubernetes.io/";

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct Annotations {
    #[serde(rename = "resource.kubernetes.io/extended-resource-claim")]
    extended: Option<String>,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct AnnotatedMeta {
    annotations: Annotations,
}

#[derive(serde::Deserialize, Default)]
#[serde(default)]
struct Annotated {
    metadata: AnnotatedMeta,
}

/// Why the devices of a claim will not become usable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("device binding failed: claim={claim}, reason={reason}, message={message:?}")]
pub struct BindingFailed {
    claim: Box<str>,
    reason: String,
    message: String,
}

impl Claim {
    /// # Errors
    /// When the bytes are not a ResourceClaim.
    pub fn decode(object: &Object) -> Result<Self, ModelError> {
        let claim: api::ResourceClaim = object.decode()?;
        let annotated: Annotated = object.decode()?;
        let meta = Arc::clone(&object.meta);
        Ok(Self {
            extended: annotated.metadata.annotations.extended.as_deref() == Some("true"),
            spec: ClaimSpec {
                name: if meta.namespace.is_empty() {
                    meta.name.clone()
                } else {
                    format!("{}/{}", meta.namespace, meta.name).into()
                },
                spec: claim.spec.devices,
            },
            status: claim.status,
            meta,
        })
    }

    #[must_use]
    pub fn key(&self) -> (Box<str>, Box<str>) {
        (self.meta.namespace.clone(), self.meta.name.clone())
    }

    #[must_use]
    pub fn is_reserved_for(&self, pod_uid: &str) -> bool {
        self.status.reserved_for.iter().any(|r| r.uid == pod_uid)
    }

    #[must_use]
    pub fn is_reserved_for_others(&self, pod_uid: &str) -> bool {
        self.status.reserved_for.iter().any(|r| r.uid != pod_uid)
    }

    /// Whether every device that waits for binding conditions has them.
    ///
    /// # Errors
    /// When a device reports a condition that says it never will.
    pub fn ready_for_binding(&self) -> Result<bool, BindingFailed> {
        let Some(allocation) = &self.status.allocation else {
            return Ok(false);
        };
        for result in &allocation.devices.results {
            if result.binding_conditions.is_empty() {
                continue;
            }
            let Some(status) = self.status.devices.iter().find(|status| {
                status.driver == result.driver
                    && status.pool == result.pool
                    && status.device == result.device
                    && status.share_id == result.share_id
            }) else {
                return Ok(false);
            };
            let condition = |kind: &String| {
                status
                    .conditions
                    .iter()
                    .find(|c| c.kind == *kind)
                    .filter(|c| c.status == "True")
            };
            if let Some(failed) = result.binding_failure_conditions.iter().find_map(condition) {
                return Err(BindingFailed {
                    claim: self.meta.name.clone(),
                    reason: failed.reason.clone(),
                    message: failed.message.clone(),
                });
            }
            if !result
                .binding_conditions
                .iter()
                .all(|c| condition(c).is_some())
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the devices have had longer than `timeout` seconds for their binding
    /// conditions.
    #[must_use]
    pub fn binding_timed_out(&self, now: i64, timeout: i64) -> bool {
        let Some(allocation) = &self.status.allocation else {
            return false;
        };
        let Some(since) = allocation.allocation_timestamp else {
            return false;
        };
        has_binding_conditions(allocation) && since.unix().saturating_add(timeout) < now
    }
}

#[must_use]
pub fn has_binding_conditions(allocation: &api::AllocationResult) -> bool {
    let results = &allocation.devices.results;
    results.iter().any(|r| !r.binding_conditions.is_empty())
}

/// The pools that an object which cannot be read is about; `None` stands for all.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Withheld {
    driver: Option<Box<str>>,
    pool: Option<Box<str>>,
}

impl Withheld {
    fn new(named: &Value) -> Self {
        let text = |field: &str| named.get(field).and_then(Value::as_str).map(Box::from);
        Self {
            driver: text("driver"),
            pool: text("pool"),
        }
    }

    /// What the claim or rule holds by its JSON alone.
    fn by(resource: Resource, object: &Object) -> Vec<Self> {
        let Ok(object) = object.decode::<Value>() else {
            return vec![Self::new(&Value::Null)];
        };
        match resource {
            Resource::Claim => object
                .pointer("/status/allocation/devices/results")
                .and_then(Value::as_array)
                .map(|results| results.iter().map(Self::new).collect())
                .unwrap_or_default(),
            Resource::TaintRule => object
                .pointer("/spec/deviceSelector")
                .filter(|selector| !selector.is_null())
                .map(|selector| vec![Self::new(selector)])
                .unwrap_or_default(),
            Resource::Slice | Resource::Class => Vec::new(),
        }
    }

    fn covers(&self, slice: &Slice) -> bool {
        self.driver.as_deref().is_none_or(|d| d == &*slice.driver)
            && self.pool.as_deref().is_none_or(|p| p == &*slice.pool)
    }
}

type Named<T> = Arc<BTreeMap<Box<str>, Arc<T>>>;
type ClaimsByKey = BTreeMap<(Box<str>, Box<str>), Arc<Claim>>;

#[derive(Debug, Clone, Default)]
pub struct Resources {
    /// Whether everything in the cluster has been seen; until then nothing is decided
    /// for pods with claims.
    pub synced: bool,
    /// Seconds since the epoch, for the devices that wait for binding conditions.
    pub now: i64,
    /// Seeds the share IDs of allocations.
    pub seed: u64,
    claims: Arc<ClaimsByKey>,
    slices: Named<Slice>,
    classes: Named<Class>,
    taint_rules: Named<api::DeviceTaintRuleSpec>,
    /// By claim UID: allocations decided here that the claim does not show yet. One per
    /// claim of a pod between its placement and its binding.
    pending: Named<api::AllocationResult>,
    /// By the UID of an object that cannot be read: the pools nothing is allocated from.
    withheld: Arc<BTreeMap<Box<str>, Vec<Withheld>>>,
    selectors: Arc<Selectors>,
}

fn newer(known: &ObjectMeta, new: &ObjectMeta) -> bool {
    let version = |meta: &ObjectMeta| meta.resource_version.parse::<u64>().ok();
    known.uid == new.uid
        && matches!((version(known), version(new)), (Some(known), Some(new)) if known > new)
}

impl Resources {
    /// Takes in an object as the API has it now. A claim older than the one known,
    /// which a write of the scheduler's own may have returned, is left out.
    ///
    /// # Errors
    /// When the object cannot be read; what was known of it is forgotten.
    pub fn set(&mut self, resource: Resource, object: &Object) -> Result<(), ModelError> {
        let name = object.meta.name.clone();
        match resource {
            Resource::Claim => {
                let key = (object.meta.namespace.clone(), name);
                let claims = Arc::make_mut(&mut self.claims);
                if claims
                    .get(&key)
                    .is_some_and(|known| newer(&known.meta, &object.meta))
                {
                    return Ok(());
                }
                match Claim::decode(object) {
                    Ok(claim) => {
                        if claim.status.allocation.is_some()
                            && self.pending.contains_key(&object.meta.uid)
                        {
                            Arc::make_mut(&mut self.pending).remove(&object.meta.uid);
                        }
                        claims.insert(key, Arc::new(claim));
                    }
                    Err(error) => {
                        claims.remove(&key);
                        return Err(error);
                    }
                }
            }
            Resource::Slice => match Slice::decode(object) {
                Ok(slice) => {
                    Arc::make_mut(&mut self.slices).insert(name, Arc::new(slice));
                }
                Err(error) => {
                    Arc::make_mut(&mut self.slices).remove(&name);
                    return Err(error);
                }
            },
            Resource::Class => match object.decode::<api::DeviceClass>() {
                Ok(class) => {
                    let mut class = Class::new(&name, class.spec);
                    class.created = object.meta.creation_timestamp;
                    Arc::make_mut(&mut self.classes).insert(name, Arc::new(class));
                }
                Err(error) => {
                    Arc::make_mut(&mut self.classes).remove(&name);
                    return Err(error.into());
                }
            },
            Resource::TaintRule => match object.decode::<api::DeviceTaintRule>() {
                Ok(rule) => {
                    Arc::make_mut(&mut self.taint_rules).insert(name, Arc::new(rule.spec));
                }
                Err(error) => {
                    Arc::make_mut(&mut self.taint_rules).remove(&name);
                    return Err(error.into());
                }
            },
        }
        Ok(())
    }

    pub fn remove(&mut self, resource: Resource, meta: &ObjectMeta) {
        self.drop_known(resource, meta);
        if resource == Resource::Claim {
            self.forget(&meta.uid);
        }
    }

    /// Leaves out an object that cannot be read. Nothing is allocated from the pools it
    /// is about until [`Resources::release`]. Returns whether it kept others from being
    /// used before.
    pub fn withhold(&mut self, resource: Resource, object: &Object) -> bool {
        self.drop_known(resource, &object.meta);
        let uid = &object.meta.uid;
        let withheld = Withheld::by(resource, object);
        if self.withheld.get(uid) == Some(&withheld) {
            return false;
        }
        let had_others = self.release(uid);
        if !withheld.is_empty() {
            Arc::make_mut(&mut self.withheld).insert(uid.clone(), withheld);
        }
        had_others
    }

    /// Returns whether the object kept pools from being used.
    pub fn release(&mut self, uid: &str) -> bool {
        self.withheld.contains_key(uid) && Arc::make_mut(&mut self.withheld).remove(uid).is_some()
    }

    fn drop_known(&mut self, resource: Resource, meta: &ObjectMeta) {
        match resource {
            Resource::Claim => {
                Arc::make_mut(&mut self.claims)
                    .remove(&(meta.namespace.clone(), meta.name.clone()));
            }
            Resource::Slice => {
                Arc::make_mut(&mut self.slices).remove(&meta.name);
            }
            Resource::Class => {
                Arc::make_mut(&mut self.classes).remove(&meta.name);
            }
            Resource::TaintRule => {
                Arc::make_mut(&mut self.taint_rules).remove(&meta.name);
            }
        }
    }

    /// Counts the allocation as made until the claim shows it or it is forgotten.
    pub fn assume(&mut self, claim_uid: &str, allocation: api::AllocationResult) {
        Arc::make_mut(&mut self.pending).insert(claim_uid.into(), Arc::new(allocation));
    }

    pub fn forget(&mut self, claim_uid: &str) {
        if self.pending.contains_key(claim_uid) {
            Arc::make_mut(&mut self.pending).remove(claim_uid);
        }
    }

    #[must_use]
    pub fn claim(&self, namespace: &str, name: &str) -> Option<&Arc<Claim>> {
        self.claims.get(&(namespace.into(), name.into()))
    }

    /// The claim made for the extended resources of the pod with this UID.
    #[must_use]
    pub fn extended_claim(&self, namespace: &str, pod_uid: &str) -> Option<&Arc<Claim>> {
        let from = (Box::from(namespace), Box::from(""));
        let claims = self.claims.range(from..).map(|(_, claim)| claim);
        claims
            .take_while(|claim| &*claim.meta.namespace == namespace)
            .find(|claim| {
                let owner = claim.meta.controller();
                claim.extended && owner.is_some_and(|owner| &*owner.uid == pod_uid)
            })
    }

    /// The class whose devices stand in for the extended resource: the one named by
    /// the resource's name, or of those that name the resource the newest, by name
    /// among equals.
    #[must_use]
    pub fn device_class(&self, resource: &str) -> Option<&Arc<Class>> {
        if let Some(class) = resource.strip_prefix(DEVICE_CLASS_RESOURCE_PREFIX) {
            return self.classes.get(class);
        }
        self.classes
            .values()
            .filter(|class| class.extended_resource_name.as_deref() == Some(resource))
            .min_by(|a, b| {
                let created = |class: &Class| class.created.map_or(0, Time::unix);
                let newest_first = created(b).cmp(&created(a));
                newest_first.then_with(|| a.name.cmp(&b.name))
            })
    }

    #[must_use]
    pub fn is_pending(&self, claim_uid: &str) -> bool {
        self.pending.contains_key(claim_uid)
    }

    #[must_use]
    pub fn classes(&self) -> &Named<Class> {
        &self.classes
    }

    #[must_use]
    pub fn selectors(&self) -> &Arc<Selectors> {
        &self.selectors
    }

    /// The devices that allocations hold, those not yet written included.
    #[must_use]
    pub fn allocated(&self) -> AllocatedState {
        let mut state = AllocatedState::default();
        for claim in self.claims.values() {
            if let Some(allocation) = &claim.status.allocation {
                state.add(allocation);
            }
        }
        // A claim that shows its allocation has no pending one.
        for allocation in self.pending.values() {
            state.add(allocation);
        }
        state
    }

    /// The slices with devices that take resources of their node.
    #[must_use]
    pub fn slices_taking_node_resources(&self) -> Vec<Arc<Slice>> {
        let takes = |slice: &&Arc<Slice>| {
            let mut devices = slice.devices.iter();
            devices.any(|device| !device.extra().node_allocatable.is_empty())
        };
        self.slices.values().filter(takes).cloned().collect()
    }

    /// The slices, with the taints that DeviceTaintRules put on their devices, and marked
    /// where their pool is withheld.
    #[must_use]
    pub fn slices(&self) -> Vec<Arc<Slice>> {
        self.slices
            .values()
            .map(|slice| {
                let applies = |rule: &&Arc<api::DeviceTaintRuleSpec>| {
                    rule.device_selector.as_ref().is_some_and(|selector| {
                        selector
                            .driver
                            .as_deref()
                            .is_none_or(|d| d == &*slice.driver)
                            && selector.pool.as_deref().is_none_or(|p| p == &*slice.pool)
                    })
                };
                let rules: Vec<_> = self.taint_rules.values().filter(applies).collect();
                let mut withheld = self.withheld.values().flatten();
                let withheld = withheld.any(|withheld| withheld.covers(slice));
                if rules.is_empty() && !withheld {
                    return Arc::clone(slice);
                }
                let mut tainted = Slice::clone(slice);
                tainted.withheld = withheld;
                let mut changed = withheld;
                for device in &mut tainted.devices {
                    let name = &*device.name;
                    let taints: Vec<_> = rules
                        .iter()
                        .filter(|rule| {
                            let selector = rule.device_selector.as_ref();
                            selector
                                .and_then(|s| s.device.as_deref())
                                .is_none_or(|d| d == name)
                        })
                        .map(|rule| rule.taint.clone())
                        .collect();
                    if !taints.is_empty() {
                        device.add_taints(taints.into_iter());
                        changed = true;
                    }
                }
                if changed {
                    Arc::new(tainted)
                } else {
                    Arc::clone(slice)
                }
            })
            .collect()
    }
}
