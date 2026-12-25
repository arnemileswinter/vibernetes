//! Device taint eviction: deletes pods that use a device with a `NoExecute` taint their claim
//! does not tolerate, once the tolerated time is over, and reports in the status of each
//! DeviceTaintRule how far its evictions are.
//!
//! A taint comes from the device in its ResourceSlice or from a DeviceTaintRule that selects
//! the device.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Object, Preconditions, WriteOptions};
use v8s_api::ident::ResourceRef;

use crate::framework::resource::{DEVICE_TAINT_RULES, PODS, RESOURCE_CLAIMS, RESOURCE_SLICES};
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler,
};
use crate::resourceclaim::{ClaimName, Pod, Recent, lock, not_for_pod};
use crate::tainteviction::set_disruption_target;

/// The shortest time between two status updates of a DeviceTaintRule.
const RULE_STATUS_PERIOD: Duration = Duration::from_secs(10);
const EVICTION_IN_PROGRESS: &str = "EvictionInProgress";
const NO_EXECUTE: &str = "NoExecute";
/// How many evicted pods are remembered so that none is evicted twice.
const EVICTED_PODS: usize = 500;

#[derive(Deserialize, Clone, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
struct Taint {
    #[serde(default)]
    key: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    effect: String,
    #[serde(default)]
    time_added: Option<Time>,
}

#[derive(Deserialize, Default)]
struct Slice {
    #[serde(default)]
    spec: SliceSpec,
}

#[derive(Deserialize, Default)]
struct SliceSpec {
    #[serde(default)]
    driver: String,
    #[serde(default)]
    pool: SlicePool,
    #[serde(default)]
    devices: Option<Vec<Device>>,
}

#[derive(Deserialize, Default)]
struct SlicePool {
    #[serde(default)]
    name: String,
    #[serde(default)]
    generation: i64,
}

#[derive(Deserialize)]
struct Device {
    #[serde(default)]
    name: String,
    #[serde(default)]
    taints: Option<Vec<Taint>>,
}

#[derive(Deserialize, Default)]
struct Claim {
    #[serde(default)]
    status: ClaimStatus,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ClaimStatus {
    #[serde(default)]
    allocation: Option<Allocation>,
    #[serde(default)]
    reserved_for: Option<Vec<crate::resourceclaim::Consumer>>,
}

#[derive(Deserialize, Default)]
struct Allocation {
    #[serde(default)]
    devices: AllocatedDevices,
}

#[derive(Deserialize, Default)]
struct AllocatedDevices {
    #[serde(default)]
    results: Option<Vec<Allocated>>,
}

#[derive(Deserialize)]
struct Allocated {
    #[serde(default)]
    driver: String,
    #[serde(default)]
    pool: String,
    #[serde(default)]
    device: String,
    #[serde(default)]
    tolerations: Option<Vec<Toleration>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Toleration {
    #[serde(default)]
    key: String,
    #[serde(default)]
    operator: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    effect: String,
    #[serde(default)]
    toleration_seconds: Option<i64>,
}

impl Toleration {
    fn tolerates(&self, taint: &Taint) -> bool {
        if !self.effect.is_empty() && self.effect != taint.effect {
            return false;
        }
        if !self.key.is_empty() && self.key != taint.key {
            return false;
        }
        match &*self.operator {
            "" | "Equal" => self.value == taint.value,
            "Exists" => true,
            _ => false,
        }
    }
}

impl Claim {
    fn results(&self) -> &[Allocated] {
        let allocation = self.status.allocation.as_ref();
        allocation
            .and_then(|allocation| allocation.devices.results.as_deref())
            .unwrap_or_default()
    }

    fn pools(&self) -> BTreeSet<PoolId> {
        self.results()
            .iter()
            .map(|result| (result.driver.as_str().into(), result.pool.as_str().into()))
            .collect()
    }
}

#[derive(Deserialize, Default)]
struct RuleSpecView {
    #[serde(default)]
    spec: RuleSpec,
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
struct RuleSpec {
    #[serde(default)]
    device_selector: Option<DeviceSelector>,
    #[serde(default)]
    taint: Taint,
}

#[derive(Deserialize, PartialEq)]
struct DeviceSelector {
    #[serde(default)]
    driver: Option<String>,
    #[serde(default)]
    pool: Option<String>,
    #[serde(default)]
    device: Option<String>,
}

/// A DeviceTaintRule as far as eviction is concerned.
struct Rule {
    name: Box<str>,
    uid: Box<str>,
    spec: RuleSpec,
}

impl Rule {
    fn of(object: &Object) -> Option<Self> {
        let mut spec = object.decode::<RuleSpecView>().ok()?.spec;
        if spec.taint.time_added.is_none() {
            spec.taint.time_added = created(object);
        }
        Some(Self {
            name: object.meta.name.clone(),
            uid: object.meta.uid.clone(),
            spec,
        })
    }

    fn matches(&self, driver: &str, pool: &str, device: &str) -> bool {
        let Some(selector) = &self.spec.device_selector else {
            return false;
        };
        let same = |wanted: &Option<String>, actual: &str| {
            wanted.as_deref().is_none_or(|wanted| wanted == actual)
        };
        same(&selector.driver, driver)
            && same(&selector.pool, pool)
            && same(&selector.device, device)
    }
}

fn created(object: &Object) -> Option<Time> {
    let at = object.meta.creation_timestamp?;
    Timestamp::from_second(at.unix()).ok().map(Time)
}

type PoolId = (Box<str>, Box<str>);

/// One slice of a pool: its generation and its devices with `NoExecute` taints.
struct SliceTaints {
    generation: i64,
    devices: BTreeMap<Box<str>, Vec<Taint>>,
}

#[derive(Default)]
struct Pool {
    slices: BTreeMap<Box<str>, SliceTaints>,
}

impl Pool {
    /// The evicting taints of a device; slices of an older generation do not count.
    fn taints(&self, device: &str) -> &[Taint] {
        let newest = self.slices.values().map(|slice| slice.generation).max();
        self.slices
            .values()
            .filter(|slice| Some(slice.generation) == newest)
            .find_map(|slice| slice.devices.get(device))
            .map(Vec::as_slice)
            .unwrap_or_default()
    }
}

fn slice_entry(object: &Object) -> Option<(PoolId, SliceTaints)> {
    let spec = object.decode::<Slice>().ok()?.spec;
    let fallback = created(object);
    let devices = spec
        .devices
        .unwrap_or_default()
        .into_iter()
        .filter_map(|device| {
            let mut taints = device.taints.unwrap_or_default();
            taints.retain(|taint| taint.effect == NO_EXECUTE);
            for taint in &mut taints {
                if taint.time_added.is_none() {
                    taint.time_added.clone_from(&fallback);
                }
            }
            (!taints.is_empty()).then(|| (device.name.into(), taints))
        })
        .collect();
    let id = (spec.driver.into(), spec.pool.name.into());
    Some((
        id,
        SliceTaints {
            generation: spec.pool.generation,
            devices,
        },
    ))
}

/// What causes an eviction. Rules sort before devices.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Reason {
    Rule {
        name: Box<str>,
        uid: Box<str>,
    },
    Device {
        driver: Box<str>,
        pool: Box<str>,
        device: Box<str>,
        index: usize,
    },
}

struct Eviction {
    when: Timestamp,
    reasons: BTreeSet<Reason>,
}

impl Eviction {
    fn merge(&mut self, when: Timestamp, reason: Reason) {
        self.when = self.when.min(when);
        self.reasons.insert(reason);
    }
}

/// When the consumers of an allocated claim are to be evicted and why, if at all.
fn claim_eviction(
    claim: &Claim,
    pools: &BTreeMap<PoolId, Pool>,
    rules: &[Rule],
) -> Option<Eviction> {
    let mut eviction: Option<Eviction> = None;
    for result in claim.results() {
        let id: PoolId = (result.driver.as_str().into(), result.pool.as_str().into());
        let published = pools.get(&id).map(|pool| pool.taints(&result.device));
        let published = published
            .unwrap_or_default()
            .iter()
            .enumerate()
            .map(|(index, taint)| {
                let reason = Reason::Device {
                    driver: id.0.clone(),
                    pool: id.1.clone(),
                    device: result.device.as_str().into(),
                    index,
                };
                (taint, reason)
            });
        let ruled = rules
            .iter()
            .filter(|rule| {
                rule.spec.taint.effect == NO_EXECUTE
                    && rule.matches(&result.driver, &result.pool, &result.device)
            })
            .map(|rule| {
                let reason = Reason::Rule {
                    name: rule.name.clone(),
                    uid: rule.uid.clone(),
                };
                (&rule.spec.taint, reason)
            });
        'taints: for (taint, reason) in published.chain(ruled) {
            let mut tolerated: Option<i64> = None;
            for toleration in result.tolerations.as_deref().unwrap_or_default() {
                if (toleration.effect.is_empty() || toleration.effect == NO_EXECUTE)
                    && toleration.tolerates(taint)
                {
                    let Some(seconds) = toleration.toleration_seconds else {
                        continue 'taints;
                    };
                    let seconds = seconds.max(0);
                    tolerated = Some(tolerated.map_or(seconds, |least| least.min(seconds)));
                }
            }
            let added = taint
                .time_added
                .as_ref()
                .map_or(Timestamp::UNIX_EPOCH, |at| at.0);
            let when = added
                .checked_add(SignedDuration::from_secs(tolerated.unwrap_or(0)))
                .unwrap_or(Timestamp::MAX);
            match &mut eviction {
                Some(eviction) => eviction.merge(when, reason),
                None => {
                    eviction = Some(Eviction {
                        when,
                        reasons: BTreeSet::from([reason]),
                    });
                }
            }
        }
    }
    eviction
}

#[derive(Default)]
struct State {
    pools: BTreeMap<PoolId, Pool>,
    /// The allocated claims that hold a device of a pool.
    claims_by_pool: BTreeMap<PoolId, BTreeSet<ObjectKey>>,
    /// Pods waiting for their eviction.
    pending: HashSet<ObjectKey>,
    /// Pods evicted per rule UID since the controller started.
    evicted_by_rule: HashMap<Box<str>, u64>,
}

/// The work loop over pods. [`Self::rules`] is the second loop, over DeviceTaintRules.
pub struct DeviceTaintEvictionController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    recorder: EventRecorder,
    pods: Arc<Informer>,
    claims: Arc<Informer>,
    slices: Arc<Informer>,
    rules: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    rule_queue: WorkQueue<ObjectKey>,
    state: Mutex<State>,
    evicted: Mutex<Recent<Box<str>>>,
}

pub struct RuleLoop(Arc<DeviceTaintEvictionController>);

fn old_and_new(change: &Change<ObjectKey>) -> (Option<&Object>, Option<&Object>) {
    match change {
        Change::Added { new, .. } => (None, Some(new)),
        Change::Updated { old, new, .. } => (Some(old), Some(new)),
        Change::Deleted { old, .. } => (Some(old), None),
    }
}

impl DeviceTaintEvictionController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("device-taint-eviction-controller"),
            clock: ctx.clock.clone(),
            recorder: ctx.recorder("device-taint-eviction-controller"),
            pods: ctx.informers.informer(&PODS),
            claims: ctx.informers.informer(&RESOURCE_CLAIMS),
            slices: ctx.informers.informer(&RESOURCE_SLICES),
            rules: ctx.informers.informer(&DEVICE_TAINT_RULES),
            queue: WorkQueue::default(),
            rule_queue: WorkQueue::default(),
            state: Mutex::default(),
            evicted: Mutex::new(Recent::new(EVICTED_PODS)),
        });
        let handler = |handle: fn(&Self, &Change<ObjectKey>)| {
            let weak: Weak<Self> = Arc::downgrade(&controller);
            move |change: &Change<ObjectKey>| {
                if let Some(controller) = weak.upgrade() {
                    handle(&controller, change);
                }
            }
        };
        controller.slices.on_change(handler(Self::slice_changed));
        controller.rules.on_change(handler(Self::rule_changed));
        controller.claims.on_change(handler(Self::claim_changed));
        controller.pods.on_change(handler(Self::pod_changed));
        controller
    }

    /// The second work loop of the controller.
    #[must_use]
    pub fn rules(self: &Arc<Self>) -> Arc<RuleLoop> {
        Arc::new(RuleLoop(self.clone()))
    }

    fn pod_changed(&self, change: &Change<ObjectKey>) {
        let relevant = match old_and_new(change).1 {
            Some(pod) => pod
                .decode::<Pod>()
                .is_ok_and(|pod| pod.uses_claims() && !pod.node_name().is_empty()),
            None => lock(&self.state).pending.contains(change.key()),
        };
        if relevant {
            self.queue.add(change.key().clone());
        }
    }

    fn enqueue_consumers(&self, claim: &Object) {
        let Ok(decoded) = claim.decode::<Claim>() else {
            return;
        };
        for consumer in decoded.status.reserved_for.as_deref().unwrap_or_default() {
            if consumer.api_group.is_empty() && consumer.resource == "pods" {
                self.queue
                    .add(ObjectKey::new(&claim.meta.namespace, &consumer.name));
            }
        }
    }

    fn claim_changed(&self, change: &Change<ObjectKey>) {
        let (old, new) = old_and_new(change);
        let pools = |claim: Option<&Object>| {
            claim
                .and_then(|claim| claim.decode::<Claim>().ok())
                .map(|claim| claim.pools())
                .unwrap_or_default()
        };
        let (before, after) = (pools(old), pools(new));
        if before != after {
            let mut state = lock(&self.state);
            for id in before.difference(&after) {
                if let Some(claims) = state.claims_by_pool.get_mut(id) {
                    claims.remove(change.key());
                    if claims.is_empty() {
                        state.claims_by_pool.remove(id);
                    }
                }
            }
            for id in after.difference(&before) {
                state
                    .claims_by_pool
                    .entry(id.clone())
                    .or_default()
                    .insert(change.key().clone());
            }
        }
        for claim in [old, new].into_iter().flatten() {
            self.enqueue_consumers(claim);
        }
    }

    fn enqueue_claims(&self, claims: impl IntoIterator<Item = ObjectKey>) {
        for key in claims {
            if let Some(claim) = self.claims.get_key(&key) {
                self.enqueue_consumers(&claim);
            }
        }
    }

    fn slice_changed(&self, change: &Change<ObjectKey>) {
        let (old, new) = old_and_new(change);
        let name = &change.key().name;
        let mut affected = BTreeSet::new();
        {
            let mut state = lock(&self.state);
            if let Some((id, _)) = old.and_then(slice_entry) {
                if let Some(pool) = state.pools.get_mut(&id) {
                    pool.slices.remove(name);
                    if pool.slices.is_empty() {
                        state.pools.remove(&id);
                    }
                }
                affected.extend(state.claims_by_pool.get(&id).cloned().unwrap_or_default());
            }
            if let Some((id, entry)) = new.and_then(slice_entry) {
                affected.extend(state.claims_by_pool.get(&id).cloned().unwrap_or_default());
                state
                    .pools
                    .entry(id)
                    .or_default()
                    .slices
                    .insert(name.clone(), entry);
            }
        }
        self.enqueue_claims(affected);
    }

    fn rule_changed(&self, change: &Change<ObjectKey>) {
        let (old, new) = old_and_new(change);
        let spec = |rule: Option<&Object>| rule.and_then(Rule::of).map(|rule| rule.spec);
        let replaced = old
            .zip(new)
            .is_some_and(|(old, new)| old.meta.uid != new.meta.uid);
        if old.is_some() && new.is_some() && !replaced && spec(old) == spec(new) {
            return;
        }
        if new.is_some() {
            self.rule_queue.add(change.key().clone());
        }
        let affected: BTreeSet<ObjectKey> = {
            let mut state = lock(&self.state);
            if let Some(old) = old.filter(|_| new.is_none() || replaced) {
                state.evicted_by_rule.remove(&old.meta.uid);
            }
            state.claims_by_pool.values().flatten().cloned().collect()
        };
        self.enqueue_claims(affected);
    }

    fn evicting_rules(&self) -> Vec<Rule> {
        let mut rules: Vec<Rule> = self.rules.list().iter().filter_map(Rule::of).collect();
        rules.retain(|rule| rule.spec.taint.effect == NO_EXECUTE);
        rules
    }

    /// When a pod is to be evicted, judged by the claims reserved for it.
    fn pod_eviction(&self, object: &Object, rules: &[Rule]) -> Result<Option<Eviction>, Error> {
        let pod: Pod = object.decode()?;
        if pod.node_name().is_empty() {
            return Ok(None);
        }
        let namespace = &*object.meta.namespace;
        let mut names: Vec<(&str, bool)> = Vec::new();
        for pod_claim in pod.claims() {
            if let ClaimName::Known { name, generated } = pod.claim_name(pod_claim) {
                names.push((name, generated));
            }
        }
        let named = names.len();
        names.extend(pod.claim_names().skip(named).map(|name| (name, true)));

        let state = lock(&self.state);
        let mut eviction: Option<Eviction> = None;
        for (name, generated) in names {
            let Some(claim) = self.claims.get(namespace, name) else {
                continue;
            };
            if generated && not_for_pod(object, &claim).is_some() {
                continue;
            }
            let decoded: Claim = claim.decode()?;
            let reserved = decoded.status.reserved_for.as_deref().unwrap_or_default();
            if !reserved
                .iter()
                .any(|consumer| *consumer.uid == *object.meta.uid)
            {
                continue;
            }
            let Some(of_claim) = claim_eviction(&decoded, &state.pools, rules) else {
                continue;
            };
            match &mut eviction {
                Some(eviction) => {
                    eviction.when = eviction.when.min(of_claim.when);
                    eviction.reasons.extend(of_claim.reasons);
                }
                None => eviction = Some(of_claim),
            }
        }
        Ok(eviction)
    }

    fn pod_event(&self, pod: &Object, message: &str) {
        let regarding = Owner {
            resource: &PODS,
            api_version: "v1",
            kind: "Pod",
            meta: &pod.meta,
        };
        self.recorder.event(
            &regarding,
            EventType::Normal,
            "DeviceTaintManagerEviction",
            message,
        );
    }

    fn update_rules_later(&self, eviction: &Eviction) {
        for reason in &eviction.reasons {
            if let Reason::Rule { name, .. } = reason {
                self.rule_queue
                    .add_after(ObjectKey::new("", name), RULE_STATUS_PERIOD);
            }
        }
    }

    async fn sync_pod(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(pod) = self.pods.get_key(key) else {
            lock(&self.state).pending.remove(key);
            return Ok(());
        };
        let eviction = if pod.meta.is_deleting() {
            None
        } else {
            self.pod_eviction(&pod, &self.evicting_rules())?
        };
        let Some(eviction) = eviction else {
            let was_pending = lock(&self.state).pending.remove(key);
            if was_pending && !pod.meta.is_deleting() {
                self.pod_event(&pod, "Cancelling deletion");
            }
            return Ok(());
        };
        if lock(&self.evicted).members.contains(&pod.meta.uid) {
            return Ok(());
        }
        let newly = lock(&self.state).pending.insert(key.clone());
        if newly {
            self.update_rules_later(&eviction);
        }
        let remaining = eviction.when.duration_since(self.clock.now());
        if remaining > SignedDuration::ZERO {
            let wait = Duration::try_from(remaining).unwrap_or(Duration::MAX);
            self.queue.add_after(key.clone(), wait);
            return Ok(());
        }

        let deleted = match self.mark_and_delete(key, &pod.meta.uid).await {
            Ok(deleted) => deleted,
            Err(Error::Api(status)) if status.is_not_found() => false,
            Err(error) => return Err(error),
        };
        lock(&self.evicted).insert(pod.meta.uid.clone());
        let mut state = lock(&self.state);
        state.pending.remove(key);
        if deleted {
            for reason in &eviction.reasons {
                if let Reason::Rule { uid, .. } = reason {
                    *state.evicted_by_rule.entry(uid.clone()).or_default() += 1;
                }
            }
            drop(state);
            self.update_rules_later(&eviction);
        }
        Ok(())
    }

    /// Whether the pod was deleted: not when it is another pod by now or already going.
    async fn mark_and_delete(&self, key: &ObjectKey, uid: &str) -> Result<bool, Error> {
        let target = ResourceRef::namespaced(PODS.clone(), &*key.namespace, &*key.name);
        let current = self.client.get(&target).await?;
        if *current.meta.uid != *uid || current.meta.is_deleting() {
            return Ok(false);
        }
        self.pod_event(&current, "Marking for deletion");
        let mut body: Value = current.decode()?;
        if set_disruption_target(
            &mut body,
            "DeletionByDeviceTaintManager",
            "Device Taint manager: deleting due to NoExecute taint",
            v8s_api::time::Time::from_unix(self.clock.now().as_second()),
        ) {
            self.client
                .update(
                    &target.clone().subresource("status"),
                    Bytes::from(body.to_string()),
                    &WriteOptions::default(),
                )
                .await?;
        }
        let options = DeleteOptions {
            preconditions: Preconditions {
                uid: Some(uid.to_owned()),
                resource_version: None,
            },
            ..DeleteOptions::default()
        };
        self.client.delete(&target, &options).await?;
        Ok(true)
    }

    /// The pods that `rules` evict because of the rule `uid`: their number and that of their
    /// namespaces.
    fn pending_pods(&self, uid: &str, rules: &[Rule]) -> Result<(usize, usize), Error> {
        let claims: BTreeSet<ObjectKey> = {
            let state = lock(&self.state);
            state.claims_by_pool.values().flatten().cloned().collect()
        };
        let mut pods = BTreeSet::new();
        for key in claims {
            let Some(claim) = self.claims.get_key(&key) else {
                continue;
            };
            let decoded: Claim = claim.decode()?;
            for consumer in decoded.status.reserved_for.as_deref().unwrap_or_default() {
                if consumer.api_group.is_empty() && consumer.resource == "pods" {
                    pods.insert(ObjectKey::new(&key.namespace, &consumer.name));
                }
            }
        }
        let mut pending = 0;
        let mut namespaces = BTreeSet::new();
        for key in pods {
            let Some(pod) = self.pods.get_key(&key) else {
                continue;
            };
            if pod.meta.is_deleting() {
                continue;
            }
            let caused = self.pod_eviction(&pod, rules)?.is_some_and(|eviction| {
                eviction.reasons.iter().any(
                    |reason| matches!(reason, Reason::Rule { uid: rule, .. } if **rule == *uid),
                )
            });
            if caused {
                pending += 1;
                namespaces.insert(key.namespace);
            }
        }
        Ok((pending, namespaces.len()))
    }

    /// The devices a rule selects: published in current slices, and allocated to claims.
    fn selected_devices(&self, rule: &Rule) -> Result<(usize, usize), Error> {
        let mut newest: BTreeMap<PoolId, i64> = BTreeMap::new();
        let mut slices = Vec::new();
        for object in self.slices.list() {
            let spec = object.decode::<Slice>()?.spec;
            let id: PoolId = (spec.driver.as_str().into(), spec.pool.name.as_str().into());
            let generation = newest.entry(id).or_insert(spec.pool.generation);
            *generation = (*generation).max(spec.pool.generation);
            slices.push(spec);
        }
        let mut published = 0;
        for spec in &slices {
            let id: PoolId = (spec.driver.as_str().into(), spec.pool.name.as_str().into());
            if newest.get(&id) != Some(&spec.pool.generation) {
                continue;
            }
            published += spec
                .devices
                .as_deref()
                .unwrap_or_default()
                .iter()
                .filter(|device| rule.matches(&spec.driver, &spec.pool.name, &device.name))
                .count();
        }
        let claims: BTreeSet<ObjectKey> = {
            let state = lock(&self.state);
            state.claims_by_pool.values().flatten().cloned().collect()
        };
        let mut allocated = 0;
        for key in claims {
            if let Some(claim) = self.claims.get_key(&key) {
                allocated += claim
                    .decode::<Claim>()?
                    .results()
                    .iter()
                    .filter(|result| rule.matches(&result.driver, &result.pool, &result.device))
                    .count();
            }
        }
        Ok((published, allocated))
    }

    async fn sync_rule(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.rules.get_key(key) else {
            return Ok(());
        };
        let Some(rule) = Rule::of(&object) else {
            return Ok(());
        };
        let mut body: Value = object.decode()?;
        let generation = object.meta.generation;
        let existing = body["status"]["conditions"]
            .as_array()
            .and_then(|conditions| {
                conditions
                    .iter()
                    .find(|condition| condition["type"] == EVICTION_IN_PROGRESS)
            })
            .cloned();
        let now = self.clock.now();
        if let Some(existing) = &existing
            && existing["observedGeneration"].as_i64().unwrap_or(0) == generation
            && let Some(last) = existing["lastTransitionTime"]
                .as_str()
                .and_then(|at| at.parse::<Timestamp>().ok())
            && let Ok(since) = Duration::try_from(now.duration_since(last))
            && since < RULE_STATUS_PERIOD
        {
            self.rule_queue
                .add_after(key.clone(), RULE_STATUS_PERIOD - since);
            return Ok(());
        }

        let evicted = {
            let state = lock(&self.state);
            state.evicted_by_rule.get(&rule.uid).copied().unwrap_or(0)
        };
        let effect = rule.spec.taint.effect.clone();
        let count = |number: usize, one: &str, many: &str| {
            if number == 1 {
                format!("1 {one}")
            } else {
                format!("{number} {many}")
            }
        };
        let (status, reason, mut message) = match &*effect {
            NO_EXECUTE => {
                let (pods, namespaces) = self.pending_pods(&rule.uid, &self.evicting_rules())?;
                if pods > 0 {
                    let message = format!(
                        "{} to be evicted in {}.",
                        count(pods, "pod needs", "pods need"),
                        count(namespaces, "namespace", "different namespaces"),
                    );
                    ("True", "PodsPendingEviction", message)
                } else if evicted > 0 {
                    ("False", "Completed", String::new())
                } else {
                    ("False", "NotStarted", String::new())
                }
            }
            "None" => {
                let mut rules = self.evicting_rules();
                let (published, allocated) = self.selected_devices(&rule)?;
                let mut simulated = rule;
                simulated.spec.taint.effect = NO_EXECUTE.to_owned();
                let uid = simulated.uid.clone();
                rules.push(simulated);
                let (pods, namespaces) = self.pending_pods(&uid, &rules)?;
                let message = format!(
                    "{} selected. {} selected. {} be evicted in {} if the effect was NoExecute. \
                     This information will not be updated again. Recreate the DeviceTaintRule to \
                     trigger an update.",
                    count(published, "published device", "published devices"),
                    count(allocated, "allocated device", "allocated devices"),
                    count(pods, "pod would", "pods would"),
                    count(namespaces, "namespace", "different namespaces"),
                );
                ("False", "NoEffect", message)
            }
            _ => (
                "False",
                "OtherEffect",
                "Eviction only happens for the NoExecute effect.".to_owned(),
            ),
        };
        if evicted > 0 {
            if !message.is_empty() {
                message.push(' ');
            }
            let pods = if evicted == 1 {
                "1 pod".to_owned()
            } else {
                format!("{evicted} pods")
            };
            message.push_str(&pods);
            message.push_str(" evicted since starting the controller.");
        }

        let unchanged = existing.as_ref().is_some_and(|existing| {
            existing["status"] == status
                && existing["reason"] == reason
                && existing["message"].as_str().unwrap_or_default() == message
                && existing["observedGeneration"].as_i64().unwrap_or(0) == generation
        });
        if unchanged {
            return Ok(());
        }
        let mut condition = json!({
            "type": EVICTION_IN_PROGRESS,
            "status": status,
            "reason": reason,
            "message": message,
            "lastTransitionTime": Time(now),
        });
        if generation != 0 {
            condition["observedGeneration"] = generation.into();
        }
        if !body["status"].is_object() {
            body["status"] = json!({});
        }
        match &mut body["status"]["conditions"] {
            Value::Array(conditions) => {
                conditions.retain(|condition| condition["type"] != EVICTION_IN_PROGRESS);
                conditions.push(condition);
            }
            slot => *slot = json!([condition]),
        }
        let target =
            ResourceRef::cluster(DEVICE_TAINT_RULES.clone(), &*key.name).subresource("status");
        self.client
            .update(
                &target,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        Ok(())
    }
}

impl Reconciler for DeviceTaintEvictionController {
    fn name(&self) -> &'static str {
        "device-taint-eviction"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.pods]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_pod(key))
    }
}

impl Reconciler for RuleLoop {
    fn name(&self) -> &'static str {
        "device-taint-eviction-rules"
    }

    #[expect(
        clippy::misnamed_getters,
        reason = "this loop's queue is the controller's second one"
    )]
    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.0.rule_queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        // The status tells of evictions, and each of them queues its rule.
        Vec::new()
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.0.sync_rule(key))
    }
}

#[cfg(test)]
mod tests;
