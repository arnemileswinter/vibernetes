//! Resource claims of pods: creates the ResourceClaim of every pod claim that names a
//! ResourceClaimTemplate and records it in the pod's status, reserves allocated claims for
//! pods that were bound without the scheduler, removes the reservations of pods that are gone
//! or will not run, deallocates claims nobody uses any more and deletes generated claims whose
//! pod is done.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, DeleteOptions, Object, Patch, WriteOptions};
use v8s_api::ident::{ResourceRef, ResourceScope};
use v8s_api::meta::annotations;

use crate::framework::resource::{PODS, RESOURCE_CLAIM_TEMPLATES, RESOURCE_CLAIMS};
use crate::framework::{Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler};

/// On a generated claim: the name of the pod claim it was made for.
pub const POD_CLAIM_NAME_ANNOTATION: &str = "resource.kubernetes.io/pod-claim-name";
/// Held by an allocated claim until its allocation is released.
pub const FINALIZER: &str = "resource.kubernetes.io/delete-protection";

const FIELD_MANAGER: &str = "ResourceClaimController";
/// How many deleted pods are remembered to spare a lookup in the API.
const DELETED_PODS: usize = 500;
/// How many claims are remembered between their creation and their arrival in the cache.
const CREATED_CLAIMS: usize = 1000;
/// A generated name leaves room for the hyphen and the random suffix in 63 characters.
const MAX_NAME_BASE: usize = 57;

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Pod {
    #[serde(default)]
    spec: PodSpec,
    #[serde(default)]
    status: PodStatus,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PodSpec {
    #[serde(default)]
    node_name: Option<String>,
    #[serde(default)]
    resource_claims: Option<Vec<PodClaim>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PodClaim {
    #[serde(default)]
    name: String,
    #[serde(default)]
    resource_claim_name: Option<String>,
    #[serde(default)]
    resource_claim_template_name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PodStatus {
    #[serde(default)]
    phase: Option<String>,
    #[serde(default)]
    resource_claim_statuses: ClaimStatuses,
    #[serde(default)]
    extended_resource_claim_status: Option<ExtendedClaimStatus>,
}

/// The claims made for the pod, by its names for them; `None` where none was needed.
#[derive(Deserialize, Default)]
#[serde(from = "Option<Vec<PodClaimStatus>>")]
struct ClaimStatuses(BTreeMap<String, Option<String>>);

impl From<Option<Vec<PodClaimStatus>>> for ClaimStatuses {
    fn from(statuses: Option<Vec<PodClaimStatus>>) -> Self {
        let statuses = statuses.unwrap_or_default().into_iter();
        Self(
            statuses
                .map(|status| (status.name, status.resource_claim_name))
                .collect(),
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodClaimStatus {
    #[serde(default)]
    name: String,
    #[serde(default)]
    resource_claim_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtendedClaimStatus {
    #[serde(default)]
    resource_claim_name: String,
}

#[derive(Deserialize, Default)]
pub(crate) struct Claim {
    #[serde(default)]
    pub(crate) status: ClaimStatus,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ClaimStatus {
    #[serde(default)]
    allocation: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    pub(crate) reserved_for: Option<Vec<Consumer>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Consumer {
    #[serde(default)]
    pub(crate) api_group: String,
    #[serde(default)]
    pub(crate) resource: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) uid: String,
}

/// The claim a pod claim stands for.
pub(crate) enum ClaimName<'a> {
    /// Recorded for the pod, or named by it; a generated one must be checked for its owner.
    Known { name: &'a str, generated: bool },
    /// Decided earlier that the pod claim needs none.
    NotNeeded,
    /// To be generated from the template.
    NotCreated,
    /// Neither a claim nor a template is named.
    Unsupported,
}

impl Pod {
    pub(crate) fn claims(&self) -> &[PodClaim] {
        self.spec.resource_claims.as_deref().unwrap_or_default()
    }

    pub(crate) fn node_name(&self) -> &str {
        self.spec.node_name.as_deref().unwrap_or_default()
    }

    fn is_terminal(&self) -> bool {
        matches!(self.status.phase.as_deref(), Some("Succeeded" | "Failed"))
    }

    pub(crate) fn claim_name<'a>(&'a self, claim: &'a PodClaim) -> ClaimName<'a> {
        if let Some(name) = &claim.resource_claim_name {
            return ClaimName::Known {
                name,
                generated: false,
            };
        }
        if claim.resource_claim_template_name.is_none() {
            return ClaimName::Unsupported;
        }
        match self.status.resource_claim_statuses.0.get(&claim.name) {
            Some(Some(name)) => ClaimName::Known {
                name,
                generated: true,
            },
            Some(None) => ClaimName::NotNeeded,
            None => ClaimName::NotCreated,
        }
    }

    /// The names of the claims the pod uses, with those backing extended resources.
    pub(crate) fn claim_names(&self) -> impl Iterator<Item = &str> {
        let named = self
            .claims()
            .iter()
            .filter_map(|claim| match self.claim_name(claim) {
                ClaimName::Known { name, .. } => Some(name),
                _ => None,
            });
        let extended = self
            .status
            .extended_resource_claim_status
            .as_ref()
            .map(|status| &*status.resource_claim_name)
            .filter(|name| !name.is_empty());
        named.chain(extended)
    }

    pub(crate) fn uses_claims(&self) -> bool {
        !self.claims().is_empty() || self.status.extended_resource_claim_status.is_some()
    }
}

/// Whether the pod will not run (any more).
fn is_done(meta_deleting: bool, pod: &Pod) -> bool {
    pod.is_terminal() || (meta_deleting && pod.node_name().is_empty())
}

/// The reason a claim is not the one generated for the pod, if it is not.
pub(crate) fn not_for_pod(pod: &Object, claim: &Object) -> Option<String> {
    let owned = claim
        .meta
        .controller()
        .is_some_and(|owner| owner.uid == pod.meta.uid);
    (!owned).then(|| {
        format!(
            "ResourceClaim {}/{} was not created for Pod {}/{} (Pod is not owner)",
            claim.meta.namespace, claim.meta.name, pod.meta.namespace, pod.meta.name
        )
    })
}

fn is_reserved_for(pod_uid: &str, claim: &Claim) -> bool {
    let reserved = claim.status.reserved_for.as_deref();
    reserved
        .unwrap_or_default()
        .iter()
        .any(|consumer| consumer.uid == pod_uid)
}

/// The pod that controls a generated claim: name and UID.
fn owning_pod(claim: &Object) -> Option<(&str, &str)> {
    claim
        .meta
        .owner_references
        .iter()
        .find(|owner| owner.controller && &*owner.api_version == "v1" && &*owner.kind == "Pod")
        .map(|owner| (&*owner.name, &*owner.uid))
}

/// The base of a generated claim's name: `<pod>-<pod claim>-`, both parts shortened in
/// proportion when that is too long.
fn generate_name(pod: &str, claim: &str) -> String {
    let full = format!("{pod}-{claim}-");
    if full.len() <= MAX_NAME_BASE {
        return full;
    }
    let part = |text: &str| {
        let keep = text.len() * MAX_NAME_BASE / full.len();
        text.get(..keep).unwrap_or(text).to_owned()
    };
    format!("{}-{}", part(pod), part(claim))
}

/// The claim to create for a pod claim from its template.
fn claim_from_template(pod: &Object, pod_claim: &str, template: &Value) -> Value {
    let spec = &template["spec"];
    let mut claim_annotations = match &spec["metadata"]["annotations"] {
        Value::Object(annotations) => annotations.clone(),
        _ => Map::new(),
    };
    claim_annotations.insert(POD_CLAIM_NAME_ANNOTATION.to_owned(), pod_claim.into());
    let mut metadata = json!({
        "generateName": generate_name(&pod.meta.name, pod_claim),
        "namespace": &*pod.meta.namespace,
        "ownerReferences": [{
            "apiVersion": "v1",
            "kind": "Pod",
            "name": &*pod.meta.name,
            "uid": &*pod.meta.uid,
            "controller": true,
        }],
        "annotations": claim_annotations,
    });
    if let Value::Object(labels) = &spec["metadata"]["labels"] {
        metadata["labels"] = labels.clone().into();
    }
    json!({
        "apiVersion": "resource.k8s.io/v1",
        "kind": "ResourceClaim",
        "metadata": metadata,
        "spec": spec["spec"],
    })
}

/// Which pods name a claim or a template, by `namespace/name` of what they name.
#[derive(Default)]
struct PodIndex {
    by_claim: BTreeMap<ObjectKey, BTreeSet<Box<str>>>,
    by_template: BTreeMap<ObjectKey, BTreeSet<Box<str>>>,
}

fn index_keys(pod: &Object) -> (Vec<ObjectKey>, Vec<ObjectKey>) {
    let Ok(decoded) = pod.decode::<Pod>() else {
        return (Vec::new(), Vec::new());
    };
    let namespace = &*pod.meta.namespace;
    let claims = decoded
        .claims()
        .iter()
        .filter_map(|claim| match decoded.claim_name(claim) {
            ClaimName::Known { name, .. } => Some(ObjectKey::new(namespace, name)),
            _ => None,
        })
        .collect();
    let templates = decoded
        .claims()
        .iter()
        .filter_map(|claim| claim.resource_claim_template_name.as_deref())
        .map(|name| ObjectKey::new(namespace, name))
        .collect();
    (claims, templates)
}

impl PodIndex {
    fn update(&mut self, old: Option<&Object>, new: Option<&Object>) {
        fn remove(index: &mut BTreeMap<ObjectKey, BTreeSet<Box<str>>>, key: &ObjectKey, pod: &str) {
            if let Some(pods) = index.get_mut(key) {
                pods.remove(pod);
                if pods.is_empty() {
                    index.remove(key);
                }
            }
        }
        if let Some(old) = old {
            let (claims, templates) = index_keys(old);
            for key in &claims {
                remove(&mut self.by_claim, key, &old.meta.name);
            }
            for key in &templates {
                remove(&mut self.by_template, key, &old.meta.name);
            }
        }
        if let Some(new) = new {
            let (claims, templates) = index_keys(new);
            for key in claims {
                self.by_claim
                    .entry(key)
                    .or_default()
                    .insert(new.meta.name.clone());
            }
            for key in templates {
                self.by_template
                    .entry(key)
                    .or_default()
                    .insert(new.meta.name.clone());
            }
        }
    }
}

/// A set that forgets its oldest members beyond a capacity.
pub(crate) struct Recent<K> {
    pub(crate) members: HashSet<K>,
    order: VecDeque<K>,
    capacity: usize,
}

impl<K: std::hash::Hash + Eq + Clone> Recent<K> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            members: HashSet::new(),
            order: VecDeque::new(),
            capacity,
        }
    }

    pub(crate) fn insert(&mut self, key: K) {
        if self.members.insert(key.clone()) {
            self.order.push_back(key);
            if self.order.len() > self.capacity
                && let Some(oldest) = self.order.pop_front()
            {
                self.members.remove(&oldest);
            }
        }
    }
}

impl<K: std::hash::Hash + Eq> Recent<K> {
    fn forget(&mut self, gone: impl Fn(&K) -> bool) {
        if !self.members.is_empty() {
            self.members.retain(|member| !gone(member));
            self.order.retain(|member| !gone(member));
        }
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A claim generated for a pod claim.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Created {
    namespace: Box<str>,
    pod_uid: Box<str>,
    pod_claim: Box<str>,
    claim: Box<str>,
}

/// The work loop over pods. [`Self::claims`] is the second loop, over claims.
pub struct ResourceClaimController {
    client: Arc<dyn Client>,
    recorder: EventRecorder,
    pods: Arc<Informer>,
    claims: Arc<Informer>,
    templates: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    claim_queue: WorkQueue<ObjectKey>,
    index: Mutex<PodIndex>,
    /// UIDs of pods seen deleted.
    deleted: Mutex<Recent<Box<str>>>,
    /// Claims created and possibly not yet cached.
    created: Mutex<Recent<Created>>,
}

pub struct ClaimLoop(Arc<ResourceClaimController>);

impl ResourceClaimController {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("resource-claim-controller"),
            recorder: ctx.recorder("resource_claim"),
            pods: ctx.informers.informer(&PODS),
            claims: ctx.informers.informer(&RESOURCE_CLAIMS),
            templates: ctx.informers.informer(&RESOURCE_CLAIM_TEMPLATES),
            queue: WorkQueue::default(),
            claim_queue: WorkQueue::default(),
            index: Mutex::default(),
            deleted: Mutex::new(Recent::new(DELETED_PODS)),
            created: Mutex::new(Recent::new(CREATED_CLAIMS)),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.pods.on_change({
            let weak = weak.clone();
            move |change| {
                let Some(controller) = weak.upgrade() else {
                    return;
                };
                let (old, new) = match change {
                    Change::Added { new, .. } => (None, Some(new)),
                    Change::Updated { old, new, .. } => (Some(old), Some(new)),
                    Change::Deleted { old, .. } => (Some(old), None),
                };
                lock(&controller.index).update(old, new);
                match new {
                    Some(pod) => controller.enqueue_pod(pod, false),
                    None => {
                        if let Some(pod) = old {
                            controller.enqueue_pod(pod, true);
                        }
                    }
                }
            }
        });
        controller.claims.on_change({
            let weak = weak.clone();
            move |change| {
                let Some(controller) = weak.upgrade() else {
                    return;
                };
                let key = change.key();
                if matches!(change, Change::Deleted { .. }) {
                    lock(&controller.created).forget(|created| {
                        created.namespace == key.namespace && created.claim == key.name
                    });
                } else {
                    controller.claim_queue.add(key.clone());
                }
                let users = lock(&controller.index).by_claim.get(key).cloned();
                controller.enqueue_pods(&key.namespace, users);
            }
        });
        controller.templates.on_change(move |change| {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            if matches!(change, Change::Deleted { .. }) {
                return;
            }
            let key = change.key();
            let users = lock(&controller.index).by_template.get(key).cloned();
            controller.enqueue_pods(&key.namespace, users);
        });
        controller
    }

    /// The second work loop of the controller.
    #[must_use]
    pub fn claims(self: &Arc<Self>) -> Arc<ClaimLoop> {
        Arc::new(ClaimLoop(self.clone()))
    }

    fn enqueue_pods(&self, namespace: &str, names: Option<BTreeSet<Box<str>>>) {
        for name in names.unwrap_or_default() {
            if let Some(pod) = self.pods.get(namespace, &name) {
                self.enqueue_pod(&pod, false);
            }
        }
    }

    fn enqueue_pod(&self, object: &Object, deleted: bool) {
        let Ok(pod) = object.decode::<Pod>() else {
            return;
        };
        if !pod.uses_claims() {
            return;
        }
        if deleted {
            lock(&self.deleted).insert(object.meta.uid.clone());
        }
        let deleting = object.meta.is_deleting();
        // A pod that will not run releases its claims.
        if deleted || is_done(deleting, &pod) {
            for name in pod.claim_names() {
                self.claim_queue
                    .add(ObjectKey::new(&object.meta.namespace, name));
            }
        }
        if !deleted && self.pod_needs_work(object, &pod) {
            self.queue.add(ObjectKey::of(object));
        }
    }

    fn pod_needs_work(&self, object: &Object, pod: &Pod) -> bool {
        if object.meta.is_deleting() || pod.is_terminal() {
            return false;
        }
        for pod_claim in pod.claims() {
            let (name, generated) = match pod.claim_name(pod_claim) {
                ClaimName::Known { name, generated } => (name, generated),
                ClaimName::NotNeeded => continue,
                // The sync reports what is wrong, or creates the claim.
                ClaimName::NotCreated | ClaimName::Unsupported => return true,
            };
            let Some(claim) = self.claims.get(&object.meta.namespace, name) else {
                if pod_claim.resource_claim_template_name.is_some() {
                    return true;
                }
                continue;
            };
            if generated && not_for_pod(object, &claim).is_some() {
                continue;
            }
            if pod.node_name().is_empty() {
                continue;
            }
            let Ok(decoded) = claim.decode::<Claim>() else {
                return true;
            };
            if decoded.status.allocation.is_some() && !is_reserved_for(&object.meta.uid, &decoded) {
                return true;
            }
        }
        false
    }

    async fn sync_pod(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.pods.get_key(key) else {
            return Ok(());
        };
        let pod: Pod = object.decode()?;
        // A terminal pod must not reserve a claim again after its reservation was removed.
        if object.meta.is_deleting() || pod.is_terminal() {
            return Ok(());
        }

        let mut generated: BTreeMap<&str, String> = BTreeMap::new();
        let mut from_template = pod.claims().iter();
        let made = if from_template.any(|claim| claim.resource_claim_template_name.is_some()) {
            self.made_for(&object)
        } else {
            BTreeMap::new()
        };
        for pod_claim in pod.claims() {
            match self.handle_claim(&object, &pod, pod_claim, &made).await {
                Ok(Some(claim)) => {
                    generated.insert(&pod_claim.name, claim);
                }
                Ok(None) => {}
                Err(error) => {
                    let message = format!("PodResourceClaim {}: {error}", pod_claim.name);
                    self.recorder.event(
                        &Owner {
                            resource: &PODS,
                            api_version: "v1",
                            kind: "Pod",
                            meta: &object.meta,
                        },
                        EventType::Warning,
                        "FailedResourceClaimCreation",
                        message.clone(),
                    );
                    return Err(Error::Invalid(format!("pod {key}, {message}")));
                }
            }
        }

        if !generated.is_empty() {
            let mut merged: BTreeMap<&str, &str> = BTreeMap::new();
            for (name, claim) in &pod.status.resource_claim_statuses.0 {
                if let Some(claim) = claim {
                    merged.insert(name, claim);
                }
            }
            for (name, claim) in &generated {
                merged.insert(name, claim);
            }
            let statuses: Vec<Value> = merged
                .iter()
                .map(|(name, claim)| json!({"name": name, "resourceClaimName": claim}))
                .collect();
            let patch = json!({"status": {"resourceClaimStatuses": statuses}});
            let target = ResourceRef::namespaced(PODS.clone(), &*key.namespace, &*key.name)
                .subresource("status");
            let options = WriteOptions {
                field_manager: Some(FIELD_MANAGER.to_owned()),
                ..WriteOptions::default()
            };
            self.client
                .patch(&target, Patch::merge(patch.to_string()), &options)
                .await?;
        }

        if pod.node_name().is_empty() {
            // The scheduler reserves.
            return Ok(());
        }
        for pod_claim in pod.claims() {
            let ClaimName::Known { name, generated } = pod.claim_name(pod_claim) else {
                continue;
            };
            let Some(claim) = self.claims.get(&key.namespace, name) else {
                return Ok(());
            };
            if generated && let Some(reason) = not_for_pod(&object, &claim) {
                return Err(Error::Invalid(reason));
            }
            let decoded: Claim = claim.decode()?;
            if decoded.status.allocation.is_some() && !is_reserved_for(&object.meta.uid, &decoded) {
                self.reserve(&claim, &object).await?;
            }
        }
        Ok(())
    }

    /// The name of the claim made for a pod claim now, if one was created or found.
    async fn handle_claim(
        &self,
        object: &Object,
        pod: &Pod,
        pod_claim: &PodClaim,
        made: &BTreeMap<String, String>,
    ) -> Result<Option<String>, Error> {
        let namespace = &*object.meta.namespace;
        match pod.claim_name(pod_claim) {
            ClaimName::NotNeeded => return Ok(None),
            ClaimName::Unsupported => {
                return Err(Error::Invalid(format!(
                    "checking for claim before creating it: pod \"{namespace}/{}\", \
                     spec.resourceClaim \"{}\": none of the supported fields are set",
                    object.meta.name, pod_claim.name
                )));
            }
            ClaimName::Known { name, generated } => {
                // A recorded claim that is gone or belongs to someone else is made again.
                if self.claim_exists(object, name, generated).await? {
                    return Ok(None);
                }
            }
            ClaimName::NotCreated => {}
        }
        let Some(template_name) = pod_claim.resource_claim_template_name.as_deref() else {
            return Ok(None);
        };
        // One created earlier whose name did not make it into the pod's status.
        if let Some(existing) = made.get(&pod_claim.name) {
            return Ok(Some(existing.clone()));
        }
        let template = self.templates.get(namespace, template_name).ok_or_else(|| {
            Error::Invalid(format!(
                "resource claim template \"{template_name}\": resourceclaimtemplate.resource.k8s.io \
                 \"{template_name}\" not found"
            ))
        })?;
        let body = claim_from_template(object, &pod_claim.name, &template.decode()?);
        let created = self
            .client
            .create(
                &ResourceScope::namespaced(RESOURCE_CLAIMS.clone(), namespace),
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await
            .map_err(|status| Error::Invalid(format!("create ResourceClaim : {status}")))?;
        lock(&self.created).insert(Created {
            namespace: namespace.into(),
            pod_uid: object.meta.uid.clone(),
            pod_claim: pod_claim.name.as_str().into(),
            claim: created.meta.name.clone(),
        });
        Ok(Some(created.meta.name.to_string()))
    }

    async fn claim_exists(&self, pod: &Object, name: &str, generated: bool) -> Result<bool, Error> {
        let namespace = &*pod.meta.namespace;
        let claim = match self.claims.get(namespace, name) {
            Some(claim) => claim,
            None => {
                let target = ResourceRef::namespaced(RESOURCE_CLAIMS.clone(), namespace, name);
                match self.client.get(&target).await {
                    Ok(claim) => claim,
                    Err(status) if status.is_not_found() => return Ok(false),
                    Err(status) => return Err(status.into()),
                }
            }
        };
        Ok(!generated || not_for_pod(pod, &claim).is_none())
    }

    /// The claims made for the pod so far, by its names for them.
    fn made_for(&self, pod: &Object) -> BTreeMap<String, String> {
        let mut made: BTreeMap<String, String> = lock(&self.created)
            .members
            .iter()
            .filter(|created| {
                created.namespace == pod.meta.namespace && created.pod_uid == pod.meta.uid
            })
            .map(|created| (created.pod_claim.to_string(), created.claim.to_string()))
            .collect();
        for claim in self.claims.controlled_by(&pod.meta.uid) {
            if claim.meta.namespace == pod.meta.namespace
                && owning_pod(&claim).is_some()
                && let Ok(annotations) = annotations(&claim.bytes)
                && let Some(name) = annotations.get(POD_CLAIM_NAME_ANNOTATION)
            {
                made.insert(name.to_string(), claim.meta.name.to_string());
            }
        }
        made
    }

    async fn reserve(&self, claim: &Object, pod: &Object) -> Result<(), Error> {
        let mut body: Value = claim.decode()?;
        let consumer = json!({"resource": "pods", "name": &*pod.meta.name, "uid": &*pod.meta.uid});
        match &mut body["status"]["reservedFor"] {
            Value::Array(reserved) => reserved.push(consumer),
            slot => *slot = json!([consumer]),
        }
        self.update_claim(claim, &body, true).await?;
        Ok(())
    }

    async fn update_claim(
        &self,
        claim: &Object,
        body: &Value,
        status: bool,
    ) -> Result<Object, Error> {
        let mut target = ResourceRef::namespaced(
            RESOURCE_CLAIMS.clone(),
            &*claim.meta.namespace,
            &*claim.meta.name,
        );
        if status {
            target = target.subresource("status");
        }
        Ok(self
            .client
            .update(
                &target,
                Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await?)
    }

    /// Whether the pod a reservation names still stands to use the claim.
    async fn consumer_remains(&self, namespace: &str, consumer: &Consumer) -> Result<bool, Error> {
        if !consumer.api_group.is_empty() || consumer.resource != "pods" {
            // Not known how to check: kept.
            return Ok(true);
        }
        if lock(&self.deleted).members.contains(&*consumer.uid) {
            return Ok(false);
        }
        if let Some(pod) = self.pods.get(namespace, &consumer.name) {
            return Ok(
                *pod.meta.uid == *consumer.uid && !is_done(pod.meta.is_deleting(), &pod.decode()?)
            );
        }
        // Possibly not cached yet; a pod being scheduled must not lose its claim.
        let target = ResourceRef::namespaced(PODS.clone(), namespace, &*consumer.name);
        match self.client.get(&target).await {
            Ok(pod) => Ok(*pod.meta.uid == *consumer.uid),
            Err(status) if status.is_not_found() => Ok(false),
            Err(status) => Err(status.into()),
        }
    }

    async fn sync_claim(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(claim) = self.claims.get_key(key) else {
            return Ok(());
        };
        let mut body: Value = claim.decode()?;
        let decoded: Claim = claim.decode()?;
        let reserved = decoded.status.reserved_for.as_deref().unwrap_or_default();
        let mut remaining = Vec::with_capacity(reserved.len());
        for (index, consumer) in reserved.iter().enumerate() {
            if self.consumer_remains(&key.namespace, consumer).await? {
                remaining.push(body["status"]["reservedFor"][index].take());
            }
        }
        let unused = remaining.is_empty();
        let protected = claim.meta.finalizers.iter().any(|f| &**f == FINALIZER);

        if remaining.len() < reserved.len() {
            body["status"]["reservedFor"] = remaining.into();
            // A claim is deallocated when its last consumer is gone, so that the next one
            // is free to be placed anywhere.
            if unused
                && protected
                && let Some(status) = body["status"].as_object_mut()
            {
                status.remove("allocation");
            }
            let updated = self.update_claim(&claim, &body, true).await?;
            if unused && protected {
                self.remove_finalizer(&updated).await?;
            }
        } else if protected && claim.meta.is_deleting() && unused {
            let mut current = claim.clone();
            if decoded.status.allocation.is_some() {
                if let Some(status) = body["status"].as_object_mut() {
                    status.remove("allocation");
                }
                current = self.update_claim(&claim, &body, true).await?;
            }
            self.remove_finalizer(&current).await?;
        }

        if unused
            && let Some((pod_name, pod_uid)) = owning_pod(&claim)
            && let Some(pod) = self.pods.get(&key.namespace, pod_name)
            && (*pod.meta.uid != *pod_uid || is_done(pod.meta.is_deleting(), &pod.decode()?))
        {
            // The garbage collector takes it with the pod, but the pod may stay for long.
            let target =
                ResourceRef::namespaced(RESOURCE_CLAIMS.clone(), &*key.namespace, &*key.name);
            match self.client.delete(&target, &DeleteOptions::default()).await {
                Ok(_) => {}
                Err(status) if status.is_not_found() => {}
                Err(status) => {
                    return Err(Error::Invalid(format!(
                        "delete unused generated claim {key}: {status}"
                    )));
                }
            }
        }
        Ok(())
    }

    async fn remove_finalizer(&self, claim: &Object) -> Result<(), Error> {
        let mut body: Value = claim.decode()?;
        if let Value::Array(finalizers) = &mut body["metadata"]["finalizers"] {
            finalizers.retain(|finalizer| finalizer.as_str() != Some(FINALIZER));
        }
        self.update_claim(claim, &body, false).await?;
        Ok(())
    }
}

impl Reconciler for ResourceClaimController {
    fn name(&self) -> &'static str {
        "resourceclaim"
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

impl Reconciler for ClaimLoop {
    fn name(&self) -> &'static str {
        "resourceclaim-claims"
    }

    #[expect(
        clippy::misnamed_getters,
        reason = "this loop's queue is the controller's second one"
    )]
    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.0.claim_queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.0.claims]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.0.sync_claim(key))
    }
}

#[cfg(test)]
mod tests;
