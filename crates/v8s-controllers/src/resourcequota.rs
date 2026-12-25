//! ResourceQuota: keeps `status.hard` and `status.used` of every quota current.
//!
//! Admission charges a quota when an object is created; this controller is what lowers the
//! usage again. It recalculates a quota when the quota changes, when an object of a resource
//! it limits is deleted or changes in a way that frees usage, and periodically.

pub mod evaluator;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{
    BoxFuture, Client, ListOptions, ListWatch, ListWatchEvent, ListWatchOptions, Object,
    WriteOptions,
};
use v8s_api::ident::{GroupResource, GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_api::time::Time;
use v8s_api::value::Value;

use self::evaluator::{
    ClaimLookup, Evaluator, EvaluatorError, LookupError, Quota, QuotaStatus, ResourceList,
    ScopeRequirement, add, difference, equals, intersection, limited_resources, mask,
    resource_names,
};
use crate::discovery::{ApiResource, Discovery, Verbs};
use crate::framework::{
    Clock, Context, Error, Informer, Informers, Reconciler, Shutdown, restarted_on_panic,
};

static RESOURCE_QUOTAS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "resourcequotas");
static PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");
static DEVICE_CLASSES: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "deviceclasses");
static RESOURCE_CLAIMS: GroupVersionResource =
    GroupVersionResource::from_static("resource.k8s.io", "v1", "resourceclaims");

/// How often every quota is recalculated whatever happened. Usage that ends with the passing
/// of time alone, a deleted pod outliving its grace period, is only noticed here.
const FULL_RESYNC: Duration = Duration::from_secs(300);

/// How often the set of watched resources is checked against discovery, so that quotas on
/// resources that appear later start to be replenished.
const DISCOVERY_RESYNC: Duration = Duration::from_secs(30);
/// The name under which the followers of limited resources are reported.
const MONITOR: &str = "resourcequota-monitor";

const RETRY_MIN: Duration = Duration::from_millis(800);
const RETRY_MAX: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
enum SyncError {
    #[error(transparent)]
    Api(#[from] Status),
    #[error(transparent)]
    Evaluator(#[from] EvaluatorError),
    #[error("malformed object: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("{}", .0.join(", "))]
    Usage(Vec<String>),
}

/// The objects of one limited resource in the quota's namespace, or why they could not be
/// listed.
struct Listed {
    evaluator: Evaluator,
    objects: Result<Vec<Object>, String>,
}

/// What the quota's namespace uses of the names in `hard`, and what went wrong. A name whose
/// objects could not be counted is left out, so that its last known usage stays.
fn calculate_usage(
    hard: &ResourceList,
    scopes: &[ScopeRequirement],
    listed: &[Listed],
    now: Time,
) -> (ResourceList, Vec<String>) {
    let hard_names = resource_names(hard);
    let potential: Vec<String> = listed
        .iter()
        .flat_map(|l| l.evaluator.matching_resources(&hard_names))
        .collect();
    let mut matched = intersection(&hard_names, &potential);
    let mut errors = Vec::new();
    let mut usage = ResourceList::new();
    for Listed { evaluator, objects } in listed {
        let names = evaluator.matching_resources(&matched);
        if names.is_empty() {
            continue;
        }
        let stats = objects
            .as_ref()
            .map_err(|e| format!("failed to list content: {e}"))
            .and_then(|objects| {
                let objects = objects.iter().map(|object| &*object.bytes);
                evaluator
                    .usage_stats(&names, scopes, objects, now)
                    .map_err(|e| e.to_string())
            });
        match stats {
            Ok(used) => usage = add(&usage, &used),
            Err(error) => {
                errors.push(error);
                matched = difference(&matched, &names);
            }
        }
    }
    (mask(&usage, &matched), errors)
}

/// The status the quota should have given freshly calculated usage, or `None` when it has
/// it already.
fn next_status(quota: &Quota, usage: ResourceList) -> Option<QuotaStatus> {
    let hard = quota.spec.hard.clone().unwrap_or_default();
    let mut used = quota.status.used.clone().unwrap_or_default();
    used.extend(usage);
    let used = mask(&used, &resource_names(&hard));
    let current = match (&quota.status.hard, &quota.status.used) {
        (Some(status_hard), Some(status_used)) => {
            equals(status_hard, &hard) && equals(status_used, &used)
        }
        _ => false,
    };
    (!current).then_some(QuotaStatus {
        hard: Some(hard),
        used: Some(used),
    })
}

fn quotable(resource: &ApiResource) -> bool {
    let verbs = Verbs::CREATE
        .union(Verbs::LIST)
        .union(Verbs::WATCH)
        .union(Verbs::DELETE);
    resource.namespaced && resource.verbs.contains(verbs)
}

fn hard_changed(old: &Object, new: &Object) -> bool {
    match (Quota::from_json(&old.bytes), Quota::from_json(&new.bytes)) {
        (Ok(old), Ok(new)) => !equals(
            &old.spec.hard.unwrap_or_default(),
            &new.spec.hard.unwrap_or_default(),
        ),
        _ => true,
    }
}

/// What charging ResourceClaims looks up, from the shared caches.
struct CachedClaims {
    classes: Arc<Informer>,
    pods: Arc<Informer>,
    claims: Arc<Informer>,
}

fn bytes_of(objects: &[Object]) -> Vec<Vec<u8>> {
    objects.iter().map(|object| object.bytes.to_vec()).collect()
}

impl ClaimLookup for CachedClaims {
    fn device_classes(&self) -> Result<Vec<Vec<u8>>, LookupError> {
        Ok(bytes_of(&self.classes.list()))
    }

    fn pod(&self, namespace: &str, name: &str) -> Option<Vec<u8>> {
        self.pods.get(namespace, name).map(|pod| pod.bytes.to_vec())
    }

    fn claims(&self, namespace: &str) -> Result<Vec<Vec<u8>>, LookupError> {
        Ok(bytes_of(&self.claims.in_namespace(namespace)))
    }
}

pub struct ResourceQuotaController {
    client: Arc<dyn Client>,
    /// Lists and watches what this controller follows itself.
    follower: Arc<dyn Client>,
    discovery: Arc<dyn Discovery>,
    clock: Arc<dyn Clock>,
    informers: Arc<Informers>,
    /// Informers of what extension API servers serve, fed as this controller's account.
    own_informers: Arc<Informers>,
    claim_lookup: Arc<dyn ClaimLookup>,
    queue: WorkQueue<ObjectKey>,
    quotas: Arc<Informer>,
    /// The resources charged by content whose shared cache reports to this controller: at
    /// most the handful of such resources there are.
    followed: Mutex<BTreeSet<GroupVersionResource>>,
    /// Signalled when the set of limited resources may have changed.
    limits_changed: Notify,
}

impl Reconciler for ResourceQuotaController {
    fn name(&self) -> &'static str {
        "resourcequota-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        // All quotas are counted anew every [`FULL_RESYNC`].
        Vec::new()
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            self.sync_quota(key).await.map_err(|error| match error {
                SyncError::Api(status) => Error::Api(status),
                SyncError::Decode(error) => Error::Decode(error),
                other => Error::Invalid(other.to_string()),
            })
        })
    }
}

impl ResourceQuotaController {
    /// To be run with [`crate::framework::run_workers`], next to [`Self::run`].
    #[must_use]
    pub fn new(ctx: &Context, discovery: Arc<dyn Discovery>) -> Arc<Self> {
        let client = ctx.client_for("resourcequota-controller");
        let follower = ctx.follower_for("resourcequota-controller");
        let controller = Arc::new(Self {
            own_informers: Arc::new(Informers::new(follower.clone())),
            follower,
            claim_lookup: Arc::new(CachedClaims {
                classes: ctx.informers.informer(&DEVICE_CLASSES),
                pods: ctx.informers.informer(&PODS),
                claims: ctx.informers.informer(&RESOURCE_CLAIMS),
            }),
            client,
            discovery,
            clock: ctx.clock.clone(),
            informers: ctx.informers.clone(),
            queue: WorkQueue::default(),
            quotas: ctx.informers.informer(&RESOURCE_QUOTAS),
            followed: Mutex::default(),
            limits_changed: Notify::new(),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.quotas.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.quota_changed(change);
            }
        });
        controller
    }

    fn now(&self) -> Time {
        Time::from_unix(self.clock.now().as_second())
    }

    /// Recalculates every quota periodically and follows the limited resources, until
    /// shutdown.
    pub async fn run(self: Arc<Self>, mut shutdown: Shutdown) {
        let resyncing = async {
            loop {
                tokio::time::sleep(FULL_RESYNC).await;
                for quota in self.quotas.list() {
                    self.queue.add(ObjectKey::of(&quota));
                }
            }
        };
        let own_informers = self.own_informers.run(shutdown.clone());
        let monitoring = restarted_on_panic(MONITOR, || self.clone().run_monitors());
        tokio::select! {
            ((), (), ()) = async { tokio::join!(resyncing, monitoring, own_informers) } => {}
            _ = shutdown.wait_for(|stop| *stop) => {}
        }
    }

    fn evaluator(&self, resource: &ApiResource) -> Evaluator {
        Evaluator::for_resource(&resource.gvr.group_resource())
            .with_claim_lookup(self.claim_lookup.clone())
    }

    fn quota_changed(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { key, .. } => self.queue.add(key.clone()),
            Change::Updated { key, old, new } => {
                if !hard_changed(old, new) {
                    return;
                }
                self.queue.add(key.clone());
            }
            Change::Deleted { key, .. } => {
                // The quotas left behind may count quotas.
                let counted = Evaluator::for_resource(&RESOURCE_QUOTAS.group_resource());
                self.replenish(&counted, &key.namespace);
            }
        }
        self.limits_changed.notify_one();
    }

    /// Queues the quotas of a namespace that limit what `evaluator` charges.
    fn replenish(&self, evaluator: &Evaluator, namespace: &str) {
        for object in self.quotas.in_namespace(namespace) {
            let Ok(quota) = Quota::from_json(&object.bytes) else {
                continue;
            };
            let hard = resource_names(&quota.status.hard.unwrap_or_default());
            if !evaluator.matching_resources(&hard).is_empty() {
                self.queue.add(ObjectKey::of(&object));
            }
        }
    }

    /// The resources some quota limits, as the server serves them. A resource that is not
    /// served, or cannot be created, listed, watched and deleted in a namespace, has no
    /// usage.
    fn limited(&self, quotas: &[Quota]) -> Vec<ApiResource> {
        let mut limited = BTreeSet::<GroupResource>::new();
        for quota in quotas {
            let names: Vec<String> = [&quota.spec.hard, &quota.status.hard]
                .into_iter()
                .flatten()
                .flat_map(BTreeMap::keys)
                .cloned()
                .collect();
            limited.extend(limited_resources(&names, Some(&self.claim_lookup)));
        }
        if limited.is_empty() {
            return Vec::new();
        }
        self.discovery
            .preferred_resources()
            .resources
            .into_iter()
            .filter(|r| quotable(r) && limited.contains(&r.gvr.group_resource()))
            .collect()
    }

    /// Has the shared cache of a resource charged by content report deletions and
    /// usage-freeing updates, from now on.
    fn follow(self: &Arc<Self>, resource: &ApiResource) {
        let new = self
            .followed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(resource.gvr.clone());
        if !new {
            return;
        }
        let evaluator = self.evaluator(resource);
        let weak = Arc::downgrade(self);
        let informers = if self.discovery.is_remote(&resource.gvr) {
            &self.own_informers
        } else {
            &self.informers
        };
        informers.informer(&resource.gvr).on_change(move |change| {
            let Some(controller) = weak.upgrade() else {
                return;
            };
            match change {
                Change::Added { .. } => {}
                Change::Updated { old, new, .. } => {
                    if evaluator.requires_replenish(&old.bytes, &new.bytes, controller.now()) {
                        controller.replenish(&evaluator, &new.meta.namespace);
                    }
                }
                Change::Deleted { old, .. } => {
                    controller.replenish(&evaluator, &old.meta.namespace);
                }
            }
        });
    }

    /// Follows every limited resource, so that deletions and usage-freeing updates replenish
    /// quotas at once: resources charged by content through their shared cache, the others
    /// with a watch that keeps nothing.
    async fn run_monitors(self: Arc<Self>) {
        self.quotas.wait_synced().await;
        let mut tasks = JoinSet::new();
        let mut running = BTreeMap::<GroupVersionResource, tokio::task::AbortHandle>::new();
        loop {
            let quotas: Vec<Quota> = self
                .quotas
                .list()
                .iter()
                .filter_map(|object| Quota::from_json(&object.bytes).ok())
                .collect();
            let wanted: BTreeMap<GroupVersionResource, ApiResource> = self
                .limited(&quotas)
                .into_iter()
                .filter(|resource| resource.gvr != RESOURCE_QUOTAS)
                .filter(|resource| {
                    let by_content = Evaluator::for_resource(&resource.gvr.group_resource())
                        .charges_by_content();
                    if by_content {
                        self.follow(resource);
                    }
                    !by_content
                })
                .map(|resource| (resource.gvr.clone(), resource))
                .collect();
            running.retain(|gvr, task| {
                let keep = wanted.contains_key(gvr);
                if !keep {
                    task.abort();
                }
                keep
            });
            for (gvr, resource) in wanted {
                let controller = self.clone();
                running.entry(gvr).or_insert_with(|| {
                    tasks.spawn(async move {
                        restarted_on_panic(MONITOR, || controller.monitor(&resource)).await;
                    })
                });
            }
            while tasks.try_join_next().is_some() {}
            tokio::select! {
                () = self.limits_changed.notified() => {}
                () = tokio::time::sleep(DISCOVERY_RESYNC) => {}
            }
        }
    }

    async fn monitor(&self, resource: &ApiResource) {
        let evaluator = self.evaluator(resource);
        let mut source = ListWatch::new(
            self.follower.clone(),
            ResourceScope::all(resource.gvr.clone()),
            ListWatchOptions::default(),
        );
        let mut listed = false;
        let mut retry = RETRY_MIN;
        loop {
            match source.next().await {
                Ok(ListWatchEvent::Replace(_)) => {
                    // Deletions between two lists went unseen.
                    if listed {
                        for quota in self.quotas.list() {
                            self.replenish(&evaluator, &quota.meta.namespace);
                        }
                    }
                    listed = true;
                }
                Ok(ListWatchEvent::Apply(_)) => {}
                Ok(ListWatchEvent::Delete(object)) => {
                    self.replenish(&evaluator, &object.meta.namespace);
                }
                Err(error) => {
                    tracing::warn!(resource = %resource.gvr, %error, "quota monitor failed");
                    tokio::time::sleep(retry).await;
                    retry = (retry * 2).min(RETRY_MAX);
                    continue;
                }
            }
            retry = RETRY_MIN;
        }
    }

    async fn list(&self, scope: &ResourceScope) -> Result<Vec<Object>, Status> {
        let mut options = ListOptions::default();
        let mut items = Vec::new();
        loop {
            let page = self.client.list(scope, &options).await?;
            items.extend(page.items);
            match page.continue_token {
                Some(token) if !token.is_empty() => options.continue_token = Some(token),
                _ => return Ok(items),
            }
        }
    }

    async fn sync_quota(&self, key: &ObjectKey) -> Result<(), SyncError> {
        let Some(object) = self.quotas.get_key(key) else {
            return Ok(());
        };
        let quota = Quota::from_json(&object.bytes)?;
        let hard = quota.spec.hard.clone().unwrap_or_default();
        let mut listed = Vec::new();
        for resource in self.limited(std::slice::from_ref(&quota)) {
            let scope = ResourceScope::namespaced(resource.gvr.clone(), &*key.namespace);
            listed.push(Listed {
                evaluator: self.evaluator(&resource),
                objects: self.list(&scope).await.map_err(|e| e.message),
            });
        }
        let (usage, errors) =
            calculate_usage(&hard, &quota.scope_requirements(), &listed, self.now());
        if let Some(status) = next_status(&quota, usage) {
            let mut updated: Value = serde_json::from_slice(&object.bytes)?;
            updated["status"] = serde_json::to_value(&status)?;
            let target =
                ResourceRef::namespaced(RESOURCE_QUOTAS.clone(), &*key.namespace, &*key.name)
                    .subresource("status");
            self.client
                .update(
                    &target,
                    Bytes::from(serde_json::to_vec(&updated)?),
                    &WriteOptions::default(),
                )
                .await?;
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(SyncError::Usage(errors))
        }
    }
}

#[cfg(test)]
mod tests;
