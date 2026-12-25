//! ResourceQuota: keeps `status.hard` and `status.used` of every quota current.
//!
//! Admission charges a quota when an object is created; this controller is what lowers the
//! usage again. It recalculates a quota when the quota changes, when an object of a resource
//! it limits is deleted or changes in a way that frees usage, and periodically.

pub mod evaluator;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinSet;
use v8s_api::client::cache::{Change, ObjectKey, Store, reflect};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{
    Client, ListOptions, ListWatch, ListWatchEvent, ListWatchOptions, Object, WriteOptions,
};
use v8s_api::ident::{GroupResource, GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_api::time::Time;
use v8s_api::value::Value;

use self::evaluator::{
    Evaluator, EvaluatorError, Quota, QuotaStatus, ResourceList, ScopeRequirement, add, difference,
    equals, intersection, limited_resources, mask, resource_names,
};
use crate::Now;
use crate::discovery::{ApiResource, Discovery, Verbs};

const RESOURCE_QUOTAS: GroupVersionResource =
    GroupVersionResource::from_static("", "v1", "resourcequotas");

/// How often every quota is recalculated whatever happened. Usage that ends with the passing
/// of time alone, a deleted pod outliving its grace period, is only noticed here.
const FULL_RESYNC: Duration = Duration::from_secs(300);

/// How often the set of watched resources is checked against discovery, so that quotas on
/// resources that appear later start to be replenished.
const DISCOVERY_RESYNC: Duration = Duration::from_secs(30);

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

fn namespace_range(namespace: &str) -> std::ops::Range<ObjectKey> {
    ObjectKey::new(namespace, "")..ObjectKey::new(&format!("{namespace}\0"), "")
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

pub struct ResourceQuotaController {
    client: Arc<dyn Client>,
    discovery: Arc<dyn Discovery>,
    now: Now,
    queue: WorkQueue<ObjectKey>,
    quotas: Store<ObjectKey>,
    /// Signalled when the set of limited resources may have changed.
    limits_changed: Notify,
}

impl ResourceQuotaController {
    #[must_use]
    pub fn new(client: Arc<dyn Client>, discovery: Arc<dyn Discovery>, now: Now) -> Self {
        Self {
            client,
            discovery,
            now,
            queue: WorkQueue::default(),
            quotas: Store::default(),
            limits_changed: Notify::new(),
        }
    }

    /// Runs until dropped.
    pub async fn run(self: Arc<Self>) {
        // The reflector waits when the channel is full, so the size only bounds memory.
        let (changes, mut changed) = mpsc::channel(64);
        let source = ListWatch::new(
            self.client.clone(),
            ResourceScope::all(RESOURCE_QUOTAS),
            ListWatchOptions::default(),
        );
        let reflecting = reflect(source, &self.quotas, changes);
        let enqueueing = async {
            while let Some(change) = changed.recv().await {
                self.quota_changed(&change);
            }
        };
        let resyncing = async {
            loop {
                tokio::time::sleep(FULL_RESYNC).await;
                for quota in self.quotas.list() {
                    self.queue.add(ObjectKey::of(&quota));
                }
            }
        };
        let working = async {
            self.quotas.wait_synced().await;
            while let Some(key) = self.queue.get().await {
                match self.sync(&key).await {
                    Ok(()) => self.queue.forget(&key),
                    Err(error) => {
                        tracing::warn!(quota = %key, %error, "syncing resource quota failed");
                        self.queue.add_rate_limited(key.clone());
                    }
                }
                self.queue.done(&key);
            }
        };
        tokio::join!(
            reflecting,
            enqueueing,
            resyncing,
            working,
            self.clone().run_monitors()
        );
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
        for object in self.quotas.range(namespace_range(namespace)) {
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
            limited.extend(limited_resources(&names));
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

    /// Keeps one watch per limited resource, so that deletions and usage-freeing updates
    /// replenish quotas at once. Quotas themselves are watched by [`Self::run`].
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
                running
                    .entry(gvr)
                    .or_insert_with(|| tasks.spawn(self.clone().monitor(resource)));
            }
            while tasks.try_join_next().is_some() {}
            tokio::select! {
                () = self.limits_changed.notified() => {}
                () = tokio::time::sleep(DISCOVERY_RESYNC) => {}
            }
        }
    }

    async fn monitor(self: Arc<Self>, resource: ApiResource) {
        let evaluator = Evaluator::for_resource(&resource.gvr.group_resource());
        // Only resources charged by content need the previous state of an object.
        let store = evaluator
            .charges_by_content()
            .then(Store::<ObjectKey>::default);
        let mut source = ListWatch::new(
            self.client.clone(),
            ResourceScope::all(resource.gvr.clone()),
            ListWatchOptions::default(),
        );
        let mut listed = false;
        let mut retry = RETRY_MIN;
        loop {
            match source.next().await {
                Ok(ListWatchEvent::Replace(objects)) => {
                    if let Some(store) = &store {
                        store.replace(objects);
                    }
                    // Deletions between two lists went unseen.
                    if listed {
                        for quota in self.quotas.list() {
                            self.replenish(&evaluator, &quota.meta.namespace);
                        }
                    }
                    listed = true;
                }
                Ok(ListWatchEvent::Apply(object)) => {
                    let Some(store) = &store else { continue };
                    if let Change::Updated { old, new, .. } = store.apply(object)
                        && evaluator.requires_replenish(&old.bytes, &new.bytes, (self.now)())
                    {
                        self.replenish(&evaluator, &new.meta.namespace);
                    }
                }
                Ok(ListWatchEvent::Delete(object)) => {
                    if let Some(store) = &store {
                        store.delete(&object);
                    }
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

    async fn sync(&self, key: &ObjectKey) -> Result<(), SyncError> {
        let Some(object) = self.quotas.get(key) else {
            return Ok(());
        };
        let quota = Quota::from_json(&object.bytes)?;
        let hard = quota.spec.hard.clone().unwrap_or_default();
        let mut listed = Vec::new();
        for resource in self.limited(std::slice::from_ref(&quota)) {
            let scope = ResourceScope::namespaced(resource.gvr.clone(), &*key.namespace);
            listed.push(Listed {
                evaluator: Evaluator::for_resource(&resource.gvr.group_resource()),
                objects: self.list(&scope).await.map_err(|e| e.message),
            });
        }
        let (usage, errors) =
            calculate_usage(&hard, &quota.scope_requirements(), &listed, (self.now)());
        if let Some(status) = next_status(&quota, usage) {
            let mut updated: Value = serde_json::from_slice(&object.bytes)?;
            updated["status"] = serde_json::to_value(&status)?;
            let target = ResourceRef::namespaced(RESOURCE_QUOTAS, &*key.namespace, &*key.name)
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
