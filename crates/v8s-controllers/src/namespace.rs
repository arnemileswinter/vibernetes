//! Namespace lifecycle: empties a namespace marked for deletion, pods first, reports progress
//! in its status conditions and then removes the `kubernetes` finalizer.

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Namespace, NamespaceCondition, Pod};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time as MetaTime;
use k8s_openapi::jiff::Timestamp;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::{RateLimit, WorkQueue};
use v8s_api::client::{
    BoxFuture, Client, DeleteOptions, ListOptions, Object, PropagationPolicy, WriteOptions,
};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::status::Status;
use v8s_api::time::Time;

use crate::discovery::{ApiResource, Discovery, Verbs};
use crate::framework::{Clock, Context, Error, Informer, Reconciler, rewritten};

const NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");
const PODS: GroupVersionResource = GroupVersionResource::from_static("", "v1", "pods");

const FINALIZER: &str = "kubernetes";

/// How long after a namespace is marked for deletion its content is first touched, so that
/// caches of admission have seen the mark and nothing new is created behind the sweep.
const DELETION_GRACE: Duration = Duration::from_secs(5);

/// Requeue estimate for content that only waits for its own finalizers.
const FINALIZER_ESTIMATE_SECONDS: i64 = 15;

const DISCOVERY_FAILURE: &str = "NamespaceDeletionDiscoveryFailure";
const GV_PARSING_FAILURE: &str = "NamespaceDeletionGroupVersionParsingFailure";
const CONTENT_FAILURE: &str = "NamespaceDeletionContentFailure";
const CONTENT_REMAINING: &str = "NamespaceContentRemaining";
const FINALIZERS_REMAINING: &str = "NamespaceFinalizersRemaining";

/// The condition types this controller owns, with reason and message of their healthy state.
const CONDITION_TYPES: [(&str, &str, &str); 5] = [
    (
        DISCOVERY_FAILURE,
        "ResourcesDiscovered",
        "All resources successfully discovered",
    ),
    (
        GV_PARSING_FAILURE,
        "ParsedGroupVersions",
        "All legacy kube types successfully parsed",
    ),
    (
        CONTENT_FAILURE,
        "ContentDeleted",
        "All content successfully deleted, may be waiting on finalization",
    ),
    (
        CONTENT_REMAINING,
        "ContentRemoved",
        "All content successfully removed",
    ),
    (
        FINALIZERS_REMAINING,
        "ContentHasNoFinalizers",
        "All content-preserving finalizers finished",
    ),
];

/// What is left of a namespace's content after a deletion pass.
#[derive(Debug, Default, PartialEq, Eq)]
struct ContentTotals {
    remaining: BTreeMap<GroupVersionResource, usize>,
    finalizers: BTreeMap<String, usize>,
}

impl ContentTotals {
    fn add(&mut self, gvr: &GroupVersionResource, content: &ResourceContent) {
        if content.remaining == 0 {
            return;
        }
        self.remaining.insert(gvr.clone(), content.remaining);
        for (finalizer, count) in &content.finalizers {
            *self.finalizers.entry(finalizer.clone()).or_default() += count;
        }
    }
}

/// The outcome of deleting one resource's objects in a namespace.
#[derive(Debug, Default, PartialEq, Eq)]
struct ResourceContent {
    estimate_seconds: i64,
    remaining: usize,
    finalizers: BTreeMap<String, usize>,
}

fn condition(type_: &str, status: &str, reason: &str, message: String) -> NamespaceCondition {
    NamespaceCondition {
        type_: type_.to_owned(),
        status: status.to_owned(),
        reason: Some(reason.to_owned()),
        message: Some(message),
        last_transition_time: None,
    }
}

/// The failing conditions one deletion pass established. `totals` is absent when the pass
/// stopped after the pods.
fn failing_conditions(
    discovery_failure: Option<&str>,
    delete_errors: &[String],
    totals: Option<&ContentTotals>,
) -> Vec<NamespaceCondition> {
    let mut conditions = Vec::new();
    if let Some(message) = discovery_failure {
        conditions.push(condition(
            DISCOVERY_FAILURE,
            "True",
            "DiscoveryFailed",
            message.to_owned(),
        ));
    }
    if let Some(totals) = totals {
        if !totals.remaining.is_empty() {
            let mut resources: Vec<String> = totals
                .remaining
                .iter()
                .filter(|(_, count)| **count > 0)
                .map(|(gvr, count)| {
                    format!(
                        "{}.{} has {count} resource instances",
                        gvr.resource, gvr.group
                    )
                })
                .collect();
            resources.sort();
            conditions.push(condition(
                CONTENT_REMAINING,
                "True",
                "SomeResourcesRemain",
                format!("Some resources are remaining: {}", resources.join(", ")),
            ));
        }
        if !totals.finalizers.is_empty() {
            let mut finalizers: Vec<String> = totals
                .finalizers
                .iter()
                .filter(|(_, count)| **count > 0)
                .map(|(finalizer, count)| format!("{finalizer} in {count} resource instances"))
                .collect();
            finalizers.sort();
            conditions.push(condition(
                FINALIZERS_REMAINING,
                "True",
                "SomeFinalizersRemain",
                format!(
                    "Some content in the namespace has finalizers remaining: {}",
                    finalizers.join(", ")
                ),
            ));
        }
    }
    if !delete_errors.is_empty() {
        let mut messages = delete_errors.to_vec();
        messages.sort();
        conditions.push(condition(
            CONTENT_FAILURE,
            "True",
            "ContentDeletionFailed",
            format!(
                "Failed to delete all resource types, {} remaining: {}",
                messages.len(),
                messages.join(", ")
            ),
        ));
    }
    conditions
}

/// Brings the owned condition types in `current` to `failing`, or to their healthy state where
/// `failing` has none. Returns whether anything changed.
fn update_conditions(
    current: &mut Vec<NamespaceCondition>,
    failing: &[NamespaceCondition],
    now: Time,
) -> bool {
    let now = MetaTime(Timestamp::from_second(now.unix()).unwrap_or(Timestamp::UNIX_EPOCH));
    let mut changed = false;
    for (type_, ok_reason, ok_message) in CONDITION_TYPES {
        let new = failing
            .iter()
            .find(|c| c.type_ == type_)
            .cloned()
            .unwrap_or_else(|| condition(type_, "False", ok_reason, ok_message.to_owned()));
        match current.iter_mut().find(|c| c.type_ == type_) {
            None => {
                current.push(NamespaceCondition {
                    last_transition_time: Some(now.clone()),
                    ..new
                });
                changed = true;
            }
            Some(old)
                if old.status != new.status
                    || old.message != new.message
                    || old.reason != new.reason =>
            {
                if old.status != new.status {
                    old.last_transition_time = Some(now.clone());
                }
                old.status = new.status;
                old.reason = new.reason;
                old.message = new.message;
                changed = true;
            }
            Some(_) => {}
        }
    }
    changed
}

/// Seconds the namespace's pods may still need to terminate gracefully: the longest grace
/// period of a pod that is not finished, or zero once the namespace has been deleting for
/// that long.
fn pod_termination_estimate(pods: &[Pod], namespace_deleted_at: Time, now: Time) -> i64 {
    let estimate = pods
        .iter()
        .filter(|pod| {
            !matches!(
                pod.status.as_ref().and_then(|s| s.phase.as_deref()),
                Some("Succeeded" | "Failed")
            )
        })
        .filter_map(|pod| pod.spec.as_ref()?.termination_grace_period_seconds)
        .fold(0, i64::max);
    if now.unix() - namespace_deleted_at.unix() >= estimate {
        0
    } else {
        estimate
    }
}

fn spec_finalizers(namespace: &Namespace) -> &[String] {
    namespace
        .spec
        .as_ref()
        .and_then(|spec| spec.finalizers.as_deref())
        .unwrap_or_default()
}

/// The body for the `finalize` subresource: the namespace with this controller's finalizer
/// taken out.
fn without_finalizer(namespace: &Namespace) -> Namespace {
    let mut finalizers: Vec<String> = spec_finalizers(namespace)
        .iter()
        .filter(|f| *f != FINALIZER)
        .cloned()
        .collect();
    finalizers.sort();
    finalizers.dedup();
    let mut spec = namespace.spec.clone().unwrap_or_default();
    spec.finalizers = Some(finalizers);
    Namespace {
        metadata: namespace.metadata.clone(),
        spec: Some(spec),
        status: None,
    }
}

#[derive(Debug, thiserror::Error)]
enum SyncError {
    #[error("some content remains in the namespace, estimate {0} seconds before it is removed")]
    ResourcesRemaining(i64),
    /// Objects were deleted and are still there, and none says why.
    #[error("{}", .0.join(", "))]
    Unexplained(Vec<String>),
    #[error("{}", .0.join(", "))]
    Failed(Vec<String>),
}

impl From<Status> for SyncError {
    fn from(status: Status) -> Self {
        Self::Failed(vec![status.message])
    }
}

fn decode<T: serde::de::DeserializeOwned>(object: &Object) -> Result<T, Status> {
    object
        .decode()
        .map_err(|e| Status::internal_error(format_args!("decoding response: {e}")))
}

fn unsupported(status: &Status) -> bool {
    status.is_method_not_supported() || status.is_not_found()
}

pub struct NamespaceController {
    client: Arc<dyn Client>,
    discovery: Arc<dyn Discovery>,
    clock: Arc<dyn Clock>,
    namespaces: Arc<Informer>,
    /// Namespace names, as keys without a namespace.
    queue: WorkQueue<ObjectKey>,
}

impl Reconciler for NamespaceController {
    fn name(&self) -> &'static str {
        "namespace-controller"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn objects(&self) -> Vec<&Arc<Informer>> {
        vec![&self.namespaces]
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            match self.sync_namespace(&key.name).await {
                Ok(()) => Ok(()),
                Err(SyncError::ResourcesRemaining(estimate)) => {
                    let wait = u64::try_from(estimate / 2 + 1).unwrap_or(1);
                    self.queue.add_after(key.clone(), Duration::from_secs(wait));
                    Ok(())
                }
                Err(error @ SyncError::Unexplained(_)) => Err(Error::Pending(error.to_string())),
                Err(error @ SyncError::Failed(_)) => Err(Error::Invalid(error.to_string())),
            }
        })
    }
}

impl NamespaceController {
    /// To be run with [`crate::framework::run_workers`].
    #[must_use]
    pub fn new(ctx: &Context, discovery: Arc<dyn Discovery>) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("namespace-controller"),
            discovery,
            clock: ctx.clock.clone(),
            namespaces: ctx.informers.informer(&NAMESPACES),
            queue: WorkQueue::new(RateLimit {
                base: Duration::from_millis(5),
                max: Duration::from_secs(60),
                qps: 10.0,
                burst: 100,
            }),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.namespaces.on_change(move |change| {
            if let Change::Added { key, new } | Change::Updated { key, new, .. } = change
                && new.meta.is_deleting()
                && let Some(controller) = weak.upgrade()
            {
                controller.queue.add_after(key.clone(), DELETION_GRACE);
            }
        });
        controller
    }

    fn now(&self) -> Time {
        Time::from_unix(self.clock.now().as_second())
    }

    async fn get(&self, name: &str) -> Result<Option<Object>, Status> {
        match self
            .client
            .get(&ResourceRef::cluster(NAMESPACES, name))
            .await
        {
            Ok(object) => Ok(Some(object)),
            Err(status) if status.is_not_found() => Ok(None),
            Err(status) => Err(status),
        }
    }

    /// Writes what `new` made of `namespace`.
    async fn update(
        &self,
        namespace: &Object,
        subresource: &str,
        new: &Namespace,
    ) -> Result<Object, Status> {
        let target =
            ResourceRef::cluster(NAMESPACES, &*namespace.meta.name).subresource(subresource);
        let body = rewritten(namespace, new)
            .map_err(|e| Status::internal_error(format_args!("encoding request: {e}")))?;
        self.client
            .update(&target, body, &WriteOptions::default())
            .await
    }

    /// Applies `write` to the namespace, fetching it again after each conflict. `None` when
    /// the namespace is gone.
    async fn retry_on_conflict(
        &self,
        mut namespace: Object,
        subresource: &str,
        change: impl Fn(&Namespace) -> Option<Namespace>,
    ) -> Result<Option<Object>, Status> {
        loop {
            let Some(changed) = change(&decode(&namespace)?) else {
                return Ok(Some(namespace));
            };
            match self.update(&namespace, subresource, &changed).await {
                Ok(object) => return Ok(Some(object)),
                Err(status) if status.is_not_found() => return Ok(None),
                Err(status) if status.is_conflict() => {
                    let Some(latest) = self.get(&namespace.meta.name).await? else {
                        return Ok(None);
                    };
                    if latest.meta.uid != namespace.meta.uid {
                        return Err(Status::internal_error(
                            "namespace uid has changed across retries",
                        ));
                    }
                    namespace = latest;
                }
                Err(status) => return Err(status),
            }
        }
    }

    async fn sync_namespace(&self, name: &str) -> Result<(), SyncError> {
        let Some(namespace) = self.get(name).await? else {
            return Ok(());
        };
        if !namespace.meta.is_deleting() {
            return Ok(());
        }
        let terminating = self
            .retry_on_conflict(namespace, "status", |namespace| {
                let phase = namespace.status.as_ref().and_then(|s| s.phase.as_deref());
                (phase != Some("Terminating")).then(|| {
                    let mut new = namespace.clone();
                    new.status.get_or_insert_default().phase = Some("Terminating".to_owned());
                    new
                })
            })
            .await?;
        let Some(mut namespace) = terminating else {
            return Ok(());
        };
        let Some(deleted_at) = namespace.meta.deletion_timestamp else {
            return Ok(());
        };
        if spec_finalizers(&decode(&namespace)?).is_empty() {
            return Ok(());
        }

        self.delete_all_content(&mut namespace, deleted_at).await?;
        self.retry_on_conflict(namespace, "finalize", |namespace| {
            Some(without_finalizer(namespace))
        })
        .await?;
        Ok(())
    }

    async fn delete_all_content(
        &self,
        namespace: &mut Object,
        deleted_at: Time,
    ) -> Result<(), SyncError> {
        let name = namespace.meta.name.clone();
        let mut errors = Vec::new();
        let mut unexplained_only = true;
        let mut delete_errors = Vec::new();
        let discovered = self.discovery.preferred_resources();
        let discovery_failure = discovered.failure_message().map(|message| {
            unexplained_only = false;
            errors.push(message.clone());
            format!(
                "Discovery failed for some groups, {} failing: {message}",
                discovered.failures.len()
            )
        });
        let (pods, others): (Vec<&ApiResource>, Vec<&ApiResource>) = discovered
            .resources
            .iter()
            .filter(|r| r.namespaced && r.verbs.contains(Verbs::DELETE))
            .partition(|r| r.gvr == PODS);

        let mut estimate = 0;
        let mut totals = ContentTotals::default();
        let mut pods_remain = false;
        for resource in pods.into_iter().chain(others) {
            if pods_remain {
                break;
            }
            let is_pods = resource.gvr == PODS;
            let content = match self.delete_resource(resource, &name, deleted_at).await {
                Ok(content) => content,
                Err((content, status)) => {
                    unexplained_only &= content.remaining > 0;
                    let message = if is_pods {
                        format!("failed to delete pods for namespace: {name}, err: {status}")
                    } else {
                        status.message.clone()
                    };
                    errors.push(message);
                    delete_errors.push(status.message);
                    content
                }
            };
            estimate = estimate.max(content.estimate_seconds);
            totals.add(&resource.gvr, &content);
            pods_remain = is_pods && content.remaining > 0;
        }

        // While pods remain nothing else was looked at, so there are no totals to report.
        let failing = failing_conditions(
            discovery_failure.as_deref(),
            &delete_errors,
            (!pods_remain).then_some(&totals),
        );
        match self.report(namespace, &failing).await {
            Ok(Some(updated)) => *namespace = updated,
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(namespace = &*name, %error, "couldn't update status condition");
            }
        }
        if !errors.is_empty() {
            return Err(if unexplained_only {
                SyncError::Unexplained(errors)
            } else {
                SyncError::Failed(errors)
            });
        }
        if estimate > 0 {
            return Err(SyncError::ResourcesRemaining(estimate));
        }
        Ok(())
    }

    /// Puts what holds the namespace back into its conditions. `None` when they say so
    /// already.
    async fn report(
        &self,
        namespace: &Object,
        failing: &[NamespaceCondition],
    ) -> Result<Option<Object>, Status> {
        let mut new: Namespace = decode(namespace)?;
        let conditions = &mut new.status.get_or_insert_default().conditions;
        if !update_conditions(conditions.get_or_insert_default(), failing, self.now()) {
            return Ok(None);
        }
        self.update(namespace, "status", &new).await.map(Some)
    }

    /// Deletes every object of `resource` in the namespace and reports what is still there.
    /// On failure the partial result carries the estimate established so far.
    async fn delete_resource(
        &self,
        resource: &ApiResource,
        namespace: &str,
        deleted_at: Time,
    ) -> Result<ResourceContent, (ResourceContent, Status)> {
        let scope = ResourceScope::namespaced(resource.gvr.clone(), namespace);
        let background = DeleteOptions {
            propagation_policy: Some(PropagationPolicy::Background),
            ..DeleteOptions::default()
        };
        let can_list = resource.verbs.contains(Verbs::LIST);
        let none = |status| (ResourceContent::default(), status);

        let estimate_seconds = if resource.gvr == PODS {
            let pods = self.list(&scope).await.map_err(none)?;
            let pods: Vec<Pod> = pods
                .iter()
                .map(decode)
                .collect::<Result<_, _>>()
                .map_err(none)?;
            pod_termination_estimate(&pods, deleted_at, self.now())
        } else {
            0
        };
        let estimated = || ResourceContent {
            estimate_seconds,
            ..ResourceContent::default()
        };
        let partial = |status| (estimated(), status);

        let mut collection_deleted = false;
        if resource.verbs.contains(Verbs::DELETE_COLLECTION) {
            match self
                .client
                .delete_collection(&scope, &ListOptions::default(), &background)
                .await
            {
                Ok(()) => collection_deleted = true,
                Err(status) if unsupported(&status) => {}
                Err(status) => return Err(partial(status)),
            }
        }
        if !collection_deleted && can_list {
            match self.list(&scope).await {
                Ok(items) => {
                    for item in items {
                        match self
                            .client
                            .delete(&scope.object(&*item.meta.name), &background)
                            .await
                        {
                            Ok(_) => {}
                            Err(status) if unsupported(&status) => {}
                            Err(status) => return Err(partial(status)),
                        }
                    }
                }
                Err(status) if unsupported(&status) => {}
                Err(status) => return Err(partial(status)),
            }
        }

        if !can_list {
            return Ok(estimated());
        }
        let items = match self.list(&scope).await {
            Ok(items) => items,
            Err(status) if unsupported(&status) => return Ok(estimated()),
            Err(status) => return Err(partial(status)),
        };
        if items.is_empty() {
            return Ok(ResourceContent::default());
        }
        let mut finalizers = BTreeMap::<String, usize>::new();
        for item in &items {
            for finalizer in &item.meta.finalizers {
                *finalizers.entry(finalizer.to_string()).or_default() += 1;
            }
        }
        if estimate_seconds != 0 {
            return Ok(ResourceContent {
                estimate_seconds,
                remaining: items.len(),
                finalizers,
            });
        }
        if !finalizers.is_empty() {
            return Ok(ResourceContent {
                estimate_seconds: FINALIZER_ESTIMATE_SECONDS,
                remaining: items.len(),
                finalizers,
            });
        }
        // Nothing explains why these are still here.
        Err((
            ResourceContent {
                estimate_seconds,
                remaining: items.len(),
                finalizers,
            },
            Status::internal_error(format_args!(
                "unexpected items still remain in namespace: {namespace} for gvr: {}",
                resource.gvr
            )),
        ))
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
}

#[cfg(test)]
mod tests;
