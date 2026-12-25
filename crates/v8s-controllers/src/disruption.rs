//! PodDisruptionBudget: how many of the pods a budget selects may be disrupted right now.
//!
//! The arithmetic is public, because pod eviction in the API server decides by it: [`budget`]
//! is what the controller writes into the status, [`check_and_decrement`] is what an eviction
//! does to it, [`can_ignore_budget`] and [`unhealthy_pod_evictable`] tell when an eviction
//! goes ahead without spending budget.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Weak};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::policy::v1::{
    PodDisruptionBudget, PodDisruptionBudgetSpec, PodDisruptionBudgetStatus,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, LabelSelector, Time};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, WriteOptions};
use v8s_api::ident::{GroupResource, GroupVersionResource, ResourceRef, parse_api_version};
use v8s_api::meta::{ObjectMeta, OwnerReference};
use v8s_api::status::{Status, StatusCause};

use crate::framework::resource::{
    DAEMON_SETS, DEPLOYMENTS, JOBS, POD_DISRUPTION_BUDGETS, PODS, REPLICA_SETS,
    REPLICATION_CONTROLLERS, STATEFUL_SETS,
};
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler, is_pod_ready,
    is_pod_terminal, pod_condition, pod_phase, selector, update_status,
};

/// How long a pod whose eviction was granted may take to get its deletion timestamp before
/// the budget stops counting it as on its way out.
pub const DELETION_TIMEOUT: SignedDuration = SignedDuration::from_mins(2);
/// More pending evictions than this in `status.disruptedPods` and no further one is granted.
pub const MAX_DISRUPTED_PODS: usize = 2000;
/// The type of the status cause every refused eviction carries.
pub const DISRUPTION_BUDGET_CAUSE: &str = "DisruptionBudget";

const DISRUPTION_ALLOWED: &str = "DisruptionAllowed";
const SUFFICIENT_PODS: &str = "SufficientPods";
const INSUFFICIENT_PODS: &str = "InsufficientPods";
const SYNC_FAILED: &str = "SyncFailed";
const DISRUPTION_TARGET: &str = "DisruptionTarget";
/// A `DisruptionTarget` condition older than this on a pod nobody is deleting is stale.
const STALE_DISRUPTION_TIMEOUT: SignedDuration = SignedDuration::from_mins(2);

/// The pods a budget expects to exist and how many of them have to stay healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PodCounts {
    pub expected: i32,
    pub desired_healthy: i32,
}

/// Whether the budget is relative to the scale of the controllers that own the pods:
/// `maxUnavailable` in any form, or `minAvailable` as a percentage.
#[must_use]
pub fn needs_scale(spec: &PodDisruptionBudgetSpec) -> bool {
    spec.max_unavailable.is_some() || matches!(spec.min_available, Some(IntOrString::String(_)))
}

/// Resolves the budget of `spec` against the number of matching pods and, where
/// [`needs_scale`] says so, the summed scale of their controllers.
///
/// # Errors
/// When a string value is not a percentage.
pub fn pod_counts(
    spec: &PodDisruptionBudgetSpec,
    matching_pods: usize,
    scale: i32,
) -> Result<PodCounts, Error> {
    let scaled = |value: &IntOrString| {
        let value = match value {
            IntOrString::Int(n) => v8s_api::intstr::IntOrString::Int(*n),
            IntOrString::String(s) => v8s_api::intstr::IntOrString::String(s.clone()),
        };
        value
            .scaled_value(scale, true)
            .map_err(|error| Error::Invalid(format!("invalid value for IntOrString: {error}")))
    };
    Ok(match (&spec.max_unavailable, &spec.min_available) {
        (Some(max_unavailable), _) => PodCounts {
            expected: scale,
            desired_healthy: (scale - scaled(max_unavailable)?).max(0),
        },
        (None, Some(IntOrString::Int(min_available))) => PodCounts {
            expected: i32::try_from(matching_pods).unwrap_or(i32::MAX),
            desired_healthy: *min_available,
        },
        (None, Some(min_available)) => PodCounts {
            expected: scale,
            desired_healthy: scaled(min_available)?,
        },
        (None, None) => PodCounts {
            expected: 0,
            desired_healthy: 0,
        },
    })
}

/// What a budget amounts to at one moment.
#[derive(Debug, Clone, PartialEq)]
pub struct Budget {
    pub status: PodDisruptionBudgetStatus,
    /// Pods whose eviction was granted more than [`DELETION_TIMEOUT`] ago and that are still
    /// not being deleted. They count as healthy again.
    pub not_deleted: Vec<String>,
    /// When the first pending eviction times out and the status has to be computed again.
    pub recheck_at: Option<Timestamp>,
}

fn pod_name(pod: &Pod) -> &str {
    pod.metadata.name.as_deref().unwrap_or_default()
}

fn is_deleting(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_some()
}

/// Sets a condition the way every Kubernetes controller does: the transition time moves only
/// when the status does.
fn set_condition(conditions: &mut Vec<Condition>, new: Condition) {
    match conditions.iter_mut().find(|c| c.type_ == new.type_) {
        None => conditions.push(new),
        Some(existing) => {
            if existing.status != new.status {
                existing.status = new.status;
                existing.last_transition_time = new.last_transition_time;
            }
            existing.reason = new.reason;
            existing.message = new.message;
            existing.observed_generation = new.observed_generation;
        }
    }
}

fn update_disruption_allowed_condition(status: &mut PodDisruptionBudgetStatus, now: Timestamp) {
    let allowed = status.disruptions_allowed > Some(0);
    let condition = Condition {
        type_: DISRUPTION_ALLOWED.into(),
        status: if allowed { "True" } else { "False" }.into(),
        reason: if allowed {
            SUFFICIENT_PODS
        } else {
            INSUFFICIENT_PODS
        }
        .into(),
        message: String::new(),
        observed_generation: status.observed_generation,
        last_transition_time: Time(now),
    };
    set_condition(status.conditions.get_or_insert_default(), condition);
}

/// The status of `pdb` given the pods its selector matches and the counts its spec resolves
/// to. Evictions recorded in the current status stay recorded until the pod is being deleted
/// or [`DELETION_TIMEOUT`] has passed; until then the pod does not count as healthy.
#[must_use]
pub fn budget(
    pdb: &PodDisruptionBudget,
    pods: &[Pod],
    counts: PodCounts,
    now: Timestamp,
) -> Budget {
    let old = pdb.status.clone().unwrap_or_default();
    let mut disrupted = BTreeMap::new();
    let mut not_deleted = Vec::new();
    let mut recheck_at: Option<Timestamp> = None;
    if let Some(recorded) = &old.disrupted_pods {
        for pod in pods.iter().filter(|pod| !is_deleting(pod)) {
            let Some(granted) = recorded.get(pod_name(pod)) else {
                continue;
            };
            let expected_deletion = granted
                .0
                .saturating_add(DELETION_TIMEOUT)
                .unwrap_or(granted.0);
            if expected_deletion < now {
                not_deleted.push(pod_name(pod).to_owned());
            } else {
                recheck_at =
                    Some(recheck_at.map_or(expected_deletion, |at| at.min(expected_deletion)));
                disrupted.insert(pod_name(pod).to_owned(), granted.clone());
            }
        }
    }

    let pending = |pod: &Pod| {
        disrupted.get(pod_name(pod)).is_some_and(|granted| {
            granted
                .0
                .saturating_add(DELETION_TIMEOUT)
                .is_ok_and(|expected_deletion| expected_deletion > now)
        })
    };
    let healthy = pods
        .iter()
        .filter(|pod| !is_deleting(pod) && !pending(pod) && is_pod_ready(pod))
        .count();
    let current_healthy = i32::try_from(healthy).unwrap_or(i32::MAX);
    let disruptions_allowed = if counts.expected <= 0 {
        0
    } else {
        current_healthy
            .saturating_sub(counts.desired_healthy)
            .max(0)
    };

    let mut status = PodDisruptionBudgetStatus {
        current_healthy: Some(current_healthy),
        desired_healthy: Some(counts.desired_healthy),
        expected_pods: Some(counts.expected),
        disruptions_allowed: Some(disruptions_allowed),
        disrupted_pods: (!disrupted.is_empty()).then_some(disrupted),
        observed_generation: Some(pdb.metadata.generation.unwrap_or_default()),
        conditions: old.conditions,
    };
    update_disruption_allowed_condition(&mut status, now);
    Budget {
        status,
        not_deleted,
        recheck_at,
    }
}

/// Whether the status `pdb` carries already says what `wanted` says, so that nothing needs
/// writing.
fn status_is_current(pdb: &PodDisruptionBudget, wanted: &PodDisruptionBudgetStatus) -> bool {
    let Some(status) = &pdb.status else {
        return false;
    };
    let generation = pdb.metadata.generation.unwrap_or_default();
    let observed = status.observed_generation.unwrap_or_default();
    let condition_current = status
        .conditions
        .iter()
        .flatten()
        .find(|c| c.type_ == DISRUPTION_ALLOWED)
        .is_some_and(|c| {
            if status.disruptions_allowed > Some(0) {
                c.status == "True" && c.reason == SUFFICIENT_PODS
            } else {
                c.status == "False" && c.reason == INSUFFICIENT_PODS
            }
        });
    let count = Option::unwrap_or_default;
    count(status.current_healthy) == count(wanted.current_healthy)
        && count(status.desired_healthy) == count(wanted.desired_healthy)
        && count(status.expected_pods) == count(wanted.expected_pods)
        && count(status.disruptions_allowed) == count(wanted.disruptions_allowed)
        && status.disrupted_pods.clone().unwrap_or_default()
            == wanted.disrupted_pods.clone().unwrap_or_default()
        && observed == generation
        && condition_current
}

/// The status of a budget whose sync failed: no disruption is allowed until it works again.
fn fail_safe(
    pdb: &PodDisruptionBudget,
    error: &Error,
    now: Timestamp,
) -> PodDisruptionBudgetStatus {
    let mut status = pdb.status.clone().unwrap_or_default();
    status.disruptions_allowed = Some(0);
    let condition = Condition {
        type_: DISRUPTION_ALLOWED.into(),
        status: "False".into(),
        reason: SYNC_FAILED.into(),
        message: error.to_string(),
        observed_generation: status.observed_generation,
        last_transition_time: Time(now),
    };
    set_condition(status.conditions.get_or_insert_default(), condition);
    status
}

/// Whether evicting `pod` needs no budget at all: it is not running, or already going.
#[must_use]
pub fn can_ignore_budget(pod: &Pod) -> bool {
    matches!(pod_phase(pod), "Succeeded" | "Failed" | "Pending") || is_deleting(pod)
}

/// Whether a pod that is not ready may be evicted without spending budget: always under
/// `unhealthyPodEvictionPolicy: AlwaysAllow`, otherwise only while the healthy pods alone
/// satisfy a budget that asks for any.
#[must_use]
pub fn unhealthy_pod_evictable(pdb: &PodDisruptionBudget) -> bool {
    let always = pdb
        .spec
        .as_ref()
        .and_then(|spec| spec.unhealthy_pod_eviction_policy.as_deref())
        == Some("AlwaysAllow");
    let (healthy, desired) = pdb.status.as_ref().map_or((0, 0), |status| {
        (
            status.current_healthy.unwrap_or_default(),
            status.desired_healthy.unwrap_or_default(),
        )
    });
    always || (healthy >= desired && desired > 0)
}

fn with_cause(mut status: Status, message: String) -> Status {
    status
        .details
        .get_or_insert_default()
        .causes
        .push(StatusCause {
            cause_type: DISRUPTION_BUDGET_CAUSE.into(),
            message,
            field: String::new(),
        });
    status
}

/// The refusal for an eviction whose budget is not settled: its status is behind its spec,
/// or it changed under the eviction. The client is to retry in ten seconds.
#[must_use]
pub fn budget_still_processed(pdb_name: &str) -> Status {
    with_cause(
        Status::too_many_requests(
            "Cannot evict pod as it would violate the pod's disruption budget.",
            10,
        ),
        format!("The disruption budget {pdb_name} is still being processed by the server."),
    )
}

/// Spends one allowed disruption of `pdb` on evicting `pod_name`: on success the status in
/// `pdb` has one disruption less and lists the pod under `disruptedPods` with `now`, and the
/// caller writes it back, retrying from a fresh read on a conflict. A dry run checks and
/// changes nothing.
///
/// # Errors
/// The `Status` the eviction fails with: 429 when the budget is exhausted or its status
/// stale, 403 when the status is unusable. Each carries a [`DISRUPTION_BUDGET_CAUSE`].
pub fn check_and_decrement(
    pdb: &mut PodDisruptionBudget,
    pod_name: &str,
    now: Timestamp,
    dry_run: bool,
) -> Result<(), Status> {
    let name = pdb.metadata.name.clone().unwrap_or_default();
    let generation = pdb.metadata.generation.unwrap_or_default();
    let status = pdb.status.get_or_insert_default();
    let allowed = status.disruptions_allowed.unwrap_or_default();
    let healthy = status.current_healthy.unwrap_or_default();
    let desired = status.desired_healthy.unwrap_or_default();
    if status.observed_generation.unwrap_or_default() < generation {
        return Err(budget_still_processed(&name));
    }
    let forbidden = |cause: &str, message: String| {
        let resource = GroupResource::new("policy", "poddisruptionbudget");
        with_cause(Status::forbidden(&resource, &name, cause), message)
    };
    if allowed < 0 {
        return Err(forbidden(
            "pdb disruptions allowed is negative",
            format!(
                "The disruption budget {name} does not allow evicting pods currently: pdb disruptions allowed is negative"
            ),
        ));
    }
    if status.disrupted_pods.as_ref().map_or(0, BTreeMap::len) > MAX_DISRUPTED_PODS {
        return Err(forbidden(
            "DisruptedPods map too big - too many evictions not confirmed by PDB controller",
            format!(
                "The disruption budget {name} does not allow evicting pods currently: too many pending evictions not confirmed by PDB controller"
            ),
        ));
    }
    if allowed == 0 {
        let condition = status
            .conditions
            .iter()
            .flatten()
            .find(|c| c.type_ == DISRUPTION_ALLOWED)
            .filter(|c| c.status == "False" && !c.message.is_empty());
        let message = match condition {
            Some(c) if c.reason == SYNC_FAILED => format!(
                "The disruption budget {name} does not allow evicting pods currently because it failed sync: {}",
                c.message
            ),
            _ if healthy <= desired => format!(
                "The disruption budget {name} needs {desired} healthy pods and has {healthy} currently"
            ),
            Some(c) => format!(
                "The disruption budget {name} does not allow evicting pods currently ({}): {}",
                c.reason, c.message
            ),
            None => format!("The disruption budget {name} does not allow evicting pods currently"),
        };
        return Err(with_cause(
            Status::too_many_requests(
                "Cannot evict pod as it would violate the pod's disruption budget.",
                0,
            ),
            message,
        ));
    }
    if dry_run {
        return Ok(());
    }
    status.disruptions_allowed = Some(allowed.saturating_sub(1));
    if allowed == 1 {
        update_disruption_allowed_condition(status, now);
    }
    status
        .disrupted_pods
        .get_or_insert_default()
        .insert(pod_name.to_owned(), Time(now));
    Ok(())
}

/// A resource that owner references of some kind point into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaleTarget {
    pub resource: GroupVersionResource,
    /// Whether the resource serves the `scale` subresource.
    pub scalable: bool,
}

/// Finds the resource behind an owner reference's `apiVersion` and `kind`. The controller
/// asks it for owners it does not cache, whose scale it reads through the API.
pub trait ScaleTargets: Send + Sync {
    fn resolve(&self, api_version: &str, kind: &str) -> Option<ScaleTarget>;
}

/// The workload kinds built into the server.
pub struct BuiltinScaleTargets;

impl ScaleTargets for BuiltinScaleTargets {
    fn resolve(&self, api_version: &str, kind: &str) -> Option<ScaleTarget> {
        let (resource, scalable) = match (api_version, kind) {
            ("apps/v1", "Deployment") => (&DEPLOYMENTS, true),
            ("apps/v1", "ReplicaSet") => (&REPLICA_SETS, true),
            ("apps/v1", "StatefulSet") => (&STATEFUL_SETS, true),
            ("v1", "ReplicationController") => (&REPLICATION_CONTROLLERS, true),
            ("apps/v1", "DaemonSet") => (&DAEMON_SETS, false),
            ("batch/v1", "Job") => (&JOBS, false),
            _ => return None,
        };
        Some(ScaleTarget {
            resource: resource.clone(),
            scalable,
        })
    }
}

/// A label selector the way Go prints one, for the one event message that includes it.
fn go_selector(selector: Option<&LabelSelector>) -> String {
    let Some(selector) = selector else {
        return "nil".into();
    };
    let mut text = String::from("&LabelSelector{MatchLabels:map[string]string{");
    // Writing to a String does not fail.
    for (key, value) in selector.match_labels.iter().flatten() {
        let _ = write!(text, "{key}: {value},");
    }
    text.push_str("},MatchExpressions:[]LabelSelectorRequirement{");
    for requirement in selector.match_expressions.iter().flatten() {
        let _ = write!(
            text,
            "LabelSelectorRequirement{{Key:{},Operator:{},Values:[{}],}},",
            requirement.key,
            requirement.operator,
            requirement.values.as_deref().unwrap_or_default().join(" ")
        );
    }
    text.push_str("},}");
    text
}

pub struct DisruptionController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    budgets: Arc<Informer>,
    pods: Arc<Informer>,
    replication_controllers: Arc<Informer>,
    replica_sets: Arc<Informer>,
    deployments: Arc<Informer>,
    stateful_sets: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    recorder: EventRecorder,
    targets: Arc<dyn ScaleTargets>,
}

fn pod_owner(meta: &ObjectMeta) -> Owner<'_> {
    Owner {
        resource: &PODS,
        api_version: "v1",
        kind: "Pod",
        meta,
    }
}

fn budget_owner(meta: &ObjectMeta) -> Owner<'_> {
    Owner {
        resource: &POD_DISRUPTION_BUDGETS,
        api_version: "policy/v1",
        kind: "PodDisruptionBudget",
        meta,
    }
}

fn group_of(reference: &OwnerReference) -> Result<&str, Error> {
    parse_api_version(&reference.api_version)
        .map(|(group, _)| group)
        .map_err(|error| Error::Invalid(error.to_string()))
}

fn replicas(object: &Object) -> Result<i32, Error> {
    let value: Value = object.decode()?;
    let replicas = value.pointer("/spec/replicas").and_then(Value::as_i64);
    Ok(replicas.map_or(1, |n| i32::try_from(n).unwrap_or(i32::MAX)))
}

impl DisruptionController {
    /// `targets` resolves the owners of pods that are none of the cached workload kinds.
    #[must_use]
    pub fn new(ctx: &Context, targets: Arc<dyn ScaleTargets>) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("disruption-controller"),
            clock: ctx.clock.clone(),
            budgets: ctx.informers.informer(&POD_DISRUPTION_BUDGETS),
            pods: ctx.informers.informer(&PODS),
            replication_controllers: ctx.informers.informer(&REPLICATION_CONTROLLERS),
            replica_sets: ctx.informers.informer(&REPLICA_SETS),
            deployments: ctx.informers.informer(&DEPLOYMENTS),
            stateful_sets: ctx.informers.informer(&STATEFUL_SETS),
            queue: WorkQueue::default(),
            recorder: ctx.recorder("controllermanager"),
            targets,
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.budgets.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.queue.add(change.key().clone());
            }
        });
        let weak = Arc::downgrade(&controller);
        controller.pods.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.on_pod_change(change);
            }
        });
        controller
    }

    /// The budgets of the pod's namespace whose selector matches it.
    fn budgets_for(&self, pod: &ObjectMeta) -> Vec<ObjectKey> {
        self.budgets
            .in_namespace(&pod.namespace)
            .iter()
            .filter(|budget| {
                budget
                    .decode::<PodDisruptionBudget>()
                    .ok()
                    .and_then(|pdb| selector(pdb.spec?.selector.as_ref()).ok())
                    .is_some_and(|selector| selector.matches(&pod.labels))
            })
            .map(ObjectKey::of)
            .collect()
    }

    fn warn_multiple_budgets(&self, pod: &ObjectMeta, budgets: &[ObjectKey]) {
        if budgets.len() <= 1 {
            return;
        }
        let mut names: Vec<String> = budgets
            .iter()
            .map(|key| format!("{:?}", key.name))
            .collect();
        names.sort();
        let message = format!(
            "Pod {:?}/{:?} matches multiple PodDisruptionBudgets [{}]. Overlapping PDBs are unsupported for eviction.",
            pod.namespace,
            pod.name,
            names.join(" ")
        );
        self.recorder.event(
            &pod_owner(pod),
            EventType::Warning,
            "MultiplePodDisruptionBudgets",
            message,
        );
    }

    fn on_pod_change(&self, change: &Change<ObjectKey>) {
        let (old, pod) = match change {
            Change::Added { new, .. } => (None, new),
            Change::Updated { old, new, .. } => (Some(old), new),
            Change::Deleted { old, .. } => (None, old),
        };
        let mut budgets = self.budgets_for(&pod.meta);
        self.warn_multiple_budgets(&pod.meta, &budgets);
        if let Some(old) = old
            && old.meta.labels != pod.meta.labels
        {
            budgets.extend(self.budgets_for(&old.meta));
        }
        for budget in budgets {
            self.queue.add(budget);
        }
    }

    /// The scale of an owner of one of the cached kinds. A ReplicaSet that a Deployment
    /// controls counts through its Deployment.
    fn cached_scale(
        &self,
        reference: &OwnerReference,
        namespace: &str,
    ) -> Result<Option<(Box<str>, i32)>, Error> {
        let group = group_of(reference)?;
        let find = |informer: &Informer, reference: &OwnerReference| {
            informer
                .get(namespace, &reference.name)
                .filter(|object| object.meta.uid == reference.uid)
        };
        let scale_of = |object: Object| Ok(Some((object.meta.uid.clone(), replicas(&object)?)));
        match (&*reference.kind, group) {
            ("ReplicationController", "") => {
                find(&self.replication_controllers, reference).map_or(Ok(None), scale_of)
            }
            ("StatefulSet", "apps") => {
                find(&self.stateful_sets, reference).map_or(Ok(None), scale_of)
            }
            ("ReplicaSet", "apps" | "extensions") => {
                let Some(replica_set) = find(&self.replica_sets, reference) else {
                    return Ok(None);
                };
                let Some(owner) = replica_set.meta.controller() else {
                    return scale_of(replica_set);
                };
                if &*owner.kind != "Deployment" {
                    return scale_of(replica_set);
                }
                if !matches!(group_of(owner)?, "apps" | "extensions") {
                    return Ok(None);
                }
                find(&self.deployments, owner).map_or(Ok(None), scale_of)
            }
            _ => Ok(None),
        }
    }

    /// The scale of any other owner, read from its `scale` subresource.
    async fn api_scale(
        &self,
        reference: &OwnerReference,
        namespace: &str,
    ) -> Result<Option<(Box<str>, i32)>, Error> {
        group_of(reference)?;
        let target = self
            .targets
            .resolve(&reference.api_version, &reference.kind)
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "no matches for kind {:?} in version {:?}",
                    reference.kind, reference.api_version
                ))
            })?;
        let scale = ResourceRef::namespaced(target.resource.clone(), namespace, &*reference.name)
            .subresource("scale");
        match self.client.get(&scale).await {
            Ok(scale) if scale.meta.uid != reference.uid => Ok(None),
            Ok(scale) => {
                let value: Value = scale.decode()?;
                let replicas = value.pointer("/spec/replicas").and_then(Value::as_i64);
                let replicas = i32::try_from(replicas.unwrap_or(0)).unwrap_or(i32::MAX);
                Ok(Some((scale.meta.uid.clone(), replicas)))
            }
            Err(status) if status.is_not_found() => {
                if target.scalable {
                    Ok(None)
                } else {
                    Err(Error::Invalid(format!(
                        "{} does not implement the scale subresource",
                        target.resource.group_resource()
                    )))
                }
            }
            Err(status) => Err(status.into()),
        }
    }

    /// The summed scale of the controllers of `pods`, and the pods that have none.
    async fn expected_scale(&self, pods: &[Object]) -> Result<(i32, Vec<String>), Error> {
        let mut scales: BTreeMap<Box<str>, i32> = BTreeMap::new();
        let mut unmanaged = Vec::new();
        for pod in pods {
            let Some(reference) = pod.meta.controller() else {
                unmanaged.push(pod.meta.name.to_string());
                continue;
            };
            if scales.contains_key(&reference.uid) {
                continue;
            }
            let found = match self.cached_scale(reference, &pod.meta.namespace)? {
                Some(found) => Some(found),
                None => self.api_scale(reference, &pod.meta.namespace).await?,
            };
            let Some((uid, scale)) = found else {
                return Err(Error::Invalid(format!(
                    "found no controllers for pod {:?}",
                    pod.meta.name
                )));
            };
            scales.insert(uid, scale);
        }
        Ok((scales.values().sum(), unmanaged))
    }

    async fn write_status(
        &self,
        object: &Object,
        pdb: &PodDisruptionBudget,
        status: &PodDisruptionBudgetStatus,
    ) -> Result<(), Error> {
        if pdb.status.as_ref() == Some(status) {
            return Ok(());
        }
        update_status(&*self.client, &POD_DISRUPTION_BUDGETS, object, status).await?;
        Ok(())
    }

    async fn try_sync(&self, object: &Object, pdb: &PodDisruptionBudget) -> Result<(), Error> {
        let owner = budget_owner(&object.meta);
        let spec = pdb.spec.clone().unwrap_or_default();
        let selector = selector(spec.selector.as_ref()).inspect_err(|error| {
            self.recorder.event(
                &owner,
                EventType::Warning,
                "NoPods",
                format!("Failed to get pods: {error}"),
            );
        })?;
        let objects = self.pods.select(&object.meta.namespace, &selector);
        let pods = objects
            .iter()
            .map(Object::decode)
            .collect::<Result<Vec<Pod>, _>>()?;
        if pods.is_empty() {
            self.recorder.event(
                &owner,
                EventType::Normal,
                "NoPods",
                "No matching pods found",
            );
        }

        let counted = async {
            let (scale, unmanaged) = if needs_scale(&spec) {
                self.expected_scale(&objects).await?
            } else {
                (0, Vec::new())
            };
            Ok::<_, Error>((pod_counts(&spec, pods.len(), scale)?, unmanaged))
        };
        let (counts, unmanaged) = counted.await.inspect_err(|error| {
            self.recorder.event(
                &owner,
                EventType::Warning,
                "CalculateExpectedPodCountFailed",
                format!("Failed to calculate the number of expected pods: {error}"),
            );
        })?;
        if !unmanaged.is_empty() {
            self.recorder.event(
                &owner,
                EventType::Warning,
                "UnmanagedPods",
                format!(
                    "Pods selected by this PodDisruptionBudget (selector: {}) were found to be unmanaged. As a result, the status of the PDB cannot be calculated correctly, which may result in undefined behavior. To account for these pods please set \".spec.minAvailable\" field of the PDB to an integer value.",
                    go_selector(spec.selector.as_ref())
                ),
            );
        }

        let now = self.clock.now();
        let budget = budget(pdb, &pods, counts, now);
        for name in &budget.not_deleted {
            if let Some(pod) = objects.iter().find(|pod| &*pod.meta.name == name) {
                let namespace = &object.meta.namespace;
                self.recorder.event(
                    &pod_owner(&pod.meta),
                    EventType::Warning,
                    "NotDeleted",
                    format!(
                        "Pod was expected by PDB {namespace}/{namespace} to be deleted but it wasn't"
                    ),
                );
            }
        }
        if !status_is_current(pdb, &budget.status) {
            self.write_status(object, pdb, &budget.status).await?;
        }
        if let Some(at) = budget.recheck_at {
            // An eviction stays pending through the instant it times out.
            let wait = Duration::try_from(at.duration_since(now)).unwrap_or(Duration::ZERO);
            self.queue
                .add_after(ObjectKey::of(object), wait + Duration::from_millis(1));
        }
        Ok(())
    }

    async fn sync_key(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.budgets.get_key(key) else {
            return Ok(());
        };
        let pdb: PodDisruptionBudget = object.decode()?;
        match self.try_sync(&object, &pdb).await {
            Ok(()) => Ok(()),
            Err(Error::Api(status)) if status.is_conflict() => Err(Error::Api(status)),
            Err(error) => {
                tracing::warn!(budget = %key, %error, "PodDisruptionBudget not synced");
                let status = fail_safe(&pdb, &error, self.clock.now());
                self.write_status(&object, &pdb, &status).await
            }
        }
    }
}

impl Reconciler for DisruptionController {
    fn name(&self) -> &'static str {
        "disruption"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_key(key))
    }
}

/// How long until a pod's `DisruptionTarget` condition is stale, if it has one that can go
/// stale: the pod is neither being deleted nor finished, and the kubelet did not set it.
fn stale_disruption_wait(pod: &Pod, now: Timestamp) -> Option<SignedDuration> {
    if is_deleting(pod) || is_pod_terminal(pod) {
        return None;
    }
    let condition = pod_condition(pod, DISRUPTION_TARGET)
        .filter(|c| c.status == "True" && c.reason.as_deref() != Some("TerminationByKubelet"))?;
    let since = condition
        .last_transition_time
        .as_ref()
        .map_or(Timestamp::UNIX_EPOCH, |time| time.0);
    Some((STALE_DISRUPTION_TIMEOUT - now.duration_since(since)).max(SignedDuration::ZERO))
}

/// Resets `DisruptionTarget` conditions that announced a disruption which never came: the
/// pod is still there two minutes later and nobody is deleting it.
pub struct StaleDisruptionCleaner {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    pods: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
}

impl StaleDisruptionCleaner {
    #[must_use]
    pub fn new(ctx: &Context) -> Arc<Self> {
        let cleaner = Arc::new(Self {
            client: ctx.client_for("disruption-controller"),
            clock: ctx.clock.clone(),
            pods: ctx.informers.informer(&PODS),
            queue: WorkQueue::default(),
        });
        let weak: Weak<Self> = Arc::downgrade(&cleaner);
        cleaner.pods.on_change(move |change| {
            let (Change::Added { new, .. } | Change::Updated { new, .. }) = change else {
                return;
            };
            if let Some(cleaner) = weak.upgrade() {
                cleaner.enqueue_if_stale(new);
            }
        });
        cleaner
    }

    fn enqueue_if_stale(&self, object: &Object) {
        // Cheap test first: most pods carry no such condition.
        if object.meta.is_deleting() {
            return;
        }
        let Ok(pod) = object.decode::<Pod>() else {
            return;
        };
        if let Some(wait) = stale_disruption_wait(&pod, self.clock.now()) {
            let wait = Duration::try_from(wait).unwrap_or(Duration::ZERO);
            self.queue.add_after(ObjectKey::of(object), wait);
        }
    }

    async fn sync_key(&self, key: &ObjectKey) -> Result<(), Error> {
        let Some(object) = self.pods.get_key(key) else {
            return Ok(());
        };
        let now = self.clock.now();
        match stale_disruption_wait(&object.decode()?, now) {
            None => return Ok(()),
            Some(wait) if !wait.is_zero() => {
                self.enqueue_if_stale(&object);
                return Ok(());
            }
            Some(_) => {}
        }
        let mut body: Value = object.decode()?;
        let generation = object.meta.generation;
        if let Some(conditions) = body
            .pointer_mut("/status/conditions")
            .and_then(Value::as_array_mut)
            && let Some(condition) = conditions
                .iter_mut()
                .find(|c| c["type"] == DISRUPTION_TARGET)
        {
            *condition = json!({
                "type": DISRUPTION_TARGET,
                "status": "False",
                "lastProbeTime": null,
                "lastTransitionTime": Time(now),
            });
            if generation != 0 {
                condition["observedGeneration"] = json!(generation);
            }
        }
        let target = pod_owner(&object.meta).target().subresource("status");
        self.client
            .update(
                &target,
                bytes::Bytes::from(body.to_string()),
                &WriteOptions::default(),
            )
            .await?;
        Ok(())
    }
}

impl Reconciler for StaleDisruptionCleaner {
    fn name(&self) -> &'static str {
        "stale-pod-disruption"
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(self.sync_key(key))
    }
}

#[cfg(test)]
mod tests;
