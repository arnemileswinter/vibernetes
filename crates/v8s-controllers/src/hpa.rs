//! Horizontal pod autoscaler: keeps the replica count of a scale target where its metrics
//! ask for it, within the bounds and at the pace its spec allows.
//!
//! Resource metrics come from [`ResourceMetrics`], custom and external metrics from the
//! APIs of those names behind [`AggregatedApi`]; the target is read and written through
//! its `scale` subresource.

mod calculator;
mod metrics;
pub mod monitor;
mod normalize;
#[cfg(test)]
mod tables;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use k8s_openapi::api::autoscaling::v2::{
    ContainerResourceMetricStatus, CrossVersionObjectReference, ExternalMetricStatus,
    HorizontalPodAutoscaler, HorizontalPodAutoscalerCondition, HorizontalPodAutoscalerSpec,
    HorizontalPodAutoscalerStatus, MetricIdentifier, MetricSpec, MetricStatus, MetricTarget,
    MetricValueStatus, ObjectMetricStatus, PodsMetricStatus, ResourceMetricSource,
    ResourceMetricStatus,
};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::apimachinery::pkg::api::resource::Quantity as ApiQuantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, Time};
use k8s_openapi::jiff::Timestamp;
use serde_json::Value;
use tokio::time::Instant;
use v8s_api::client::cache::{Change, ObjectKey};
use v8s_api::client::queue::WorkQueue;
use v8s_api::client::{BoxFuture, Client, Object, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceRef, parse_api_version};
use v8s_api::quantity::{Format, Quantity};
use v8s_api::selector::labels::Selector;

use self::calculator::{ExternalSelector, ReplicaCalculator, Target, Tolerances};
pub use self::metrics::{
    AggregatedApi, ContainerMetrics, NoAggregatedApi, PodMetrics, ResourceMetrics,
};
use self::metrics::{Described, MetricsClient};
use self::monitor::Action;
use self::normalize::{History, Proposal, Rules, convert_desired_replicas};
use crate::discovery::Discovery;
use crate::framework::resource::PODS;
use crate::framework::{
    Clock, Context, Error, EventRecorder, EventType, Informer, Owner, Reconciler, selector,
    update_status,
};

pub static HORIZONTAL_POD_AUTOSCALERS: GroupVersionResource =
    GroupVersionResource::from_static("autoscaling", "v2", "horizontalpodautoscalers");

const COMPONENT: &str = "horizontal-pod-autoscaler";
/// Writes of a scale that lost against another writer are repeated this often.
const SCALE_ATTEMPTS: usize = 5;
const SCALE_RETRY_DELAY: Duration = Duration::from_millis(10);
/// The CPU utilization target of an autoscaler without metrics.
const DEFAULT_CPU_UTILIZATION: i32 = 80;

#[derive(Debug, Clone, PartialEq)]
pub struct HpaConfig {
    /// How often each autoscaler is evaluated.
    pub sync_period: Duration,
    /// How long a higher recommendation holds back scaling down, where the autoscaler's
    /// behavior does not say.
    pub downscale_stabilization: Duration,
    /// How far usage may be from the target without a change of scale, as a fraction,
    /// where the autoscaler's behavior does not say.
    pub tolerance: f64,
    /// After a pod's start, the time its CPU samples are distrusted.
    pub cpu_initialization_period: Duration,
    /// After a pod's start, the time in which not being ready means never having been.
    pub initial_readiness_delay: Duration,
}

impl Default for HpaConfig {
    fn default() -> Self {
        Self {
            sync_period: Duration::from_secs(15),
            downscale_stabilization: Duration::from_secs(300),
            tolerance: 0.1,
            cpu_initialization_period: Duration::from_secs(300),
            initial_readiness_delay: Duration::from_secs(30),
        }
    }
}

pub struct HorizontalPodAutoscalerController {
    client: Arc<dyn Client>,
    clock: Arc<dyn Clock>,
    recorder: EventRecorder,
    discovery: Arc<dyn Discovery>,
    autoscalers: Arc<Informer>,
    pods: Arc<Informer>,
    queue: WorkQueue<ObjectKey>,
    calculator: ReplicaCalculator,
    config: HpaConfig,
    histories: Mutex<HashMap<ObjectKey, History>>,
    /// The pod selector of each known autoscaler, to tell when two claim the same pods.
    selectors: Mutex<HashMap<ObjectKey, Selector>>,
}

/// Why an evaluation, or one metric of it, failed.
#[derive(Debug, Clone, thiserror::Error)]
enum Failure {
    /// The spec names something that cannot exist.
    #[error("{0}")]
    Spec(String),
    #[error("{0}")]
    Internal(String),
}

impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self::Internal(error)
    }
}

impl Failure {
    /// The same failure as told by whoever ran into it.
    fn told(self, tell: impl FnOnce(&str) -> String) -> Self {
        match self {
            Self::Spec(error) => Self::Spec(tell(&error)),
            Self::Internal(error) => Self::Internal(tell(&error)),
        }
    }
}

/// A metric that could not be turned into a replica count.
struct MetricFailure {
    reason: &'static str,
    /// What the event and the condition say.
    cause: String,
    error: Failure,
}

impl MetricFailure {
    fn new(reason: &'static str, cause: String, error: impl Into<Failure>) -> Self {
        Self {
            reason,
            cause,
            error: error.into(),
        }
    }
}

struct MetricProposal {
    replicas: i32,
    /// How the metric is named in conditions and events.
    metric: String,
    status: MetricStatus,
}

/// The `scale` subresource of the target.
struct Scale {
    target: ResourceRef,
    body: Value,
    spec_replicas: i32,
    status_replicas: i32,
    selector: String,
}

/// One evaluation of one autoscaler.
struct Run<'a> {
    object: &'a Object,
    key: &'a ObjectKey,
    spec: &'a HorizontalPodAutoscalerSpec,
    status: HorizontalPodAutoscalerStatus,
    now: Timestamp,
    tolerances: Tolerances,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn set_condition(
    status: &mut HorizontalPodAutoscalerStatus,
    now: Timestamp,
    condition_type: &str,
    value: &str,
    reason: &str,
    message: impl Into<String>,
) {
    let conditions = status.conditions.get_or_insert_default();
    let index = conditions
        .iter()
        .position(|c| c.type_ == condition_type)
        .unwrap_or_else(|| {
            conditions.push(HorizontalPodAutoscalerCondition {
                type_: condition_type.to_owned(),
                ..HorizontalPodAutoscalerCondition::default()
            });
            conditions.len() - 1
        });
    if let Some(condition) = conditions.get_mut(index) {
        if condition.status != value {
            condition.last_transition_time = Some(Time(now));
        }
        value.clone_into(&mut condition.status);
        condition.reason = Some(reason.to_owned());
        condition.message = Some(message.into());
    }
}

fn milli(quantity: &ApiQuantity) -> Result<i64, String> {
    quantity
        .0
        .parse::<Quantity>()
        .map(|quantity| quantity.milli_value())
        .map_err(|error| format!("invalid quantity {:?}: {error}", quantity.0))
}

fn milli_quantity(value: i64, format: Format) -> ApiQuantity {
    ApiQuantity(Quantity::new_milli(value, format).to_string())
}

/// Memory is reported in bytes with binary suffixes, as the resource metrics API does;
/// everything else in thousandths.
fn resource_quantity(resource: &str, value: i64) -> ApiQuantity {
    let format = if resource == "memory" {
        Format::BinarySI
    } else {
        Format::DecimalSI
    };
    milli_quantity(value, format)
}

/// A label selector as upstream messages spell one.
fn selector_text(selector: Option<&LabelSelector>) -> String {
    let Some(selector) = selector else {
        return "nil".to_owned();
    };
    let mut text = "&LabelSelector{MatchLabels:map[string]string{".to_owned();
    for (key, value) in selector.match_labels.iter().flatten() {
        let _ = write!(text, "{key}: {value},");
    }
    text.push_str("},MatchExpressions:[]LabelSelectorRequirement{");
    for requirement in selector.match_expressions.iter().flatten() {
        let values = requirement.values.as_deref().unwrap_or_default().join(" ");
        let _ = write!(
            text,
            "LabelSelectorRequirement{{Key:{},Operator:{},Values:[{values}],}},",
            requirement.key, requirement.operator
        );
    }
    text.push_str("},}");
    text
}

fn metric_identifier(metric: &MetricIdentifier) -> MetricIdentifier {
    MetricIdentifier {
        name: metric.name.clone(),
        selector: metric.selector.clone(),
    }
}

fn default_metrics() -> Vec<MetricSpec> {
    vec![MetricSpec {
        type_: "Resource".to_owned(),
        resource: Some(ResourceMetricSource {
            name: "cpu".to_owned(),
            target: MetricTarget {
                type_: "Utilization".to_owned(),
                average_utilization: Some(DEFAULT_CPU_UTILIZATION),
                ..MetricTarget::default()
            },
        }),
        ..MetricSpec::default()
    }]
}

impl HorizontalPodAutoscalerController {
    #[must_use]
    pub fn new(
        ctx: &Context,
        discovery: Arc<dyn Discovery>,
        resource_metrics: Arc<dyn ResourceMetrics>,
        aggregated: Arc<dyn AggregatedApi>,
        config: HpaConfig,
    ) -> Arc<Self> {
        let controller = Arc::new(Self {
            client: ctx.client_for("horizontal-pod-autoscaler"),
            clock: ctx.clock.clone(),
            recorder: ctx.recorder(COMPONENT),
            discovery,
            autoscalers: ctx.informers.informer(&HORIZONTAL_POD_AUTOSCALERS),
            pods: ctx.informers.informer(&PODS),
            queue: WorkQueue::default(),
            calculator: ReplicaCalculator {
                metrics: MetricsClient {
                    resource: resource_metrics,
                    aggregated,
                },
                cpu_initialization_period: config.cpu_initialization_period,
                initial_readiness_delay: config.initial_readiness_delay,
            },
            config,
            histories: Mutex::new(HashMap::new()),
            selectors: Mutex::new(HashMap::new()),
        });
        let weak: Weak<Self> = Arc::downgrade(&controller);
        controller.autoscalers.on_change(move |change| {
            if let Some(controller) = weak.upgrade() {
                controller.changed(change);
            }
        });
        controller
    }

    /// A new autoscaler and one whose spec changed are evaluated at once; any other
    /// change, the controller's own status writes among them, only makes sure the next
    /// evaluation is scheduled.
    fn changed(&self, change: &Change<ObjectKey>) {
        match change {
            Change::Added { key, .. } => self.enqueue(key),
            // Another autoscaler under the same name starts without the history of the
            // one it replaced.
            Change::Updated { key, old, new } if old.meta.uid != new.meta.uid => {
                lock(&self.histories).remove(key);
                self.enqueue(key);
            }
            Change::Updated { key, old, new } if old.meta.generation != new.meta.generation => {
                self.enqueue(key);
            }
            Change::Updated { key, .. } => {
                self.queue.add_after(key.clone(), self.config.sync_period);
            }
            Change::Deleted { key, .. } => {
                self.queue.forget(key);
                lock(&self.selectors).remove(key);
                lock(&self.histories).remove(key);
            }
        }
    }

    fn enqueue(&self, key: &ObjectKey) {
        lock(&self.selectors)
            .entry(key.clone())
            .or_insert_with(Selector::nothing);
        self.queue.add(key.clone());
    }

    fn event(&self, object: &Object, event_type: EventType, reason: &str, message: &str) {
        let owner = Owner {
            resource: &HORIZONTAL_POD_AUTOSCALERS,
            api_version: "autoscaling/v2",
            kind: "HorizontalPodAutoscaler",
            meta: &object.meta,
        };
        self.recorder.event(&owner, event_type, reason, message);
    }

    /// The resources that serve `kind` of the group in `api_version`.
    fn resources(
        &self,
        api_version: &str,
        kind: &str,
    ) -> Result<Vec<GroupVersionResource>, String> {
        let (group, _) = parse_api_version(api_version).map_err(|error| error.to_string())?;
        let discovered = self.discovery.preferred_resources();
        let found: Vec<_> = discovered
            .resources
            .into_iter()
            .filter(|resource| &*resource.gvr.group == group && &*resource.kind == kind)
            .map(|resource| resource.gvr)
            .collect();
        if found.is_empty() {
            return Err(format!("no matches for kind {kind:?} in group {group:?}"));
        }
        Ok(found)
    }

    /// Reads the target's scale. The error is the message for the event and the
    /// condition, and what the evaluation fails with.
    async fn scale(
        &self,
        namespace: &str,
        target: &CrossVersionObjectReference,
        reference: &str,
    ) -> Result<Scale, (String, Failure)> {
        let api_version = target.api_version.as_deref().unwrap_or_default();
        if let Err(error) = parse_api_version(api_version) {
            return Err((
                error.to_string(),
                Failure::Spec(format!(
                    "invalid API version in scale target reference: {error}"
                )),
            ));
        }
        let resources = self.resources(api_version, &target.kind).map_err(|error| {
            let failure =
                format!("unable to determine resource for scale target reference: {error}");
            (error, Failure::from(failure))
        })?;
        let mut first = None;
        for resource in resources {
            let target =
                ResourceRef::namespaced(resource, namespace, &*target.name).subresource("scale");
            match self.client.get(&target).await {
                Ok(scale) => {
                    return read_scale(target, &scale).map_err(|error| {
                        let failure =
                            format!("failed to query scale subresource for {reference}: {error}");
                        (error, Failure::from(failure))
                    });
                }
                Err(status) => {
                    first.get_or_insert(status.message);
                }
            }
        }
        let error = first.unwrap_or_else(|| "unrecognized resource".to_owned());
        let failure = format!("failed to query scale subresource for {reference}: {error}");
        Err((error, Failure::from(failure)))
    }

    /// Writes `replicas` to the target's scale, again from a fresh read when another
    /// writer was faster.
    async fn rescale(&self, scale: &mut Scale, replicas: i32) -> Result<(), String> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            scale.body["spec"]["replicas"] = replicas.into();
            let body = Bytes::from(scale.body.to_string());
            let Err(error) = self
                .client
                .update(&scale.target, body, &WriteOptions::default())
                .await
            else {
                return Ok(());
            };
            match self.client.get(&scale.target).await {
                Ok(latest) => {
                    if let Ok(latest) = read_scale(scale.target.clone(), &latest) {
                        *scale = latest;
                    }
                }
                Err(status) => {
                    tracing::warn!(scale = %scale.target.name, error = %status.message, "reading the scale again after a failed update");
                }
            }
            if !error.is_conflict() || attempt >= SCALE_ATTEMPTS {
                return Err(error.message);
            }
            tokio::time::sleep(SCALE_RETRY_DELAY).await;
        }
    }

    async fn update_status_if_needed(
        &self,
        object: &Object,
        original: &HorizontalPodAutoscalerStatus,
        status: &HorizontalPodAutoscalerStatus,
    ) -> Result<(), String> {
        if original == status {
            return Ok(());
        }
        match update_status(&*self.client, &HORIZONTAL_POD_AUTOSCALERS, object, status).await {
            Ok(_) => Ok(()),
            Err(error) => {
                let error = match error {
                    Error::Api(status) => status.message,
                    other => other.to_string(),
                };
                self.event(object, EventType::Warning, "FailedUpdateStatus", &error);
                Err(format!(
                    "failed to update status for {}: {error}",
                    object.meta.name
                ))
            }
        }
    }

    /// Returns whether the autoscaler is gone.
    async fn reconcile_key(&self, key: &ObjectKey) -> (bool, Result<(), Failure>) {
        let Some(object) = self.autoscalers.get_key(key) else {
            lock(&self.histories).remove(key);
            return (true, Ok(()));
        };
        let started = Instant::now();
        let mut action = Action::None;
        let result = self.reconcile(key, &object, &mut action).await;
        monitor::reconciled(action, result.as_ref().err(), started.elapsed());
        (false, result)
    }

    async fn reconcile(
        &self,
        key: &ObjectKey,
        object: &Object,
        action: &mut Action,
    ) -> Result<(), Failure> {
        let autoscaler: HorizontalPodAutoscaler =
            object.decode().map_err(|error| error.to_string())?;
        let spec = &autoscaler.spec;
        let original = autoscaler.status.clone().unwrap_or_default();
        let behavior = spec.behavior.as_ref();
        let scale_up = Rules::scale_up(behavior.and_then(|b| b.scale_up.as_ref()));
        let mut scale_down = Rules::scale_down(behavior.and_then(|b| b.scale_down.as_ref()));
        scale_down
            .stabilization_window_seconds
            .get_or_insert_with(|| {
                i32::try_from(self.config.downscale_stabilization.as_secs()).unwrap_or(i32::MAX)
            });
        let now = self.clock.now();
        let mut run = Run {
            object,
            key,
            spec,
            status: original.clone(),
            now: Timestamp::from_second(now.as_second()).unwrap_or(now),
            tolerances: Tolerances {
                scale_down: scale_down.tolerance.unwrap_or(self.config.tolerance),
                scale_up: scale_up.tolerance.unwrap_or(self.config.tolerance),
            },
        };
        let namespace = &*key.namespace;
        let target = &spec.scale_target_ref;
        let reference = format!("{}/{namespace}/{}", target.kind, target.name);

        let mut scale = match self.scale(namespace, target, &reference).await {
            Ok(scale) => scale,
            Err((error, failure)) => {
                self.event(object, EventType::Warning, "FailedGetScale", &error);
                run.condition(
                    "AbleToScale",
                    "False",
                    "FailedGetScale",
                    format!(
                        "the HPA controller was unable to get the target's current scale: {error}"
                    ),
                );
                self.write_status(&original, &run).await;
                return Err(failure);
            }
        };
        run.condition(
            "AbleToScale",
            "True",
            "SucceededGetScale",
            "the HPA controller was able to get the target's current scale",
        );
        let current_replicas = scale.spec_replicas;
        lock(&self.histories)
            .entry(key.clone())
            .or_default()
            .record_initial(current_replicas, run.now);

        let min_replicas = spec.min_replicas.unwrap_or(1);
        let metric_specs = match spec.metrics.as_deref() {
            Some(metrics) if !metrics.is_empty() => metrics.to_vec(),
            _ => default_metrics(),
        };
        let has_object_or_external = metric_specs
            .iter()
            .any(|metric| matches!(&*metric.type_, "Object" | "External"));
        let scaled_to_zero = run
            .status
            .conditions
            .iter()
            .flatten()
            .find(|condition| condition.type_ == "ScaledToZero")
            .is_some_and(|condition| condition.status == "True");

        let mut metric_statuses = Vec::new();
        let mut desired_replicas = 0;
        let mut rescale_reason = String::new();
        let mut rescale = true;
        let mut needs_metrics = true;
        let mut partial_failure = None;

        if current_replicas == 0 {
            // A target at zero is left alone unless this controller put it there and can
            // tell when to bring it back.
            needs_metrics =
                (min_replicas != 0 && scaled_to_zero) || (scaled_to_zero && has_object_or_external);
            if !needs_metrics {
                rescale = false;
                run.condition(
                    "ScalingActive",
                    "False",
                    "ScalingDisabled",
                    "scaling is disabled since the replica count of the target is zero",
                );
            }
        } else if current_replicas > spec.max_replicas {
            "Current number of replicas above Spec.MaxReplicas".clone_into(&mut rescale_reason);
            desired_replicas = spec.max_replicas;
            needs_metrics = false;
        } else if current_replicas < min_replicas {
            "Current number of replicas below Spec.MinReplicas".clone_into(&mut rescale_reason);
            desired_replicas = min_replicas;
            needs_metrics = false;
        }

        if needs_metrics {
            let computed = self
                .replicas_for_metrics(&mut run, &scale, &metric_specs)
                .await;
            let (metric_replicas, metric_name) = match computed {
                Ok(computed) => {
                    metric_statuses = computed.statuses;
                    partial_failure = computed.error;
                    (computed.replicas, computed.metric)
                }
                Err((statuses, error)) => {
                    run.set_status(
                        current_replicas,
                        run.status.desired_replicas,
                        statuses,
                        false,
                    );
                    self.write_status(&original, &run).await;
                    self.event(
                        object,
                        EventType::Warning,
                        "FailedComputeMetricsReplicas",
                        &error.to_string(),
                    );
                    return Err(error.told(|error| {
                        format!(
                            "failed to compute desired number of replicas based on listed metrics for {reference}: {error}"
                        )
                    }));
                }
            };
            tracing::debug!(autoscaler = %key, desired = metric_replicas, metric = %metric_name, "proposing desired replicas");

            let mut rescale_metric = "";
            if metric_replicas > desired_replicas {
                desired_replicas = metric_replicas;
                rescale_metric = &metric_name;
            }
            if desired_replicas > current_replicas {
                rescale_reason = format!("{rescale_metric} above target");
            }
            if desired_replicas < current_replicas {
                "All metrics below target".clone_into(&mut rescale_reason);
            }
            desired_replicas = if behavior.is_none() {
                self.normalize(&mut run, current_replicas, desired_replicas, min_replicas)
            } else {
                let proposal = Proposal {
                    scale_up: &scale_up,
                    scale_down: &scale_down,
                    min_replicas,
                    max_replicas: spec.max_replicas,
                    current_replicas,
                    desired_replicas,
                };
                self.normalize_with_behaviors(&mut run, proposal)
            };
            if current_replicas == 0
                && min_replicas != 0
                && scaled_to_zero
                && desired_replicas < min_replicas
            {
                desired_replicas = min_replicas;
                if rescale_reason.is_empty() {
                    "Current number of replicas below Spec.MinReplicas"
                        .clone_into(&mut rescale_reason);
                }
            }
            rescale = desired_replicas != current_replicas;
        }

        if rescale {
            if let Err(error) = self.rescale(&mut scale, desired_replicas).await {
                self.event(
                    object,
                    EventType::Warning,
                    "FailedRescale",
                    &format!(
                        "New size: {desired_replicas}; reason: {rescale_reason}; error: {error}"
                    ),
                );
                run.condition(
                    "AbleToScale",
                    "False",
                    "FailedUpdateScale",
                    format!("the HPA controller was unable to update the target scale: {error}"),
                );
                run.set_status(
                    current_replicas,
                    run.status.desired_replicas,
                    metric_statuses,
                    false,
                );
                self.write_status(&original, &run).await;
                return Err(format!("failed to rescale {reference}: {error}").into());
            }
            *action = Action::between(current_replicas, desired_replicas);
            run.condition(
                "AbleToScale",
                "True",
                "SucceededRescale",
                format!(
                    "the HPA controller was able to update the target scale to {desired_replicas}"
                ),
            );
            self.event(
                object,
                EventType::Normal,
                "SuccessfulRescale",
                &format!("New size: {desired_replicas}; reason: {rescale_reason}"),
            );
            if behavior.is_some() {
                lock(&self.histories)
                    .entry(key.clone())
                    .or_default()
                    .store_scale_event(
                        &scale_up,
                        &scale_down,
                        current_replicas,
                        desired_replicas,
                        now,
                    );
            }
            tracing::info!(autoscaler = %key, current_replicas, desired_replicas, reason = %rescale_reason, "rescaled");
            if current_replicas > 0
                && desired_replicas == 0
                && min_replicas == 0
                && has_object_or_external
            {
                run.condition(
                    "ScaledToZero",
                    "True",
                    "ScaledToZero",
                    "the HPA controller scaled the workload to zero",
                );
            } else {
                run.condition(
                    "ScaledToZero",
                    "False",
                    "NotScaledToZero",
                    "the HPA controller did not scale the workload to zero",
                );
            }
        } else {
            desired_replicas = current_replicas;
        }

        run.set_status(current_replicas, desired_replicas, metric_statuses, rescale);
        self.update_status_if_needed(object, &original, &run.status)
            .await?;
        partial_failure.map_or(Ok(()), Err)
    }

    async fn write_status(&self, original: &HorizontalPodAutoscalerStatus, run: &Run<'_>) {
        if let Err(error) = self
            .update_status_if_needed(run.object, original, &run.status)
            .await
        {
            tracing::warn!(autoscaler = %run.key, %error, "status not written");
        }
    }

    /// Without a behavior: scaling down waits out the higher recommendations of the
    /// stabilization window, scaling up at most doubles.
    fn normalize(&self, run: &mut Run<'_>, current: i32, desired: i32, min_replicas: i32) -> i32 {
        let window =
            i32::try_from(self.config.downscale_stabilization.as_secs()).unwrap_or(i32::MAX);
        let stabilized = lock(&self.histories)
            .entry(run.key.clone())
            .or_default()
            .stabilize(desired, run.now, window);
        if stabilized == desired {
            run.condition(
                "AbleToScale",
                "True",
                "ReadyForNewScale",
                "recommended size matches current size",
            );
        } else {
            run.condition(
                "AbleToScale",
                "True",
                "ScaleDownStabilized",
                "recent recommendations were higher than current one, applying the highest recent recommendation",
            );
        }
        let normalized =
            convert_desired_replicas(current, stabilized, min_replicas, run.spec.max_replicas);
        let limited = if normalized.replicas == stabilized {
            "False"
        } else {
            "True"
        };
        run.condition(
            "ScalingLimited",
            limited,
            normalized.reason,
            normalized.message,
        );
        normalized.replicas
    }

    fn normalize_with_behaviors(&self, run: &mut Run<'_>, mut proposal: Proposal<'_>) -> i32 {
        let mut histories = lock(&self.histories);
        let history = histories.entry(run.key.clone()).or_default();
        let desired = proposal.desired_replicas;
        let stabilized = history.stabilize_with_behaviors(&proposal, run.now);
        proposal.desired_replicas = stabilized.replicas;
        if stabilized.replicas == desired {
            run.condition(
                "AbleToScale",
                "True",
                "ReadyForNewScale",
                "recommended size matches current size",
            );
        } else {
            run.condition("AbleToScale", "True", stabilized.reason, stabilized.message);
        }
        let normalized = history.convert_with_behavior_rate(&proposal, run.now);
        let limited = if normalized.replicas == stabilized.replicas {
            "False"
        } else {
            "True"
        };
        run.condition(
            "ScalingLimited",
            limited,
            normalized.reason,
            normalized.message,
        );
        normalized.replicas
    }

    /// The pods of the target, or why its selector cannot be used. The failure is on the
    /// `ScalingActive` condition when this returns.
    fn select_pods(
        &self,
        run: &mut Run<'_>,
        scale: &Scale,
    ) -> Result<(Selector, Vec<Pod>), String> {
        if scale.selector.is_empty() {
            let error = "selector is required";
            self.event(run.object, EventType::Warning, "SelectorRequired", error);
            run.condition(
                "ScalingActive",
                "False",
                "InvalidSelector",
                "the HPA target's scale is missing a selector",
            );
            return Err(error.to_owned());
        }
        let selector = match Selector::parse(&scale.selector) {
            Ok(selector) => selector,
            Err(error) => {
                let error = format!(
                    "couldn't convert selector into a corresponding internal selector object: {error}"
                );
                self.event(run.object, EventType::Warning, "InvalidSelector", &error);
                run.condition("ScalingActive", "False", "InvalidSelector", error.clone());
                return Err(error);
            }
        };
        let namespace = &*run.key.namespace;
        let objects = self.pods.select(namespace, &selector);
        let mut selecting: Vec<String> = {
            let mut selectors = lock(&self.selectors);
            let Some(own) = selectors.get_mut(run.key) else {
                return Err(format!("HPA {} was deleted during reconciliation", run.key));
            };
            *own = selector.clone();
            // An autoscaler that is gone claims nothing, whether or not its deletion has
            // been seen here yet.
            selectors.retain(|key, _| key == run.key || self.autoscalers.get_key(key).is_some());
            selectors
                .iter()
                .filter(|(key, selector)| {
                    key.namespace == run.key.namespace
                        && objects.iter().any(|pod| selector.matches(&pod.meta.labels))
                })
                .map(|(key, _)| format!("{{{} {}}}", key.name, key.namespace))
                .collect()
        };
        if selecting.len() > 1 {
            selecting.sort();
            let error = format!(
                "pods by selector {} are controlled by more than one HPA (e.g. [{}])",
                scale.selector,
                selecting.join(" ")
            );
            self.event(run.object, EventType::Warning, "AmbiguousSelector", &error);
            run.condition("ScalingActive", "False", "AmbiguousSelector", error.clone());
            return Err(error);
        }
        let pods = objects
            .iter()
            .filter_map(|object| object.decode().ok())
            .collect();
        Ok((selector, pods))
    }

    /// The highest replica count any metric asks for. Fails, with the condition set,
    /// when no metric could be computed, or when some could not and the others would
    /// scale down.
    async fn replicas_for_metrics(
        &self,
        run: &mut Run<'_>,
        scale: &Scale,
        metric_specs: &[MetricSpec],
    ) -> Result<Computed, (Vec<MetricStatus>, Failure)> {
        let (selector, pods) = self
            .select_pods(run, scale)
            .map_err(|error| (Vec::new(), Failure::from(error)))?;
        let key = run.key;
        let target = Target {
            now: self.clock.now(),
            namespace: &key.namespace,
            selector: &selector,
            pods: &pods,
            tolerances: run.tolerances,
        };
        let mut statuses = vec![MetricStatus::default(); metric_specs.len()];
        let (mut replicas, mut metric) = (0, String::new());
        let mut invalid = 0;
        let mut first_failure: Option<MetricFailure> = None;
        for (spec, status) in metric_specs.iter().zip(&mut statuses) {
            let started = Instant::now();
            let result = self.replicas_for_metric(&target, spec, scale).await;
            let (action, failure) = match &result {
                Ok(proposal) => {
                    let current = run.status.current_replicas.unwrap_or(0);
                    (Action::between(current, proposal.replicas), None)
                }
                Err(failure) => (Action::None, Some(&failure.error)),
            };
            monitor::computed(&spec.type_, action, failure, started.elapsed());
            match result {
                Ok(proposal) => {
                    *status = proposal.status;
                    if replicas == 0 || proposal.replicas > replicas {
                        replicas = proposal.replicas;
                        metric = proposal.metric;
                    }
                }
                Err(failure) => {
                    self.event(
                        run.object,
                        EventType::Warning,
                        failure.reason,
                        &failure.cause,
                    );
                    invalid += 1;
                    first_failure.get_or_insert(failure);
                }
            }
        }
        let error = first_failure.as_ref().map(|failure| {
            failure.error.clone().told(|first| {
                format!(
                    "invalid metrics ({invalid} invalid out of {}), first error is: {first}",
                    metric_specs.len(),
                )
            })
        });
        if let (Some(failure), Some(error)) = (&first_failure, &error)
            && (invalid >= metric_specs.len() || replicas < scale.spec_replicas)
        {
            run.condition(
                "ScalingActive",
                "False",
                failure.reason,
                format!(
                    "the HPA was unable to compute the replica count: {}",
                    failure.cause
                ),
            );
            return Err((statuses, error.clone()));
        }
        run.condition(
            "ScalingActive",
            "True",
            "ValidMetricFound",
            format!("the HPA was able to successfully calculate a replica count from {metric}"),
        );
        Ok(Computed {
            replicas,
            metric,
            statuses,
            error,
        })
    }

    async fn replicas_for_metric(
        &self,
        target: &Target<'_>,
        spec: &MetricSpec,
        scale: &Scale,
    ) -> Result<MetricProposal, MetricFailure> {
        match &*spec.type_ {
            "Object" => self
                .object_metric(target, spec, scale)
                .await
                .map_err(|mut failure| {
                    failure.error = failure
                        .error
                        .told(|error| format!("failed to get object metric value: {error}"));
                    failure
                }),
            "Pods" => self.pods_metric(target, spec, scale).await,
            "Resource" => {
                let Some(source) = &spec.resource else {
                    return Err(missing_source("FailedGetResourceMetric", "resource"));
                };
                let (replicas, current, metric) = self
                    .resource_metric(target, scale, &source.target, &source.name, "")
                    .await
                    .map_err(|error| {
                        let failure = format!(
                            "failed to get {} resource metric value: {error}",
                            source.name
                        );
                        MetricFailure::new("FailedGetResourceMetric", error, failure)
                    })?;
                let status = MetricStatus {
                    type_: "Resource".to_owned(),
                    resource: Some(ResourceMetricStatus {
                        name: source.name.clone(),
                        current,
                    }),
                    ..MetricStatus::default()
                };
                Ok(MetricProposal {
                    replicas,
                    metric,
                    status,
                })
            }
            "ContainerResource" => {
                let Some(source) = &spec.container_resource else {
                    return Err(missing_source(
                        "FailedGetContainerResourceMetric",
                        "container resource",
                    ));
                };
                let (replicas, current, metric) = self
                    .resource_metric(
                        target,
                        scale,
                        &source.target,
                        &source.name,
                        &source.container,
                    )
                    .await
                    .map_err(|error| {
                        let failure = format!(
                            "failed to get {} container metric value: {error}",
                            source.container
                        );
                        MetricFailure::new("FailedGetContainerResourceMetric", error, failure)
                    })?;
                let status = MetricStatus {
                    type_: "ContainerResource".to_owned(),
                    container_resource: Some(ContainerResourceMetricStatus {
                        name: source.name.clone(),
                        container: source.container.clone(),
                        current,
                    }),
                    ..MetricStatus::default()
                };
                Ok(MetricProposal {
                    replicas,
                    metric,
                    status,
                })
            }
            "External" => self.external_metric(target, spec, scale).await,
            other => {
                let error = format!("unknown metric source type {other:?}");
                Err(MetricFailure::new(
                    "InvalidMetricSourceType",
                    error.clone(),
                    Failure::Spec(error),
                ))
            }
        }
    }

    async fn object_metric(
        &self,
        target: &Target<'_>,
        spec: &MetricSpec,
        scale: &Scale,
    ) -> Result<MetricProposal, MetricFailure> {
        const REASON: &str = "FailedGetObjectMetric";
        let fail = |error: String| MetricFailure::new(REASON, error.clone(), error);
        let Some(source) = &spec.object else {
            return Err(missing_source(REASON, "object"));
        };
        let metric_selector =
            selector(source.metric.selector.as_ref()).map_err(|error| fail(error.to_string()))?;
        let object = &source.described_object;
        let api_version = object.api_version.as_deref().unwrap_or_default();
        let is_namespace = object.kind == "Namespace" && !api_version.contains('/');
        let resource = if is_namespace {
            String::new()
        } else {
            let resource = self
                .resources(api_version, &object.kind)
                .map_err(|error| {
                    fail(format!(
                        "unable to get metric {} on {} {}/{}: {error}",
                        source.metric.name, object.kind, target.namespace, object.name
                    ))
                })?
                .swap_remove(0);
            if resource.group.is_empty() {
                resource.resource.as_str().to_owned()
            } else {
                format!("{}.{}", resource.resource, resource.group)
            }
        };
        let described = Described {
            resource: &resource,
            is_namespace,
            kind: &object.kind,
            name: &object.name,
        };
        let name = &source.metric.name;
        let mut current = MetricValueStatus::default();
        let replicas = match (
            &*source.target.type_,
            &source.target.value,
            &source.target.average_value,
        ) {
            ("Value", Some(value), _) => {
                let value = milli(value).map_err(fail)?;
                let (replicas, usage) = self
                    .calculator
                    .object_metric_replicas(
                        target,
                        scale.spec_replicas,
                        value,
                        name,
                        &described,
                        &metric_selector,
                    )
                    .await
                    .map_err(fail)?;
                current.value = Some(milli_quantity(usage, Format::DecimalSI));
                replicas
            }
            ("AverageValue", _, Some(average)) => {
                let average = milli(average).map_err(fail)?;
                let (replicas, usage) = self
                    .calculator
                    .object_per_pod_metric_replicas(
                        target,
                        scale.status_replicas,
                        average,
                        name,
                        &described,
                        &metric_selector,
                    )
                    .await
                    .map_err(|error| {
                        let failure = format!("failed to get {name} object metric: {error}");
                        MetricFailure::new(REASON, error, failure)
                    })?;
                current.average_value = Some(milli_quantity(usage, Format::DecimalSI));
                replicas
            }
            _ => {
                return Err(fail(
                    "invalid object metric source: neither a value target nor an average value target was set"
                        .to_owned(),
                ));
            }
        };
        let status = MetricStatus {
            type_: "Object".to_owned(),
            object: Some(ObjectMetricStatus {
                described_object: object.clone(),
                metric: metric_identifier(&source.metric),
                current,
            }),
            ..MetricStatus::default()
        };
        Ok(MetricProposal {
            replicas,
            metric: format!("{} metric {name}", object.kind),
            status,
        })
    }

    async fn pods_metric(
        &self,
        target: &Target<'_>,
        spec: &MetricSpec,
        scale: &Scale,
    ) -> Result<MetricProposal, MetricFailure> {
        const REASON: &str = "FailedGetPodsMetric";
        let fail = |error: String| {
            let failure = format!("failed to get pods metric value: {error}");
            MetricFailure::new(REASON, error, failure)
        };
        let Some(source) = &spec.pods else {
            return Err(missing_source(REASON, "pods"));
        };
        let metric_selector =
            selector(source.metric.selector.as_ref()).map_err(|error| fail(error.to_string()))?;
        let Some(average) = &source.target.average_value else {
            return Err(fail(
                "invalid pods metric source: no average value target was set".to_owned(),
            ));
        };
        let average = milli(average).map_err(fail)?;
        let name = &source.metric.name;
        let (replicas, usage) = self
            .calculator
            .metric_replicas(target, scale.spec_replicas, average, name, &metric_selector)
            .await
            .map_err(fail)?;
        let status = MetricStatus {
            type_: "Pods".to_owned(),
            pods: Some(PodsMetricStatus {
                metric: metric_identifier(&source.metric),
                current: MetricValueStatus {
                    average_value: Some(milli_quantity(usage, Format::DecimalSI)),
                    ..MetricValueStatus::default()
                },
            }),
            ..MetricStatus::default()
        };
        Ok(MetricProposal {
            replicas,
            metric: format!("pods metric {name}"),
            status,
        })
    }

    /// Replicas, current value and the metric's name for a resource of the pods or of
    /// one of their containers.
    async fn resource_metric(
        &self,
        target: &Target<'_>,
        scale: &Scale,
        metric_target: &MetricTarget,
        resource: &str,
        container: &str,
    ) -> Result<(i32, MetricValueStatus, String), String> {
        if let Some(average) = &metric_target.average_value {
            let average = milli(average)?;
            let (replicas, raw) = self
                .calculator
                .raw_resource_replicas(target, scale.spec_replicas, average, resource, container)
                .await
                .map_err(|error| format!("failed to get {resource} usage: {error}"))?;
            let current = MetricValueStatus {
                average_value: Some(resource_quantity(resource, raw)),
                ..MetricValueStatus::default()
            };
            return Ok((replicas, current, format!("{resource} resource")));
        }
        let Some(utilization) = metric_target.average_utilization else {
            return Err(
                "invalid resource metric source: neither an average utilization target nor an average value (usage) target was set"
                    .to_owned(),
            );
        };
        let computed = self
            .calculator
            .resource_replicas(
                target,
                scale.spec_replicas,
                utilization,
                resource,
                container,
            )
            .await
            .map_err(|error| format!("failed to get {resource} utilization: {error}"))?;
        let current = MetricValueStatus {
            average_utilization: Some(computed.utilization),
            average_value: Some(resource_quantity(resource, computed.raw)),
            ..MetricValueStatus::default()
        };
        let kind = if container.is_empty() {
            "resource"
        } else {
            "container resource"
        };
        Ok((
            computed.replicas,
            current,
            format!("{resource} {kind} utilization (percentage of request)"),
        ))
    }

    async fn external_metric(
        &self,
        target: &Target<'_>,
        spec: &MetricSpec,
        scale: &Scale,
    ) -> Result<MetricProposal, MetricFailure> {
        const REASON: &str = "FailedGetExternalMetric";
        let Some(source) = &spec.external else {
            return Err(missing_source(REASON, "external"));
        };
        let name = &source.metric.name;
        let wrap = |error: String| format!("failed to get {name} external metric value: {error}");
        let fail = |error: String| MetricFailure::new(REASON, error.clone(), wrap(error));
        let text = selector_text(source.metric.selector.as_ref());
        let metric_selector = ExternalSelector {
            selector: selector(source.metric.selector.as_ref())
                .map_err(|error| fail(error.to_string()))?,
            text: &text,
        };
        let mut current = MetricValueStatus::default();
        let replicas = if let Some(average) = &source.target.average_value {
            let average = milli(average).map_err(fail)?;
            let (replicas, usage) = self
                .calculator
                .external_per_pod_metric_replicas(
                    target,
                    scale.status_replicas,
                    average,
                    name,
                    &metric_selector,
                )
                .await
                .map_err(|error| {
                    let failure = wrap(format!("failed to get {name} external metric: {error}"));
                    MetricFailure::new(REASON, error, failure)
                })?;
            current.average_value = Some(milli_quantity(usage, Format::DecimalSI));
            replicas
        } else if let Some(value) = &source.target.value {
            let value = milli(value).map_err(fail)?;
            let (replicas, usage) = self
                .calculator
                .external_metric_replicas(
                    target,
                    scale.spec_replicas,
                    value,
                    name,
                    &metric_selector,
                )
                .await
                .map_err(|error| {
                    let failure = wrap(format!("failed to get external metric {name}: {error}"));
                    MetricFailure::new(REASON, error, failure)
                })?;
            current.value = Some(milli_quantity(usage, Format::DecimalSI));
            replicas
        } else {
            return Err(fail(
                "invalid external metric source: neither a value target nor an average value target was set"
                    .to_owned(),
            ));
        };
        let status = MetricStatus {
            type_: "External".to_owned(),
            external: Some(ExternalMetricStatus {
                metric: metric_identifier(&source.metric),
                current,
            }),
            ..MetricStatus::default()
        };
        Ok(MetricProposal {
            replicas,
            metric: format!("external metric {name}({text})"),
            status,
        })
    }
}

struct Computed {
    replicas: i32,
    metric: String,
    statuses: Vec<MetricStatus>,
    /// Set when some metrics failed and the others scale up regardless.
    error: Option<Failure>,
}

fn missing_source(reason: &'static str, kind: &str) -> MetricFailure {
    let error = format!("invalid {kind} metric source: the source is not set");
    MetricFailure::new(reason, error.clone(), error)
}

fn read_scale(target: ResourceRef, scale: &Object) -> Result<Scale, String> {
    let body: Value = scale.decode().map_err(|error| error.to_string())?;
    let replicas = |pointer: &str| {
        body.pointer(pointer)
            .and_then(Value::as_i64)
            .and_then(|replicas| i32::try_from(replicas).ok())
            .unwrap_or(0)
    };
    Ok(Scale {
        target,
        spec_replicas: replicas("/spec/replicas"),
        status_replicas: replicas("/status/replicas"),
        selector: body
            .pointer("/status/selector")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        body,
    })
}

impl Run<'_> {
    fn condition(
        &mut self,
        condition_type: &str,
        value: &str,
        reason: &str,
        message: impl Into<String>,
    ) {
        set_condition(
            &mut self.status,
            self.now,
            condition_type,
            value,
            reason,
            message,
        );
    }

    fn set_status(
        &mut self,
        current_replicas: i32,
        desired_replicas: i32,
        metric_statuses: Vec<MetricStatus>,
        rescaled: bool,
    ) {
        self.status = HorizontalPodAutoscalerStatus {
            current_replicas: (current_replicas != 0).then_some(current_replicas),
            desired_replicas,
            last_scale_time: if rescaled {
                Some(Time(self.now))
            } else {
                self.status.last_scale_time.take()
            },
            current_metrics: (!metric_statuses.is_empty()).then_some(metric_statuses),
            conditions: self.status.conditions.take(),
            observed_generation: Some(self.object.meta.generation),
        };
    }
}

impl Reconciler for HorizontalPodAutoscalerController {
    fn name(&self) -> &'static str {
        COMPONENT
    }

    fn queue(&self) -> &WorkQueue<ObjectKey> {
        &self.queue
    }

    /// Never fails towards the queue: every autoscaler is evaluated again one sync period
    /// later, whatever came of this evaluation.
    fn objects(&self) -> Vec<&Arc<Informer>> {
        // Each autoscaler comes back after the sync period.
        Vec::new()
    }

    fn sync<'a>(&'a self, key: &'a ObjectKey) -> BoxFuture<'a, Result<(), Error>> {
        Box::pin(async move {
            let (deleted, result) = self.reconcile_key(key).await;
            if let Err(error) = result {
                tracing::warn!(autoscaler = %key, %error, "evaluation failed");
            }
            if !deleted {
                self.queue.add_after(key.clone(), self.config.sync_period);
            }
            Ok(())
        })
    }
}
