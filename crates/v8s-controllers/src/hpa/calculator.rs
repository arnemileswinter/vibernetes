//! The number of replicas a metric asks for, given what the pods report and which of them
//! can be trusted to report it.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use v8s_api::quantity::Quantity;
use v8s_api::selector::labels::Selector;

use super::metrics::{Described, MetricsClient, PodMetric, PodMetricsInfo};
use crate::framework::{is_pod_ready, is_pod_terminal, pod_condition, pod_phase};

/// How far the ratio of usage to target may be from one without a change of scale.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Tolerances {
    pub scale_down: f64,
    pub scale_up: f64,
}

impl Tolerances {
    fn is_within(self, usage_ratio: f64) -> bool {
        (1.0 - self.scale_down) <= usage_ratio && usage_ratio <= (1.0 + self.scale_up)
    }
}

/// What every calculation is given: the pods of the scale target and how to judge them.
pub(super) struct Target<'a> {
    pub now: Timestamp,
    pub namespace: &'a str,
    pub selector: &'a Selector,
    pub pods: &'a [Pod],
    pub tolerances: Tolerances,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Utilization {
    pub replicas: i32,
    /// Percent of the pods' requests.
    pub utilization: i32,
    /// Average usage per pod.
    pub raw: i64,
}

/// The selector of an external metric, and how messages spell it.
pub(super) struct ExternalSelector<'a> {
    pub selector: Selector,
    pub text: &'a str,
}

pub(super) struct ReplicaCalculator {
    pub metrics: MetricsClient,
    pub cpu_initialization_period: Duration,
    pub initial_readiness_delay: Duration,
}

const NO_PODS: &str = "no pods returned by selector while calculating replica count";
const NO_METRICS: &str = "did not receive metrics for targeted pods (pods might be unready)";

pub(super) fn ceil_to_i32(value: f64) -> i32 {
    value.ceil() as i32
}

fn ratio(usage: i64, target: i64) -> f64 {
    usage as f64 / target as f64
}

fn mean(total: i128, count: usize) -> i64 {
    (total / count.max(1) as i128) as i64
}

/// The ratio of the pods' usage to `target_utilization` percent of their requests, the
/// utilization in percent, and the average usage. Metrics of pods without a request are
/// left out.
fn utilization_ratio(
    metrics: &PodMetricsInfo,
    requests: &HashMap<String, i64>,
    target_utilization: i32,
) -> Result<(f64, i32, i64), String> {
    let (mut metrics_total, mut requests_total, mut entries) = (0_i128, 0_i128, 0_usize);
    for (pod, metric) in metrics {
        if let Some(request) = requests.get(pod) {
            metrics_total += i128::from(metric.value);
            requests_total += i128::from(*request);
            entries += 1;
        }
    }
    if requests_total == 0 {
        return Err("no metrics returned matched known pods".to_owned());
    }
    let percentage = metrics_total * 100 / requests_total;
    let utilization =
        i32::try_from(percentage).unwrap_or(if percentage > 0 { i32::MAX } else { i32::MIN });
    Ok((
        f64::from(utilization) / f64::from(target_utilization),
        utilization,
        mean(metrics_total, entries),
    ))
}

fn usage_ratio(metrics: &PodMetricsInfo, target_usage: i64) -> (f64, i64) {
    let total: i128 = metrics
        .values()
        .map(|metric| i128::from(metric.value))
        .sum();
    let usage = mean(total, metrics.len());
    (ratio(usage, target_usage), usage)
}

pub(super) struct Groups {
    pub ready: usize,
    pub unready: HashSet<String>,
    pub missing: HashSet<String>,
    pub ignored: HashSet<String>,
}

fn name(pod: &Pod) -> &str {
    pod.metadata.name.as_deref().unwrap_or_default()
}

fn after(base: Timestamp, add: Duration) -> Timestamp {
    SignedDuration::try_from(add)
        .ok()
        .and_then(|add| base.checked_add(add).ok())
        .unwrap_or(Timestamp::MAX)
}

/// Sorts the pods into those whose metric counts, those not ready to be measured, those
/// without a metric, and those that no longer count at all. Only CPU is distrusted while a
/// pod starts.
pub(super) fn group_pods(
    pods: &[Pod],
    metrics: &PodMetricsInfo,
    resource: &str,
    now: Timestamp,
    cpu_initialization_period: Duration,
    initial_readiness_delay: Duration,
) -> Groups {
    let mut groups = Groups {
        ready: 0,
        unready: HashSet::new(),
        missing: HashSet::new(),
        ignored: HashSet::new(),
    };
    for pod in pods {
        let name = name(pod).to_owned();
        if pod.metadata.deletion_timestamp.is_some() || is_pod_terminal(pod) {
            groups.ignored.insert(name);
            continue;
        }
        if pod_phase(pod) == "Pending" {
            groups.unready.insert(name);
            continue;
        }
        let Some(metric) = metrics.get(&name) else {
            groups.missing.insert(name);
            continue;
        };
        if resource == "cpu" {
            let start = pod
                .status
                .as_ref()
                .and_then(|status| status.start_time.as_ref());
            let unready = match (pod_condition(pod, "Ready"), start) {
                (Some(condition), Some(start)) => {
                    let not_ready = condition.status == "False";
                    let transition = condition
                        .last_transition_time
                        .as_ref()
                        .map_or(Timestamp::MIN, |t| t.0);
                    if after(start.0, cpu_initialization_period) > now {
                        // The sample must cover a whole window since the pod last changed
                        // readiness.
                        not_ready || metric.timestamp < after(transition, metric.window)
                    } else {
                        // Unready and never was ready.
                        not_ready && after(start.0, initial_readiness_delay) > transition
                    }
                }
                _ => true,
            };
            if unready {
                groups.unready.insert(name);
                continue;
            }
        }
        groups.ready += 1;
    }
    groups
}

fn milli(quantity: &k8s_openapi::apimachinery::pkg::api::resource::Quantity) -> i64 {
    quantity
        .0
        .parse::<Quantity>()
        .map_or(0, |quantity| quantity.milli_value())
}

/// What each pod requests of `resource`, in thousandths: of the named container, or the
/// pod-level request, or the sum over its containers and restartable init containers.
pub(super) fn calculate_requests(
    pods: &[Pod],
    container: &str,
    resource: &str,
) -> Result<HashMap<String, i64>, String> {
    let mut requests = HashMap::with_capacity(pods.len());
    for pod in pods {
        let pod_name = name(pod);
        let spec = pod.spec.as_ref();
        let pod_level = spec
            .and_then(|spec| spec.resources.as_ref()?.requests.as_ref()?.get(resource))
            .filter(|_| container.is_empty());
        if let Some(request) = pod_level {
            requests.insert(pod_name.to_owned(), milli(request));
            continue;
        }
        let sidecars = spec
            .and_then(|spec| spec.init_containers.as_deref())
            .unwrap_or_default()
            .iter()
            .filter(|init| init.restart_policy.as_deref() == Some("Always"));
        let containers = spec.map(|spec| &*spec.containers).unwrap_or_default();
        let mut request = 0_i64;
        let mut found = false;
        for c in sidecars.chain(containers) {
            if !container.is_empty() && container != c.name {
                continue;
            }
            let Some(one) = c
                .resources
                .as_ref()
                .and_then(|r| r.requests.as_ref()?.get(resource))
            else {
                return Err(format!(
                    "missing request for {resource} in container {} of Pod {pod_name}",
                    c.name
                ));
            };
            request = request.wrapping_add(milli(one));
            if container == c.name {
                found = true;
                break;
            }
        }
        if !container.is_empty() && !found {
            return Err(format!("container {container} not found in Pod {pod_name}"));
        }
        requests.insert(pod_name.to_owned(), request);
    }
    Ok(requests)
}

/// Usage per pod for a total over `status_replicas` pods.
fn per_pod_usage(usage: i64, status_replicas: i32) -> i64 {
    if usage as f64 >= i64::MAX as f64 {
        return i64::MAX;
    }
    if status_replicas == 0 {
        return 0;
    }
    ratio(usage, i64::from(status_replicas)).ceil() as i64
}

fn per_pod_replicas(
    total_usage: i64,
    target_per_pod: i64,
    status_replicas: i32,
    tolerances: Tolerances,
) -> i32 {
    // Without pods there is no ratio to be tolerant about.
    if status_replicas != 0 {
        let usage_ratio = total_usage as f64 / (target_per_pod as f64 * f64::from(status_replicas));
        if tolerances.is_within(usage_ratio) {
            return status_replicas;
        }
    }
    ceil_to_i32(ratio(total_usage, target_per_pod))
}

fn zero() -> PodMetric {
    PodMetric {
        timestamp: Timestamp::UNIX_EPOCH,
        window: Duration::ZERO,
        value: 0,
    }
}

impl ReplicaCalculator {
    fn group(&self, target: &Target<'_>, metrics: &mut PodMetricsInfo, resource: &str) -> Groups {
        let groups = group_pods(
            target.pods,
            metrics,
            resource,
            target.now,
            self.cpu_initialization_period,
            self.initial_readiness_delay,
        );
        metrics.retain(|pod, _| !groups.ignored.contains(pod) && !groups.unready.contains(pod));
        groups
    }

    /// Replicas for a target utilization, in percent of the pods' requests.
    pub(super) async fn resource_replicas(
        &self,
        target: &Target<'_>,
        current_replicas: i32,
        target_utilization: i32,
        resource: &str,
        container: &str,
    ) -> Result<Utilization, String> {
        let mut metrics = self
            .metrics
            .resource_metric(resource, target.namespace, target.selector, container)
            .await
            .map_err(|error| format!("unable to get metrics for resource {resource}: {error}"))?;
        if target.pods.is_empty() {
            return Err(NO_PODS.to_owned());
        }
        let groups = self.group(target, &mut metrics, resource);
        if metrics.is_empty() {
            return Err(NO_METRICS.to_owned());
        }
        let requests = calculate_requests(target.pods, container, resource)?;
        let (usage_ratio, utilization, raw) =
            utilization_ratio(&metrics, &requests, target_utilization)?;
        let result = |replicas| {
            Ok(Utilization {
                replicas,
                utilization,
                raw,
            })
        };

        let scale_up_with_unready = !groups.unready.is_empty() && usage_ratio > 1.0;
        if !scale_up_with_unready && groups.missing.is_empty() {
            if target.tolerances.is_within(usage_ratio) {
                return result(current_replicas);
            }
            return result(ceil_to_i32(usage_ratio * groups.ready as f64));
        }

        if usage_ratio < 1.0 {
            // Scaling down, a pod without metrics is taken to use all it requests, or the
            // target where that is higher.
            let fallback = i64::from(target_utilization.max(100));
            for pod in &groups.missing {
                let request = requests.get(pod).copied().unwrap_or(0);
                let value = request.wrapping_mul(fallback) / 100;
                metrics.insert(pod.clone(), PodMetric { value, ..zero() });
            }
        } else if usage_ratio > 1.0 {
            // Scaling up, it is taken to use nothing.
            for pod in &groups.missing {
                metrics.insert(pod.clone(), zero());
            }
        }
        if scale_up_with_unready {
            for pod in &groups.unready {
                metrics.insert(pod.clone(), zero());
            }
        }

        let (new_ratio, _, _) = utilization_ratio(&metrics, &requests, target_utilization)?;
        result(rescaled(
            target.tolerances,
            current_replicas,
            usage_ratio,
            new_ratio,
            metrics.len(),
        ))
    }

    /// Replicas for a target average usage of a resource per pod.
    pub(super) async fn raw_resource_replicas(
        &self,
        target: &Target<'_>,
        current_replicas: i32,
        target_usage: i64,
        resource: &str,
        container: &str,
    ) -> Result<(i32, i64), String> {
        let metrics = self
            .metrics
            .resource_metric(resource, target.namespace, target.selector, container)
            .await
            .map_err(|error| format!("unable to get metrics for resource {resource}: {error}"))?;
        self.plain_metric_replicas(target, metrics, current_replicas, target_usage, resource)
    }

    /// Replicas for a target average of a custom metric per pod.
    pub(super) async fn metric_replicas(
        &self,
        target: &Target<'_>,
        current_replicas: i32,
        target_usage: i64,
        metric: &str,
        metric_selector: &Selector,
    ) -> Result<(i32, i64), String> {
        let metrics = self
            .metrics
            .raw_metric(metric, target.namespace, target.selector, metric_selector)
            .await
            .map_err(|error| format!("unable to get metric {metric}: {error}"))?;
        self.plain_metric_replicas(target, metrics, current_replicas, target_usage, "")
    }

    fn plain_metric_replicas(
        &self,
        target: &Target<'_>,
        mut metrics: PodMetricsInfo,
        current_replicas: i32,
        target_usage: i64,
        resource: &str,
    ) -> Result<(i32, i64), String> {
        if target.pods.is_empty() {
            return Err(NO_PODS.to_owned());
        }
        let groups = self.group(target, &mut metrics, resource);
        if metrics.is_empty() {
            return Err(NO_METRICS.to_owned());
        }
        let (ratio, usage) = usage_ratio(&metrics, target_usage);

        let scale_up_with_unready = !groups.unready.is_empty() && ratio > 1.0;
        if !scale_up_with_unready && groups.missing.is_empty() {
            if target.tolerances.is_within(ratio) {
                return Ok((current_replicas, usage));
            }
            return Ok((ceil_to_i32(ratio * groups.ready as f64), usage));
        }

        if ratio < 1.0 {
            // Scaling down, a pod without metrics is taken to be exactly on target.
            for pod in &groups.missing {
                metrics.insert(
                    pod.clone(),
                    PodMetric {
                        value: target_usage,
                        ..zero()
                    },
                );
            }
        } else if ratio > 1.0 {
            for pod in &groups.missing {
                metrics.insert(pod.clone(), zero());
            }
        }
        if scale_up_with_unready {
            for pod in &groups.unready {
                metrics.insert(pod.clone(), zero());
            }
        }

        let (new_ratio, _) = usage_ratio(&metrics, target_usage);
        Ok((
            rescaled(
                target.tolerances,
                current_replicas,
                ratio,
                new_ratio,
                metrics.len(),
            ),
            usage,
        ))
    }

    /// Replicas for a target value of a metric of one object.
    pub(super) async fn object_metric_replicas(
        &self,
        target: &Target<'_>,
        current_replicas: i32,
        target_usage: i64,
        metric: &str,
        object: &Described<'_>,
        metric_selector: &Selector,
    ) -> Result<(i32, i64), String> {
        let usage = self
            .metrics
            .object_metric(metric, target.namespace, object, metric_selector)
            .await
            .map_err(|error| {
                format!(
                    "unable to get metric {metric} on {} {}/{}: {error}",
                    object.kind, target.namespace, object.name
                )
            })?;
        let replicas = usage_ratio_replicas(target, current_replicas, ratio(usage, target_usage))?;
        Ok((replicas, usage))
    }

    /// Replicas for a target of a metric of one object, divided over the pods.
    pub(super) async fn object_per_pod_metric_replicas(
        &self,
        target: &Target<'_>,
        status_replicas: i32,
        target_average: i64,
        metric: &str,
        object: &Described<'_>,
        metric_selector: &Selector,
    ) -> Result<(i32, i64), String> {
        let usage = self
            .metrics
            .object_metric(metric, target.namespace, object, metric_selector)
            .await
            .map_err(|error| {
                format!(
                    "unable to get metric {metric} on {} {}/{}: {error}",
                    object.kind, target.namespace, object.name
                )
            })?;
        Ok((
            per_pod_replicas(usage, target_average, status_replicas, target.tolerances),
            per_pod_usage(usage, status_replicas),
        ))
    }

    async fn external_total(
        &self,
        target: &Target<'_>,
        metric: &str,
        metric_selector: &ExternalSelector<'_>,
    ) -> Result<i64, String> {
        let values = self
            .metrics
            .external_metric(metric, target.namespace, &metric_selector.selector)
            .await
            .map_err(|error| {
                format!(
                    "unable to get external metric {}/{metric}/{}: {error}",
                    target.namespace, metric_selector.text
                )
            })?;
        Ok(values
            .iter()
            .fold(0_i64, |sum, value| sum.saturating_add(*value)))
    }

    /// Replicas for a target value of the sum of an external metric.
    pub(super) async fn external_metric_replicas(
        &self,
        target: &Target<'_>,
        current_replicas: i32,
        target_usage: i64,
        metric: &str,
        metric_selector: &ExternalSelector<'_>,
    ) -> Result<(i32, i64), String> {
        let usage = self.external_total(target, metric, metric_selector).await?;
        let replicas = usage_ratio_replicas(target, current_replicas, ratio(usage, target_usage))?;
        Ok((replicas, usage))
    }

    /// Replicas for a target of the sum of an external metric, divided over the pods.
    pub(super) async fn external_per_pod_metric_replicas(
        &self,
        target: &Target<'_>,
        status_replicas: i32,
        target_per_pod: i64,
        metric: &str,
        metric_selector: &ExternalSelector<'_>,
    ) -> Result<(i32, i64), String> {
        let usage = self.external_total(target, metric, metric_selector).await?;
        Ok((
            per_pod_replicas(usage, target_per_pod, status_replicas, target.tolerances),
            per_pod_usage(usage, status_replicas),
        ))
    }
}

/// The replica count after pods without a trusted metric were given an assumed one: the
/// current count when the change became too small or turned direction.
fn rescaled(
    tolerances: Tolerances,
    current_replicas: i32,
    usage_ratio: f64,
    new_ratio: f64,
    pods: usize,
) -> i32 {
    if tolerances.is_within(new_ratio)
        || (usage_ratio < 1.0 && new_ratio > 1.0)
        || (usage_ratio > 1.0 && new_ratio < 1.0)
    {
        return current_replicas;
    }
    let replicas = ceil_to_i32(new_ratio * pods as f64);
    if (new_ratio < 1.0 && replicas > current_replicas)
        || (new_ratio > 1.0 && replicas < current_replicas)
    {
        return current_replicas;
    }
    replicas
}

/// Replicas for a ratio of usage to target that does not come from the pods: scaled from
/// the ready pods, or from nothing when the target has no replicas.
fn usage_ratio_replicas(
    target: &Target<'_>,
    current_replicas: i32,
    usage_ratio: f64,
) -> Result<i32, String> {
    if current_replicas == 0 {
        return Ok(ceil_to_i32(usage_ratio));
    }
    if target.tolerances.is_within(usage_ratio) {
        return Ok(current_replicas);
    }
    if target.pods.is_empty() {
        return Err(format!("unable to calculate ready pods: {NO_PODS}"));
    }
    let ready = target
        .pods
        .iter()
        .filter(|pod| pod_phase(pod) == "Running" && is_pod_ready(pod))
        .count();
    Ok(ceil_to_i32(usage_ratio * ready as f64))
}
