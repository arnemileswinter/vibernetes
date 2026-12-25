use serde_json::json;
use v8s_api::status::Status;

use super::*;
use crate::discovery::{ApiResource, Discovered, Verbs};
use crate::framework::resource::DEPLOYMENTS;
use crate::framework::testing::{Harness, metric};

const NS: &str = "default";

struct Resources;

impl Discovery for Resources {
    fn preferred_resources(&self) -> Discovered {
        Discovered {
            resources: vec![ApiResource {
                gvr: DEPLOYMENTS.clone(),
                kind: "Deployment".into(),
                namespaced: true,
                verbs: Verbs::from_names(["get", "update"]),
            }],
            failures: Vec::new(),
        }
    }
}

/// CPU usage in thousandths by pod; the samples are always fresh.
struct Usage {
    clock: Arc<dyn Clock>,
    cpu: Mutex<Vec<(&'static str, i64)>>,
}

impl ResourceMetrics for Usage {
    fn pod_metrics<'a>(
        &'a self,
        _namespace: &'a str,
        _selector: &'a Selector,
    ) -> BoxFuture<'a, Result<Vec<PodMetrics>, Status>> {
        let metrics = lock(&self.cpu)
            .iter()
            .map(|(name, cpu)| PodMetrics {
                name: (*name).to_owned(),
                timestamp: self.clock.now(),
                window: Duration::from_secs(30),
                containers: vec![ContainerMetrics {
                    name: "main".to_owned(),
                    cpu_milli: Some(*cpu),
                    memory_bytes: None,
                }],
            })
            .collect();
        Box::pin(std::future::ready(Ok(metrics)))
    }
}

/// An external metrics API with one value, remembering what it was asked.
struct External {
    value: Mutex<&'static str>,
    paths: Mutex<Vec<String>>,
}

impl AggregatedApi for External {
    fn get<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Bytes, Status>> {
        lock(&self.paths).push(path.to_owned());
        let body = json!({"items": [{"metricName": "queue", "value": *lock(&self.value)}]});
        Box::pin(std::future::ready(Ok(Bytes::from(body.to_string()))))
    }
}

struct Cluster {
    harness: Harness,
    usage: Arc<Usage>,
    controller: Arc<HorizontalPodAutoscalerController>,
}

fn deployment(name: &str) -> ResourceRef {
    ResourceRef::namespaced(DEPLOYMENTS.clone(), NS, name)
}

impl Cluster {
    fn new(aggregated: Arc<dyn AggregatedApi>) -> Self {
        let mut harness = Harness::new();
        let usage = Arc::new(Usage {
            clock: harness.ctx.clock.clone(),
            cpu: Mutex::new(Vec::new()),
        });
        let controller = HorizontalPodAutoscalerController::new(
            &harness.ctx,
            Arc::new(Resources),
            usage.clone(),
            aggregated,
            HpaConfig::default(),
        );
        harness.start(controller.clone());
        Self {
            harness,
            usage,
            controller,
        }
    }

    /// A Deployment's scale and its pods, running for an hour, each requesting one CPU.
    async fn workload(&self, name: &str, replicas: i32, pods: &[&'static str]) {
        let scale = json!({
            "apiVersion": "autoscaling/v1",
            "kind": "Scale",
            "metadata": {"name": name, "namespace": NS},
            "spec": {"replicas": replicas},
            "status": {"replicas": replicas, "selector": "app=web"},
        });
        self.harness.serve_scale_object(deployment(name), &scale);
        let started = Time(self.harness.now() - k8s_openapi::jiff::SignedDuration::from_hours(1));
        for pod in pods {
            let pod = json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": pod, "namespace": NS, "labels": {"app": "web"}},
                "spec": {"containers": [{"name": "main", "resources": {"requests": {"cpu": "1"}}}]},
                "status": {
                    "phase": "Running",
                    "startTime": started,
                    "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": started}],
                },
            });
            self.harness.create(&PODS, NS, &pod).await;
        }
    }

    fn set_usage(&self, cpu: &[(&'static str, i64)]) {
        *lock(&self.usage.cpu) = cpu.to_vec();
    }

    async fn autoscaler(&self, name: &str, target: &str, spec: Value) {
        let mut spec = spec;
        spec["scaleTargetRef"] =
            json!({"apiVersion": "apps/v1", "kind": "Deployment", "name": target});
        let body = json!({
            "apiVersion": "autoscaling/v2",
            "kind": "HorizontalPodAutoscaler",
            "metadata": {"name": name, "namespace": NS},
            "spec": spec,
        });
        self.harness
            .create(&HORIZONTAL_POD_AUTOSCALERS, NS, &body)
            .await;
        self.harness.settle().await;
    }

    fn replicas(&self, name: &str) -> i64 {
        self.harness.served_scale(deployment(name))["spec"]["replicas"]
            .as_i64()
            .unwrap()
    }

    async fn status(&self, name: &str) -> HorizontalPodAutoscalerStatus {
        let autoscaler: HorizontalPodAutoscaler = self
            .harness
            .get(&HORIZONTAL_POD_AUTOSCALERS, NS, name)
            .await;
        autoscaler.status.unwrap_or_default()
    }

    /// `(status, reason, message)` of a condition.
    async fn condition(&self, name: &str, condition_type: &str) -> (String, String, String) {
        let status = self.status(name).await;
        let condition = status
            .conditions
            .iter()
            .flatten()
            .find(|condition| condition.type_ == condition_type)
            .unwrap_or_else(|| panic!("no {condition_type} condition in {status:?}"));
        (
            condition.status.clone(),
            condition.reason.clone().unwrap_or_default(),
            condition.message.clone().unwrap_or_default(),
        )
    }

    async fn has_event(&self, reason: &str, message: &str) -> bool {
        let events = self.harness.events().await;
        events.iter().any(|(r, m)| r == reason && m == message)
    }
}

async fn resource_version(cluster: &Cluster) -> String {
    let object = cluster
        .harness
        .try_get(&HORIZONTAL_POD_AUTOSCALERS, NS, "web")
        .await
        .unwrap();
    object.meta.resource_version.to_string()
}

fn cpu(utilization: i32) -> Value {
    json!([{
        "type": "Resource",
        "resource": {"name": "cpu", "target": {"type": "Utilization", "averageUtilization": utilization}},
    }])
}

const WEB: [&str; 3] = ["web-0", "web-1", "web-2"];

#[tokio::test(start_paused = true)]
async fn scales_up_on_cpu_and_down_once_the_stabilization_window_has_passed() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    cluster.set_usage(&[("web-0", 300), ("web-1", 500), ("web-2", 700)]);
    cluster
        .autoscaler(
            "web",
            "web",
            json!({"minReplicas": 1, "maxReplicas": 10, "metrics": cpu(30)}),
        )
        .await;

    assert_eq!(cluster.replicas("web"), 5);
    let status = cluster.status("web").await;
    assert_eq!(status.current_replicas, Some(3));
    assert_eq!(status.desired_replicas, 5);
    assert!(status.last_scale_time.is_some());
    assert!(status.observed_generation.is_some());
    let metric = &status.current_metrics.as_ref().unwrap()[0];
    let current = &metric.resource.as_ref().unwrap().current;
    assert_eq!(metric.type_, "Resource");
    assert_eq!(current.average_utilization, Some(50));
    assert_eq!(current.average_value.as_ref().unwrap().0, "500m");
    assert_eq!(
        cluster.condition("web", "AbleToScale").await,
        (
            "True".to_owned(),
            "SucceededRescale".to_owned(),
            "the HPA controller was able to update the target scale to 5".to_owned()
        )
    );
    assert_eq!(
        cluster.condition("web", "ScalingActive").await,
        (
            "True".to_owned(),
            "ValidMetricFound".to_owned(),
            "the HPA was able to successfully calculate a replica count from cpu resource utilization (percentage of request)".to_owned()
        )
    );
    assert_eq!(
        cluster.condition("web", "ScalingLimited").await,
        (
            "False".to_owned(),
            "DesiredWithinRange".to_owned(),
            "the desired count is within the acceptable range".to_owned()
        )
    );
    assert!(
        cluster
            .has_event(
                "SuccessfulRescale",
                "New size: 5; reason: cpu resource utilization (percentage of request) above target"
            )
            .await
    );

    // The load is gone, but the recommendation of five holds for five minutes.
    cluster.set_usage(&[("web-0", 100), ("web-1", 100), ("web-2", 100)]);
    cluster.harness.advance(Duration::from_secs(120)).await;
    assert_eq!(cluster.replicas("web"), 5);
    let (_, reason, _) = cluster.condition("web", "AbleToScale").await;
    assert_eq!(reason, "ScaleDownStabilized");

    cluster.harness.advance(Duration::from_secs(240)).await;
    assert_eq!(cluster.replicas("web"), 1);
    assert!(
        cluster
            .has_event(
                "SuccessfulRescale",
                "New size: 1; reason: All metrics below target"
            )
            .await
    );
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_settled_autoscaler_is_not_written_again() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    cluster.set_usage(&[("web-0", 300), ("web-1", 300), ("web-2", 300)]);
    cluster
        .autoscaler(
            "web",
            "web",
            json!({"minReplicas": 1, "maxReplicas": 10, "metrics": cpu(30)}),
        )
        .await;
    assert_eq!(cluster.replicas("web"), 3);
    let before = resource_version(&cluster).await;
    cluster.harness.advance(Duration::from_secs(60)).await;
    assert_eq!(resource_version(&cluster).await, before);
    assert_eq!(cluster.status("web").await.desired_replicas, 3);
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_bounds_of_the_spec_hold_without_metrics() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 12, &WEB).await;
    cluster
        .autoscaler(
            "web",
            "web",
            json!({"minReplicas": 2, "maxReplicas": 10, "metrics": cpu(30)}),
        )
        .await;
    assert_eq!(cluster.replicas("web"), 10);
    assert!(
        cluster
            .has_event(
                "SuccessfulRescale",
                "New size: 10; reason: Current number of replicas above Spec.MaxReplicas"
            )
            .await
    );

    cluster.workload("small", 1, &[]).await;
    cluster
        .autoscaler(
            "small",
            "small",
            json!({"minReplicas": 2, "maxReplicas": 10, "metrics": cpu(30)}),
        )
        .await;
    assert_eq!(cluster.replicas("small"), 2);
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn the_maximum_and_the_scale_up_limit_cap_the_recommendation() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    cluster.set_usage(&[("web-0", 900), ("web-1", 900), ("web-2", 900)]);
    cluster
        .autoscaler(
            "web",
            "web",
            json!({"minReplicas": 1, "maxReplicas": 4, "metrics": cpu(30)}),
        )
        .await;
    assert_eq!(cluster.replicas("web"), 4);
    assert_eq!(
        cluster.condition("web", "ScalingLimited").await,
        (
            "True".to_owned(),
            "TooManyReplicas".to_owned(),
            "the desired replica count is more than the maximum replica count".to_owned()
        )
    );

    cluster.harness.stop().await;

    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    cluster.set_usage(&[("web-0", 900), ("web-1", 900), ("web-2", 900)]);
    cluster
        .autoscaler(
            "web",
            "web",
            json!({"minReplicas": 1, "maxReplicas": 100, "metrics": cpu(30)}),
        )
        .await;
    assert_eq!(cluster.replicas("web"), 6);
    let (limited, reason, _) = cluster.condition("web", "ScalingLimited").await;
    assert_eq!((&*limited, &*reason), ("True", "ScaleUpLimit"));
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn missing_metrics_stop_scaling_and_say_why() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    cluster
        .autoscaler(
            "web",
            "web",
            json!({"minReplicas": 1, "maxReplicas": 10, "metrics": cpu(30)}),
        )
        .await;
    assert_eq!(cluster.replicas("web"), 3);
    let cause = "failed to get cpu utilization: unable to get metrics for resource cpu: no metrics returned from resource metrics API";
    assert_eq!(
        cluster.condition("web", "ScalingActive").await,
        (
            "False".to_owned(),
            "FailedGetResourceMetric".to_owned(),
            format!("the HPA was unable to compute the replica count: {cause}")
        )
    );
    let (able, reason, _) = cluster.condition("web", "AbleToScale").await;
    assert_eq!((&*able, &*reason), ("True", "SucceededGetScale"));
    assert_eq!(cluster.status("web").await.current_replicas, Some(3));
    assert!(cluster.has_event("FailedGetResourceMetric", cause).await);
    assert!(
        cluster
            .has_event(
                "FailedComputeMetricsReplicas",
                &format!(
                    "invalid metrics (1 invalid out of 1), first error is: failed to get cpu resource metric value: {cause}"
                )
            )
            .await
    );
    cluster.harness.stop().await;
}

fn with_custom_metric(utilization: i32) -> Value {
    let mut metrics = cpu(utilization);
    metrics.as_array_mut().unwrap().push(json!({
        "type": "Pods",
        "pods": {"metric": {"name": "qps"}, "target": {"type": "AverageValue", "averageValue": "10"}},
    }));
    metrics
}

#[tokio::test(start_paused = true)]
async fn an_unavailable_custom_metric_blocks_scaling_down_but_not_up() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    cluster.set_usage(&[("web-0", 500), ("web-1", 500), ("web-2", 500)]);
    let spec = json!({"minReplicas": 1, "maxReplicas": 10, "metrics": with_custom_metric(30)});
    cluster.autoscaler("up", "web", spec).await;
    assert_eq!(cluster.replicas("web"), 5);
    let (active, reason, _) = cluster.condition("up", "ScalingActive").await;
    assert_eq!((&*active, &*reason), ("True", "ValidMetricFound"));
    let cause = "unable to get metric qps: unable to fetch metrics from custom metrics API: the server could not find the requested resource";
    assert!(cluster.has_event("FailedGetPodsMetric", cause).await);

    cluster
        .harness
        .delete(&HORIZONTAL_POD_AUTOSCALERS, NS, "up")
        .await;
    cluster.harness.settle().await;
    assert!(!lock(&cluster.controller.selectors).contains_key(&ObjectKey::new(NS, "up")));
    cluster.harness.advance(Duration::from_secs(20)).await;
    assert!(!lock(&cluster.controller.histories).contains_key(&ObjectKey::new(NS, "up")));
    cluster.set_usage(&[("web-0", 50), ("web-1", 50), ("web-2", 50)]);
    let spec = json!({"minReplicas": 1, "maxReplicas": 10, "metrics": with_custom_metric(30)});
    cluster.autoscaler("down", "web", spec).await;
    assert_eq!(cluster.replicas("web"), 5);
    assert_eq!(
        cluster.condition("down", "ScalingActive").await,
        (
            "False".to_owned(),
            "FailedGetPodsMetric".to_owned(),
            format!("the HPA was unable to compute the replica count: {cause}")
        )
    );
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_target_at_zero_is_left_alone() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 0, &[]).await;
    cluster
        .autoscaler(
            "web",
            "web",
            json!({"minReplicas": 1, "maxReplicas": 10, "metrics": cpu(30)}),
        )
        .await;
    assert_eq!(cluster.replicas("web"), 0);
    assert_eq!(
        cluster.condition("web", "ScalingActive").await,
        (
            "False".to_owned(),
            "ScalingDisabled".to_owned(),
            "scaling is disabled since the replica count of the target is zero".to_owned()
        )
    );
    let status = cluster.status("web").await;
    assert_eq!(
        (status.current_replicas, status.desired_replicas),
        (None, 0)
    );
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_target_that_cannot_be_scaled_is_reported() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    let body = json!({
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": "widget", "namespace": NS},
        "spec": {
            "scaleTargetRef": {"apiVersion": "example.com/v1", "kind": "Widget", "name": "w"},
            "maxReplicas": 3,
        },
    });
    cluster
        .harness
        .create(&HORIZONTAL_POD_AUTOSCALERS, NS, &body)
        .await;
    cluster
        .autoscaler("gone", "gone", json!({"maxReplicas": 3}))
        .await;
    let cause = "no matches for kind \"Widget\" in group \"example.com\"";
    assert_eq!(
        cluster.condition("widget", "AbleToScale").await,
        (
            "False".to_owned(),
            "FailedGetScale".to_owned(),
            format!("the HPA controller was unable to get the target's current scale: {cause}")
        )
    );
    assert!(cluster.has_event("FailedGetScale", cause).await);
    let (able, reason, _) = cluster.condition("gone", "AbleToScale").await;
    assert_eq!((&*able, &*reason), ("False", "FailedGetScale"));
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_behavior_limits_the_rate_of_scaling_up() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    cluster.set_usage(&[("web-0", 500), ("web-1", 500), ("web-2", 500)]);
    let behavior =
        json!({"scaleUp": {"policies": [{"type": "Pods", "value": 1, "periodSeconds": 60}]}});
    let spec =
        json!({"minReplicas": 1, "maxReplicas": 10, "metrics": cpu(30), "behavior": behavior});
    cluster.autoscaler("web", "web", spec).await;
    assert_eq!(cluster.replicas("web"), 4);
    assert_eq!(
        cluster.condition("web", "ScalingLimited").await,
        (
            "True".to_owned(),
            "ScaleUpLimit".to_owned(),
            "the desired replica count is increasing faster than the maximum scale rate".to_owned()
        )
    );
    cluster.harness.advance(Duration::from_secs(40)).await;
    assert_eq!(cluster.replicas("web"), 4);
    cluster.harness.advance(Duration::from_secs(30)).await;
    assert_eq!(cluster.replicas("web"), 5);
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_configured_tolerance_replaces_the_default() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    // 5% over the target: inside the default tolerance, outside one of 1%.
    cluster.set_usage(&[("web-0", 525), ("web-1", 525), ("web-2", 525)]);
    cluster
        .autoscaler(
            "default",
            "web",
            json!({"maxReplicas": 10, "metrics": cpu(50)}),
        )
        .await;
    assert_eq!(cluster.replicas("web"), 3);
    cluster
        .harness
        .delete(&HORIZONTAL_POD_AUTOSCALERS, NS, "default")
        .await;
    cluster.harness.settle().await;
    let behavior = json!({"scaleUp": {"tolerance": "10m"}});
    cluster
        .autoscaler(
            "tight",
            "web",
            json!({"maxReplicas": 10, "metrics": cpu(50), "behavior": behavior}),
        )
        .await;
    let status = cluster.status("tight").await;
    assert_eq!(cluster.replicas("web"), 4, "{status:?}");
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn an_external_metric_is_read_through_the_aggregated_api() {
    let external = Arc::new(External {
        value: Mutex::new("300"),
        paths: Mutex::new(Vec::new()),
    });
    let cluster = Cluster::new(external.clone());
    cluster.workload("web", 3, &WEB).await;
    let metrics = json!([{
        "type": "External",
        "external": {
            "metric": {"name": "queue", "selector": {"matchLabels": {"queue": "jobs"}}},
            "target": {"type": "Value", "value": "100"},
        },
    }]);
    cluster
        .autoscaler("web", "web", json!({"maxReplicas": 20, "metrics": metrics}))
        .await;
    // Three times the target over three ready pods asks for nine; one step goes to six.
    assert_eq!(cluster.replicas("web"), 6);
    assert_eq!(
        lock(&external.paths)[0],
        "/apis/external.metrics.k8s.io/v1beta1/namespaces/default/queue?labelSelector=queue%3Djobs"
    );
    let status = cluster.status("web").await;
    let current = &status.current_metrics.as_ref().unwrap()[0]
        .external
        .as_ref()
        .unwrap()
        .current;
    assert_eq!(current.value.as_ref().unwrap().0, "300");
    let (_, _, message) = cluster.condition("web", "ScalingActive").await;
    assert_eq!(
        message,
        "the HPA was able to successfully calculate a replica count from external metric queue(&LabelSelector{MatchLabels:map[string]string{queue: jobs,},MatchExpressions:[]LabelSelectorRequirement{},})"
    );
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_target_the_controller_took_to_zero_comes_back_with_its_metric() {
    let external = Arc::new(External {
        value: Mutex::new("0"),
        paths: Mutex::new(Vec::new()),
    });
    let cluster = Cluster::new(external.clone());
    cluster.workload("web", 3, &WEB).await;
    cluster.workload("other", 0, &[]).await;
    let spec = json!({"minReplicas": 0, "maxReplicas": 20, "metrics": [{
        "type": "External",
        "external": {"metric": {"name": "queue"}, "target": {"type": "Value", "value": "100"}},
    }]});
    cluster.autoscaler("web", "web", spec.clone()).await;
    cluster.harness.advance(Duration::from_secs(360)).await;
    assert_eq!(cluster.replicas("web"), 0);
    let to_zero = (
        "True".to_owned(),
        "ScaledToZero".to_owned(),
        "the HPA controller scaled the workload to zero".to_owned(),
    );
    assert_eq!(cluster.condition("web", "ScaledToZero").await, to_zero);

    // It stays there for as long as the metric asks for nothing.
    cluster.harness.advance(Duration::from_secs(60)).await;
    assert_eq!(cluster.replicas("web"), 0);
    assert_eq!(cluster.condition("web", "ScaledToZero").await, to_zero);

    *lock(&external.value) = "250";
    cluster.harness.advance(Duration::from_secs(20)).await;
    assert_eq!(cluster.replicas("web"), 3);
    assert_eq!(
        cluster.condition("web", "ScaledToZero").await,
        (
            "False".to_owned(),
            "NotScaledToZero".to_owned(),
            "the HPA controller did not scale the workload to zero".to_owned()
        )
    );

    // What someone else took to zero is theirs to bring back.
    cluster.autoscaler("other", "other", spec).await;
    cluster.harness.advance(Duration::from_secs(20)).await;
    assert_eq!(cluster.replicas("other"), 0);
    let (active, reason, _) = cluster.condition("other", "ScalingActive").await;
    assert_eq!((&*active, &*reason), ("False", "ScalingDisabled"));
    cluster.harness.stop().await;
}

#[tokio::test(start_paused = true)]
async fn two_autoscalers_over_the_same_pods_both_stop() {
    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    cluster.workload("twin", 3, &[]).await;
    cluster.set_usage(&[("web-0", 300), ("web-1", 300), ("web-2", 300)]);
    cluster
        .autoscaler("a", "web", json!({"maxReplicas": 10, "metrics": cpu(30)}))
        .await;
    cluster
        .autoscaler("b", "twin", json!({"maxReplicas": 10, "metrics": cpu(30)}))
        .await;
    cluster.harness.advance(Duration::from_secs(20)).await;
    for name in ["a", "b"] {
        assert_eq!(
            cluster.condition(name, "ScalingActive").await,
            (
                "False".to_owned(),
                "AmbiguousSelector".to_owned(),
                "pods by selector app=web are controlled by more than one HPA (e.g. [{a default} {b default}])"
                    .to_owned()
            )
        );
    }
    cluster.harness.stop().await;
}

#[test]
fn selectors_in_messages() {
    assert_eq!(selector_text(None), "nil");
    let selector: LabelSelector = serde_json::from_value(json!({
        "matchLabels": {"b": "2", "a": "1"},
        "matchExpressions": [{"key": "tier", "operator": "In", "values": ["x", "y"]}],
    }))
    .unwrap();
    assert_eq!(
        selector_text(Some(&selector)),
        "&LabelSelector{MatchLabels:map[string]string{a: 1,b: 2,},MatchExpressions:[]LabelSelectorRequirement{LabelSelectorRequirement{Key:tier,Operator:In,Values:[x y],},},}"
    );
}

type Labels = [(&'static str, &'static str)];

fn measured(name: &str, labels: &Labels) -> f64 {
    let name = format!("horizontal_pod_autoscaler_controller_{name}");
    metric(&monitor::METRICS, &name, labels)
}

#[tokio::test(start_paused = true)]
async fn evaluations_and_their_metrics_are_measured() {
    const NO_ERROR: (&str, &str) = ("error", "none");
    const UP: (&str, &str) = ("action", "scale_up");
    const NONE: (&str, &str) = ("action", "none");
    const RESOURCE: (&str, &str) = ("metric_type", "Resource");
    let expected: [(&str, &Labels); 9] = [
        ("reconciliations_total", &[UP, NO_ERROR]),
        ("reconciliations_total", &[NONE, NO_ERROR]),
        ("reconciliations_total", &[NONE, ("error", "internal")]),
        ("reconciliations_total", &[NONE, ("error", "spec")]),
        ("reconciliation_duration_seconds_count", &[UP, NO_ERROR]),
        ("metric_computation_total", &[UP, NO_ERROR, RESOURCE]),
        (
            "metric_computation_total",
            &[NONE, ("error", "internal"), RESOURCE],
        ),
        (
            "metric_computation_total",
            &[NONE, ("error", "spec"), ("metric_type", "Unheard")],
        ),
        (
            "metric_computation_duration_seconds_count",
            &[UP, NO_ERROR, RESOURCE],
        ),
    ];
    let before = expected.map(|(name, labels)| measured(name, labels));

    let cluster = Cluster::new(Arc::new(NoAggregatedApi));
    cluster.workload("web", 3, &WEB).await;
    cluster.set_usage(&[("web-0", 300), ("web-1", 500), ("web-2", 700)]);
    let spec = json!({"minReplicas": 1, "maxReplicas": 10, "metrics": cpu(30)});
    cluster.autoscaler("web", "web", spec).await;
    assert_eq!(cluster.replicas("web"), 5);
    // Within the tolerance: nothing to do.
    cluster.set_usage(&[("web-0", 300), ("web-1", 300), ("web-2", 300)]);
    cluster.harness.advance(Duration::from_secs(16)).await;
    cluster.set_usage(&[]);
    cluster.harness.advance(Duration::from_secs(16)).await;
    let odd = json!({"maxReplicas": 10, "metrics": [{"type": "Unheard"}]});
    cluster.workload("odd", 1, &[]).await;
    cluster
        .harness
        .delete(&HORIZONTAL_POD_AUTOSCALERS, NS, "web")
        .await;
    cluster.autoscaler("odd", "odd", odd).await;

    for ((name, labels), before) in expected.into_iter().zip(before) {
        assert!(measured(name, labels) >= before + 1.0, "{name} {labels:?}");
    }
    cluster.harness.stop().await;
}
