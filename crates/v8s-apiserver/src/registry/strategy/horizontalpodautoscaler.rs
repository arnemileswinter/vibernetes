mod v1;

use serde_json::json;
use v8s_api::meta::validation::is_path_segment_name;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{self, at, child_mut, default_to, existing_mut, int, list, string};
use super::apimachinery::{dns1123_label, nonnegative};
use super::resources::{RequirementOptions, quantity, validate_container_name};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub use self::v1::HorizontalPodAutoscalerV1;

pub struct HorizontalPodAutoscaler;

const DEFAULT_CPU_UTILIZATION: i64 = 80;
const MAX_PERIOD_SECONDS: i64 = 1800;
const MAX_STABILIZATION_WINDOW_SECONDS: i64 = 3600;
const METRIC_SOURCE_TYPES: [&str; 5] = [
    "ContainerResource",
    "External",
    "Object",
    "Pods",
    "Resource",
];
const METRIC_SOURCE_FIELDS: [(&str, &str); 5] = [
    ("Object", "object"),
    ("External", "external"),
    ("Pods", "pods"),
    ("Resource", "resource"),
    ("ContainerResource", "containerResource"),
];
const SELECT_POLICIES: [&str; 3] = ["Disabled", "Max", "Min"];
const POLICY_TYPES: [&str; 2] = ["Percent", "Pods"];
/// How many metrics the table shows.
const SHOWN_METRICS: usize = 2;

fn default_cpu_metric() -> Value {
    json!({
        "type": "Resource",
        "resource": {
            "name": "cpu",
            "target": {"type": "Utilization", "averageUtilization": DEFAULT_CPU_UTILIZATION},
        },
    })
}

fn default_rules(rules: Option<&Value>, mut defaults: Value) -> Value {
    for key in [
        "selectPolicy",
        "stabilizationWindowSeconds",
        "policies",
        "tolerance",
    ] {
        if let Some(value) = rules.and_then(|rules| access::field(rules, key)) {
            defaults[key] = value.clone();
        }
    }
    defaults
}

fn set_defaults(object: &mut Value) {
    let Some(spec) = child_mut(object, "spec") else {
        return;
    };
    default_to(spec, "minReplicas", 1);
    if list(spec, "metrics").is_empty() {
        access::set(spec, "metrics", json!([default_cpu_metric()]));
    }
    if let Some(behavior) = existing_mut(spec, "behavior") {
        let up = json!({
            "stabilizationWindowSeconds": 0,
            "selectPolicy": "Max",
            "policies": [
                {"type": "Pods", "value": 4, "periodSeconds": 15},
                {"type": "Percent", "value": 100, "periodSeconds": 15},
            ],
        });
        let down = json!({
            "selectPolicy": "Max",
            "policies": [{"type": "Percent", "value": 100, "periodSeconds": 15}],
        });
        behavior["scaleUp"] = default_rules(access::field(behavior, "scaleUp"), up);
        behavior["scaleDown"] = default_rules(access::field(behavior, "scaleDown"), down);
    }
}

struct ReferenceOptions {
    allow_empty_group: bool,
    allow_invalid_api_version: bool,
}

fn api_version_error(reference: &Value, options: &ReferenceOptions) -> Option<String> {
    if options.allow_invalid_api_version {
        return None;
    }
    let api_version = string(reference, "apiVersion");
    let group = match api_version.matches('/').count() {
        0 => "",
        1 => api_version.split('/').next().unwrap_or_default(),
        _ => return Some(format!("unexpected GroupVersion string: {api_version}")),
    };
    (!options.allow_empty_group && group.is_empty())
        .then(|| "apiVersion must specify API group".to_owned())
}

fn cross_version_reference(
    reference: &Value,
    path: &Path,
    options: &ReferenceOptions,
) -> ErrorList {
    let mut errors = ErrorList::new();
    for key in ["kind", "name"] {
        let value = string(reference, key);
        let path = path.child(key);
        if value.is_empty() {
            errors.push(Error::required(&path, ""));
        }
        for message in is_path_segment_name(value) {
            errors.push(Error::invalid(&path, value, message));
        }
    }
    if let Some(message) = api_version_error(reference, options) {
        errors.push(Error::invalid(
            &path.child("apiVersion"),
            string(reference, "apiVersion"),
            message,
        ));
    }
    errors
}

pub(super) fn empty() -> &'static Value {
    static EMPTY: Value = Value::Null;
    &EMPTY
}

fn metric_target(target: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let kind = string(target, "type");
    if kind.is_empty() {
        errors.push(Error::required(
            &path.child("type"),
            "must specify a metric target type",
        ));
    }
    if !["Utilization", "Value", "AverageValue"].contains(&kind) {
        errors.push(Error::invalid(
            &path.child("type"),
            kind,
            "must be either Utilization, Value, or AverageValue",
        ));
    }
    for key in ["value", "averageValue"] {
        if let Some(value) = access::field(target, key)
            && quantity(value).is_none_or(|quantity| quantity.sign() != 1)
        {
            errors.push(Error::invalid(
                &path.child(key),
                BadValue::Json(value.clone()),
                "must be positive",
            ));
        }
    }
    if let Some(utilization) = int(target, "averageUtilization")
        && utilization < 1
    {
        errors.push(Error::invalid(
            &path.child("averageUtilization"),
            utilization,
            "must be greater than 0",
        ));
    }
    errors
}

fn metric_identifier(metric: &Value, path: &Path) -> ErrorList {
    let name = string(metric, "name");
    if name.is_empty() {
        return Error::required(&path.child("name"), "must specify a metric name").into();
    }
    is_path_segment_name(name)
        .into_iter()
        .map(|message| Error::invalid(&path.child("name"), name, message))
        .collect()
}

fn has(target: &Value, key: &str) -> bool {
    access::field(target, key).is_some()
}

fn resource_target(target: &Value, path: &Path) -> ErrorList {
    let mut errors = metric_target(target, path);
    let (utilization, value) = (
        has(target, "averageUtilization"),
        has(target, "averageValue"),
    );
    if !utilization && !value {
        errors.push(Error::required(
            &path.child("averageUtilization"),
            "must set either a target raw value or a target utilization",
        ));
    }
    if utilization && value {
        errors.push(Error::forbidden(
            &path.child("averageValue"),
            "may not set both a target raw value and a target utilization",
        ));
    }
    errors
}

fn metric_source(kind: &str, source: &Value, path: &Path, object: &ReferenceOptions) -> ErrorList {
    let mut errors = ErrorList::new();
    let target = access::field(source, "target").unwrap_or(empty());
    let target_path = path.child("target");
    let metric = access::field(source, "metric").unwrap_or(empty());
    match kind {
        "object" => {
            let described = access::field(source, "describedObject").unwrap_or(empty());
            errors.append(cross_version_reference(
                described,
                &path.child("describedObject"),
                object,
            ));
            errors.append(metric_identifier(metric, &path.child("metric")));
            errors.append(metric_target(target, &target_path));
            if !has(target, "value") && !has(target, "averageValue") {
                errors.push(Error::required(
                    &target_path.child("averageValue"),
                    "must set either a target value or averageValue",
                ));
            }
        }
        "external" => {
            errors.append(metric_identifier(metric, &path.child("metric")));
            errors.append(metric_target(target, &target_path));
            if !has(target, "value") && !has(target, "averageValue") {
                errors.push(Error::required(
                    &target_path.child("averageValue"),
                    "must set either a target value for metric or a per-pod target",
                ));
            }
            if has(target, "value") && has(target, "averageValue") {
                errors.push(Error::forbidden(
                    &target_path.child("value"),
                    "may not set both a target value for metric and a per-pod target",
                ));
            }
        }
        "pods" => {
            errors.append(metric_identifier(metric, &path.child("metric")));
            errors.append(metric_target(target, &target_path));
            if !has(target, "averageValue") {
                errors.push(Error::required(
                    &target_path.child("averageValue"),
                    "must specify a positive target averageValue",
                ));
            }
        }
        "resource" => {
            if string(source, "name").is_empty() {
                errors.push(Error::required(
                    &path.child("name"),
                    "must specify a resource name",
                ));
            }
            errors.append(resource_target(target, &target_path));
        }
        _ => {
            let name = string(source, "name");
            if name.is_empty() {
                errors.push(Error::required(
                    &path.child("name"),
                    "must specify a resource name",
                ));
            } else {
                errors.append(validate_container_name(
                    name,
                    &path.child("name"),
                    RequirementOptions::default(),
                ));
            }
            let container = string(source, "container");
            if container.is_empty() {
                errors.push(Error::required(
                    &path.child("container"),
                    "must specify a container",
                ));
            } else {
                errors.append(dns1123_label(container, &path.child("container")));
            }
            errors.append(resource_target(target, &target_path));
        }
    }
    errors
}

fn metric_spec(spec: &Value, path: &Path, object: &ReferenceOptions) -> ErrorList {
    let mut errors = ErrorList::new();
    let kind = string(spec, "type");
    let unsupported = || Error::not_supported(&path.child("type"), kind, &METRIC_SOURCE_TYPES);
    if kind.is_empty() {
        errors.push(Error::required(
            &path.child("type"),
            "must specify a metric source type",
        ));
    }
    if !METRIC_SOURCE_TYPES.contains(&kind) {
        errors.push(unsupported());
    }
    let present: Vec<&str> = METRIC_SOURCE_FIELDS
        .iter()
        .map(|(_, field)| *field)
        .filter(|field| has(spec, field))
        .collect();
    if let Some(first) = present.first() {
        let source = access::field(spec, first).unwrap_or(empty());
        errors.append(metric_source(first, source, &path.child(first), object));
    }
    let expected = METRIC_SOURCE_FIELDS
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, field)| *field);
    match expected {
        Some(field) if !has(spec, field) => errors.push(Error::required(
            &path.child(field),
            "must populate information for the given metric source",
        )),
        Some(_) => {}
        None => errors.push(unsupported()),
    }
    if present.len() != 1 {
        let mut others: Vec<&str> = present
            .into_iter()
            .filter(|field| Some(*field) != expected)
            .collect();
        others.sort_unstable();
        for field in others {
            errors.push(Error::forbidden(
                &path.child(field),
                "must populate the given metric source only",
            ));
        }
    }
    errors
}

fn scaling_rules(rules: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    if let Some(window) = int(rules, "stabilizationWindowSeconds") {
        let window_path = path.child("stabilizationWindowSeconds");
        if window < 0 {
            errors.push(Error::invalid(
                &window_path,
                window,
                "must be greater than or equal to zero",
            ));
        }
        if window > MAX_STABILIZATION_WINDOW_SECONDS {
            errors.push(Error::invalid(
                &window_path,
                window,
                format!("must be less than or equal to {MAX_STABILIZATION_WINDOW_SECONDS}"),
            ));
        }
    }
    if let Some(policy) = access::opt_string(rules, "selectPolicy")
        && !SELECT_POLICIES.contains(&policy)
    {
        errors.push(Error::not_supported(
            &path.child("selectPolicy"),
            policy,
            &SELECT_POLICIES,
        ));
    }
    let policies = list(rules, "policies");
    if policies.is_empty() {
        errors.push(Error::required(
            &path.child("policies"),
            "must specify at least one Policy",
        ));
    }
    for (i, policy) in policies.iter().enumerate() {
        let path = path.child("policies").index(i);
        let kind = string(policy, "type");
        if !POLICY_TYPES.contains(&kind) {
            errors.push(Error::not_supported(
                &path.child("type"),
                kind,
                &POLICY_TYPES,
            ));
        }
        let value = int(policy, "value").unwrap_or(0);
        if value <= 0 {
            errors.push(Error::invalid(
                &path.child("value"),
                value,
                "must be greater than zero",
            ));
        }
        let period = int(policy, "periodSeconds").unwrap_or(0);
        if period <= 0 {
            errors.push(Error::invalid(
                &path.child("periodSeconds"),
                period,
                "must be greater than zero",
            ));
        }
        if period > MAX_PERIOD_SECONDS {
            errors.push(Error::invalid(
                &path.child("periodSeconds"),
                period,
                format!("must be less than or equal to {MAX_PERIOD_SECONDS}"),
            ));
        }
    }
    if let Some(tolerance) = access::field(rules, "tolerance")
        && quantity(tolerance).is_none_or(|quantity| quantity.sign() < 0)
    {
        errors.push(Error::invalid(
            &path.child("tolerance"),
            tolerance.as_str().unwrap_or_default(),
            "must be greater than or equal to 0",
        ));
    }
    errors
}

fn target_ref(object: &Value) -> &Value {
    at(object, "spec/scaleTargetRef").unwrap_or(empty())
}

fn validate_spec(object: &Value, old: Option<&Value>) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("spec");
    let spec = access::field(object, "spec").unwrap_or(empty());
    let min = int(spec, "minReplicas");
    let max = int(spec, "maxReplicas").unwrap_or(0);
    if let Some(min) = min
        && min < 0
    {
        errors.push(Error::invalid(
            &path.child("minReplicas"),
            min,
            "must be greater than or equal to 0",
        ));
    }
    if max == 0 {
        errors.push(Error::required(
            &path.child("maxReplicas"),
            "must be set and greater than 0",
        ));
    } else if max < 0 {
        errors.push(Error::invalid(
            &path.child("maxReplicas"),
            max,
            "must be greater than or equal to 1",
        ));
    }
    if min.is_some_and(|min| max < min) {
        errors.push(Error::invalid(
            &path.child("maxReplicas"),
            max,
            "must be greater than or equal to `minReplicas`",
        ));
    }

    let reference = target_ref(object);
    let unchanged = old.is_some_and(|old| {
        let old = target_ref(old);
        string(old, "apiVersion") == string(reference, "apiVersion")
            && string(old, "kind") == string(reference, "kind")
    });
    let target_options = ReferenceOptions {
        allow_invalid_api_version: unchanged,
        allow_empty_group: !unchanged && string(reference, "kind") == "ReplicationController",
    };
    errors.append(cross_version_reference(
        reference,
        &path.child("scaleTargetRef"),
        &target_options,
    ));

    let mut object_options = ReferenceOptions {
        allow_empty_group: true,
        allow_invalid_api_version: false,
    };
    object_options.allow_invalid_api_version = old.is_some_and(|old| {
        at(old, "spec/metrics")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|metric| string(metric, "type") == "Object")
            .filter_map(|metric| at(metric, "object/describedObject"))
            .any(|described| api_version_error(described, &object_options).is_some())
    });
    let metrics = list(spec, "metrics");
    let metrics_path = path.child("metrics");
    for (i, metric) in metrics.iter().enumerate() {
        errors.append(metric_spec(metric, &metrics_path.index(i), &object_options));
    }
    let scales_to_zero = metrics
        .iter()
        .any(|metric| ["Object", "External"].contains(&string(metric, "type")));
    if min == Some(0) && !scales_to_zero {
        errors.push(Error::forbidden(
            &metrics_path,
            "must specify at least one Object or External metric to support scaling to zero \
             replicas",
        ));
    }

    if let Some(behavior) = access::field(spec, "behavior") {
        for key in ["scaleUp", "scaleDown"] {
            if let Some(rules) = access::field(behavior, key) {
                errors.append(scaling_rules(rules, &path.child("behavior").child(key)));
            }
        }
    }
    errors
}

fn validate_status(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("status");
    let status = access::field(object, "status").unwrap_or(empty());
    for (i, condition) in list(status, "conditions").iter().enumerate() {
        if let Some(generation) = int(condition, "observedGeneration") {
            errors.append(nonnegative(
                generation,
                &path
                    .child("conditions")
                    .index(i)
                    .child("observedGeneration"),
            ));
        }
    }
    for key in ["currentReplicas", "desiredReplicas"] {
        errors.append(nonnegative(int(status, key).unwrap_or(0), &path.child(key)));
    }
    errors
}

fn quantity_text(value: Option<&Value>) -> String {
    value
        .and_then(quantity)
        .map_or_else(|| "<nil>".to_owned(), |quantity| quantity.to_string())
}

fn percent(value: Option<&Value>) -> Option<String> {
    Some(format!("{}%", value?.as_i64()?))
}

/// The targets column: current against wanted value of the first two metrics.
fn format_metrics(spec: &[Value], status: &[Value]) -> String {
    if spec.is_empty() {
        return "<none>".to_owned();
    }
    let unknown = || "<unknown>".to_owned();
    let entries: Vec<String> = spec
        .iter()
        .enumerate()
        .map(|(i, metric)| {
            let field = METRIC_SOURCE_FIELDS
                .iter()
                .find(|(name, _)| *name == string(metric, "type"))
                .map(|(_, field)| *field);
            let Some(field) = field else {
                return "<unknown type>".to_owned();
            };
            let target = |key: &str| at(metric, &format!("{field}/target/{key}"));
            let current = status
                .get(i)
                .and_then(|status| at(status, &format!("{field}/current")));
            let current_of = |key: &str| current.and_then(|current| access::field(current, key));
            match field {
                "external" | "object" => {
                    if target("averageValue").is_some() {
                        let current = current_of("averageValue")
                            .map_or_else(unknown, |value| quantity_text(Some(value)));
                        format!("{current}/{} (avg)", quantity_text(target("averageValue")))
                    } else {
                        let current =
                            current.map_or_else(unknown, |_| quantity_text(current_of("value")));
                        format!("{current}/{}", quantity_text(target("value")))
                    }
                }
                "pods" => {
                    let current =
                        current.map_or_else(unknown, |_| quantity_text(current_of("averageValue")));
                    format!("{current}/{}", quantity_text(target("averageValue")))
                }
                _ => {
                    let name = at(metric, &format!("{field}/name"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if target("averageValue").is_some() {
                        let current = current
                            .map_or_else(unknown, |_| quantity_text(current_of("averageValue")));
                        format!(
                            "{name}: {current}/{}",
                            quantity_text(target("averageValue"))
                        )
                    } else {
                        let current =
                            percent(current_of("averageUtilization")).unwrap_or_else(unknown);
                        let target = percent(target("averageUtilization"))
                            .unwrap_or_else(|| "<auto>".to_owned());
                        format!("{name}: {current}/{target}")
                    }
                }
            }
        })
        .collect();
    let shown = entries
        .iter()
        .take(SHOWN_METRICS)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if entries.len() > SHOWN_METRICS {
        format!("{shown} + {} more...", entries.len() - SHOWN_METRICS)
    } else {
        shown
    }
}

impl Strategy for HorizontalPodAutoscaler {
    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 7] = [
            NAME_COLUMN,
            Column::new(
                "Reference",
                "string",
                "scaleTargetRef points to the target resource to scale, and is used to the pods \
                 for which metrics should be collected, as well as to actually change the \
                 replica count.",
            ),
            Column::new(
                "Targets",
                "string",
                "metrics contains the specifications for which to use to calculate the desired \
                 replica count (the maximum replica count across all metrics will be used).  \
                 The desired replica count is calculated multiplying the ratio between the \
                 target value and the current value by the current number of pods.  Ergo, \
                 metrics used must decrease as the pod count is increased, and vice-versa.  See \
                 the individual metric source types for more information about how each type of \
                 metric must respond. If not set, the default metric will be set to 80% average \
                 CPU utilization.",
            ),
            Column::new(
                "MinPods",
                "string",
                "minReplicas is the lower limit for the number of replicas to which the \
                 autoscaler can scale down.  It defaults to 1 pod.  minReplicas is allowed to \
                 be 0 if the alpha feature gate HPAScaleToZero is enabled and at least one \
                 Object or External metric is configured.  Scaling is active as long as at \
                 least one metric value is available.",
            ),
            Column::new(
                "MaxPods",
                "string",
                "maxReplicas is the upper limit for the number of replicas to which the \
                 autoscaler can scale up. It cannot be less that minReplicas.",
            ),
            Column::new(
                "Replicas",
                "string",
                "currentReplicas is current number of replicas of pods managed by this \
                 autoscaler, as last seen by the autoscaler.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let reference = target_ref(object);
        let spec = access::field(object, "spec").unwrap_or(empty());
        let status = access::field(object, "status").unwrap_or(empty());
        let min =
            int(spec, "minReplicas").map_or_else(|| "<unset>".to_owned(), |min| min.to_string());
        vec![
            format!(
                "{}/{}",
                string(reference, "kind"),
                string(reference, "name")
            )
            .into(),
            format_metrics(list(spec, "metrics"), list(status, "currentMetrics")).into(),
            min.into(),
            int(spec, "maxReplicas").unwrap_or(0).into(),
            int(status, "currentReplicas").unwrap_or(0).into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        set_defaults(object);
        object["status"] = json!({"currentMetrics": null, "desiredReplicas": 0});
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(object, None)
    }

    fn canonicalize(&self, object: &mut Value) {
        if let Some(status) = child_mut(object, "status") {
            if access::field(status, "currentMetrics").is_none() {
                status["currentMetrics"] = Value::Null;
            }
            default_to(status, "desiredReplicas", 0);
        }
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            validate_status(object)
        } else {
            validate_spec(object, Some(old))
        }
    }
}

#[cfg(test)]
mod tests;
