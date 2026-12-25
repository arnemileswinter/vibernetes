//! autoscaling/v1 as a view of the v2 object that is stored: what v1 cannot say travels in
//! annotations.

use serde_json::{Map, json};
use v8s_api::status::field::ErrorList;
use v8s_api::value::Value;

use super::super::access::{self, at, int, list, string};
use super::super::resources::quantity;
use super::super::{Column, Context, Generation, Strategy};
use super::{DEFAULT_CPU_UTILIZATION, HorizontalPodAutoscaler, default_cpu_metric, empty};
use crate::registry::{Conversion, Target};

pub struct HorizontalPodAutoscalerV1;

const V1: &str = "autoscaling/v1";
const V2: &str = "autoscaling/v2";
const METRICS: &str = "autoscaling.alpha.kubernetes.io/metrics";
const CURRENT_METRICS: &str = "autoscaling.alpha.kubernetes.io/current-metrics";
const CONDITIONS: &str = "autoscaling.alpha.kubernetes.io/conditions";
const BEHAVIOR: &str = "autoscaling.alpha.kubernetes.io/behavior";
const ROUND_TRIP: [&str; 6] = [
    METRICS,
    BEHAVIOR,
    "autoscaling.alpha.kubernetes.io/scale-down-tolerance",
    "autoscaling.alpha.kubernetes.io/scale-up-tolerance",
    CURRENT_METRICS,
    CONDITIONS,
];

/// A JSON object written field by field, in the order and with the omissions of the type
/// the annotation's readers decode it into.
struct Fields(String);

impl Fields {
    fn new() -> Self {
        Self(String::from("{"))
    }

    fn raw(mut self, key: &str, json: &str) -> Self {
        if self.0.len() > 1 {
            self.0.push(',');
        }
        self.0.push_str(&text(key));
        self.0.push(':');
        self.0.push_str(json);
        self
    }

    fn opt(self, key: &str, json: Option<String>) -> Self {
        match json {
            Some(json) => self.raw(key, &json),
            None => self,
        }
    }

    fn or_null(self, key: &str, json: Option<String>) -> Self {
        match json {
            Some(json) => self.raw(key, &json),
            None => self.raw(key, "null"),
        }
    }

    fn end(mut self) -> String {
        self.0.push('}');
        self.0
    }
}

/// A JSON string with the characters escaped that the annotation's writers escape.
fn text(value: &str) -> String {
    Value::from(value)
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

fn text_of(object: &Value, key: &str) -> String {
    text(string(object, key))
}

fn opt_text(object: &Value, key: &str) -> Option<String> {
    Some(string(object, key))
        .filter(|value| !value.is_empty())
        .map(text)
}

fn number(object: &Value, key: &str) -> Option<String> {
    int(object, key).map(|n| n.to_string())
}

fn quantity_json(value: Option<&Value>) -> Option<String> {
    let value = value?;
    Some(match quantity(value) {
        Some(quantity) => text(&quantity.to_string()),
        None => value.to_string(),
    })
}

fn quantity_or_zero(value: Option<&Value>) -> String {
    quantity_json(value).unwrap_or_else(|| "\"0\"".to_owned())
}

fn array(items: &[Value], item: impl Fn(&Value) -> String) -> String {
    let items: Vec<String> = items.iter().map(item).collect();
    format!("[{}]", items.join(","))
}

fn selector_json(selector: Option<&Value>) -> Option<String> {
    let selector = selector?;
    let labels = access::field(selector, "matchLabels")
        .filter(|labels| labels.as_object().is_some_and(|labels| !labels.is_empty()))
        .map(ToString::to_string)
        .map(|json| {
            json.replace('<', "\\u003c")
                .replace('>', "\\u003e")
                .replace('&', "\\u0026")
        });
    let expressions = Some(list(selector, "matchExpressions"))
        .filter(|expressions| !expressions.is_empty())
        .map(|expressions| {
            array(expressions, |expression| {
                let values = Some(list(expression, "values"))
                    .filter(|values| !values.is_empty())
                    .map(|values| array(values, |value| text(value.as_str().unwrap_or_default())));
                Fields::new()
                    .raw("key", &text_of(expression, "key"))
                    .raw("operator", &text_of(expression, "operator"))
                    .opt("values", values)
                    .end()
            })
        });
    Some(
        Fields::new()
            .opt("matchLabels", labels)
            .opt("matchExpressions", expressions)
            .end(),
    )
}

fn reference_json(reference: Option<&Value>) -> String {
    let reference = reference.unwrap_or(empty());
    Fields::new()
        .raw("kind", &text_of(reference, "kind"))
        .raw("name", &text_of(reference, "name"))
        .opt("apiVersion", opt_text(reference, "apiVersion"))
        .end()
}

/// One entry of `spec.metrics` or `status.currentMetrics` in its v1 form. `values` is
/// `target` for the former and `current` for the latter.
fn metric_json(metric: &Value, values: &str) -> String {
    let spec = values == "target";
    let prefix = if spec { "target" } else { "current" };
    let mut fields = Fields::new().raw("type", &text_of(metric, "type"));
    for kind in [
        "object",
        "pods",
        "resource",
        "containerResource",
        "external",
    ] {
        let Some(source) = access::field(metric, kind) else {
            continue;
        };
        let value = |key: &str| at(source, &format!("{values}/{key}"));
        let name = text(
            at(source, "metric/name")
                .and_then(Value::as_str)
                .unwrap_or_default(),
        );
        let selector = selector_json(at(source, "metric/selector"));
        let utilization = value("averageUtilization").map(ToString::to_string);
        let json = match kind {
            "object" => Fields::new()
                .raw(
                    "target",
                    &reference_json(access::field(source, "describedObject")),
                )
                .raw("metricName", &name)
                .raw(&format!("{prefix}Value"), &quantity_or_zero(value("value")))
                .opt("selector", selector)
                .opt("averageValue", quantity_json(value("averageValue"))),
            "pods" => Fields::new()
                .raw("metricName", &name)
                .raw(
                    &format!("{prefix}AverageValue"),
                    &quantity_or_zero(value("averageValue")),
                )
                .opt("selector", selector),
            "external" if spec => Fields::new()
                .raw("metricName", &name)
                .opt("metricSelector", selector)
                .opt("targetValue", quantity_json(value("value")))
                .opt("targetAverageValue", quantity_json(value("averageValue"))),
            "external" => Fields::new()
                .raw("metricName", &name)
                .opt("metricSelector", selector)
                .raw("currentValue", &quantity_or_zero(value("value")))
                .opt("currentAverageValue", quantity_json(value("averageValue"))),
            _ => {
                let named = Fields::new()
                    .raw("name", &text_of(source, "name"))
                    .opt(&format!("{prefix}AverageUtilization"), utilization);
                let valued = if spec {
                    named.opt("targetAverageValue", quantity_json(value("averageValue")))
                } else {
                    named.raw(
                        "currentAverageValue",
                        &quantity_or_zero(value("averageValue")),
                    )
                };
                if kind == "containerResource" {
                    valued.raw("container", &text_of(source, "container"))
                } else {
                    valued
                }
            }
        };
        fields = fields.raw(kind, &json.end());
    }
    fields.end()
}

fn condition_json(condition: &Value) -> String {
    Fields::new()
        .raw("type", &text_of(condition, "type"))
        .raw("status", &text_of(condition, "status"))
        .or_null(
            "lastTransitionTime",
            opt_text(condition, "lastTransitionTime"),
        )
        .opt("reason", opt_text(condition, "reason"))
        .opt("message", opt_text(condition, "message"))
        .opt(
            "observedGeneration",
            number(condition, "observedGeneration"),
        )
        .end()
}

fn rules_json(rules: Option<&Value>) -> Option<String> {
    let rules = rules?;
    let policies = access::field(rules, "policies")
        .and_then(Value::as_array)
        .map(|policies| {
            array(policies, |policy| {
                Fields::new()
                    .raw("Type", &text_of(policy, "type"))
                    .raw("Value", &int(policy, "value").unwrap_or(0).to_string())
                    .raw(
                        "PeriodSeconds",
                        &int(policy, "periodSeconds").unwrap_or(0).to_string(),
                    )
                    .end()
            })
        });
    Some(
        Fields::new()
            .or_null(
                "StabilizationWindowSeconds",
                number(rules, "stabilizationWindowSeconds"),
            )
            .or_null("SelectPolicy", opt_text(rules, "selectPolicy"))
            .or_null("Policies", policies)
            .or_null(
                "Tolerance",
                quantity_json(access::field(rules, "tolerance")),
            )
            .end(),
    )
}

fn is_cpu_utilization(metric: &Value, values: &str) -> bool {
    string(metric, "type") == "Resource"
        && at(metric, "resource/name").and_then(Value::as_str) == Some("cpu")
        && at(metric, &format!("resource/{values}/averageUtilization")).is_some()
}

fn annotations_mut(object: &mut Value) -> Option<&mut Map<String, Value>> {
    object
        .get_mut("metadata")?
        .as_object_mut()?
        .entry("annotations")
        .or_insert_with(|| json!({}))
        .as_object_mut()
}

fn drop_round_trip_annotations(object: &mut Value) {
    let Some(metadata) = object.get_mut("metadata").and_then(Value::as_object_mut) else {
        return;
    };
    let emptied = metadata
        .get_mut("annotations")
        .and_then(Value::as_object_mut)
        .is_some_and(|annotations| {
            annotations.retain(|key, _| !ROUND_TRIP.contains(&key.as_str()));
            annotations.is_empty()
        });
    if emptied {
        metadata.remove("annotations");
    }
}

fn copy(from: &Value, to: &mut Map<String, Value>, keys: &[&str]) {
    for key in keys {
        if let Some(value) = access::field(from, key) {
            to.insert((*key).to_owned(), value.clone());
        }
    }
}

/// The v1 form of a v2 object. An object that is not v2 is left alone.
pub(super) fn to_v1(object: &mut Value) {
    if string(object, "apiVersion") != V2 {
        return;
    }
    let spec = object.get("spec").cloned().unwrap_or_default();
    let status = object.get("status").cloned().unwrap_or_default();
    drop_round_trip_annotations(object);
    let mut added: Vec<(&str, String)> = Vec::new();

    let metrics = list(&spec, "metrics");
    let mut v1_spec = Map::new();
    copy(&spec, &mut v1_spec, &["scaleTargetRef", "minReplicas"]);
    v1_spec.insert(
        "maxReplicas".to_owned(),
        int(&spec, "maxReplicas").unwrap_or(0).into(),
    );
    if let Some(utilization) = metrics
        .iter()
        .find(|metric| is_cpu_utilization(metric, "target"))
        .and_then(|metric| at(metric, "resource/target/averageUtilization"))
    {
        v1_spec.insert(
            "targetCPUUtilizationPercentage".to_owned(),
            utilization.clone(),
        );
    }
    let others: Vec<Value> = metrics
        .iter()
        .filter(|metric| !is_cpu_utilization(metric, "target"))
        .cloned()
        .collect();
    if !others.is_empty() {
        added.push((
            METRICS,
            array(&others, |metric| metric_json(metric, "target")),
        ));
    }

    let current = list(&status, "currentMetrics");
    let mut v1_status = Map::new();
    copy(
        &status,
        &mut v1_status,
        &["observedGeneration", "lastScaleTime"],
    );
    for key in ["currentReplicas", "desiredReplicas"] {
        v1_status.insert(key.to_owned(), int(&status, key).unwrap_or(0).into());
    }
    if let Some(utilization) = current
        .iter()
        .rev()
        .find(|metric| is_cpu_utilization(metric, "current"))
        .and_then(|metric| at(metric, "resource/current/averageUtilization"))
    {
        v1_status.insert(
            "currentCPUUtilizationPercentage".to_owned(),
            utilization.clone(),
        );
    }
    if !current.is_empty() {
        added.push((
            CURRENT_METRICS,
            array(current, |metric| metric_json(metric, "current")),
        ));
    }
    if let Some(behavior) = access::field(&spec, "behavior") {
        let json = Fields::new()
            .or_null("ScaleUp", rules_json(access::field(behavior, "scaleUp")))
            .or_null(
                "ScaleDown",
                rules_json(access::field(behavior, "scaleDown")),
            )
            .end();
        added.push((BEHAVIOR, json));
    }
    let conditions = list(&status, "conditions");
    if !conditions.is_empty() {
        added.push((CONDITIONS, array(conditions, condition_json)));
    }

    if !added.is_empty()
        && let Some(annotations) = annotations_mut(object)
    {
        for (key, json) in added {
            annotations.insert(key.to_owned(), json.into());
        }
    }
    object["apiVersion"] = V1.into();
    object["spec"] = v1_spec.into();
    object["status"] = v1_status.into();
}

/// A field by the name a decoder that ignores case would accept.
fn loose<'a>(object: &'a Value, key: &str) -> Option<&'a Value> {
    object
        .as_object()?
        .iter()
        .find(|(name, value)| name.eq_ignore_ascii_case(key) && !value.is_null())
        .map(|(_, value)| value)
}

fn put(map: &mut Map<String, Value>, key: &str, value: Option<&Value>) {
    if let Some(value) = value {
        map.insert(key.to_owned(), value.clone());
    }
}

fn identifier(name: Option<&Value>, selector: Option<&Value>) -> Value {
    let mut metric = Map::new();
    metric.insert(
        "name".to_owned(),
        name.cloned().unwrap_or_else(|| "".into()),
    );
    put(&mut metric, "selector", selector);
    metric.into()
}

fn reference(target: Option<&Value>) -> Value {
    let mut reference = Map::new();
    for key in ["kind", "name"] {
        let value = target.and_then(|target| loose(target, key)).cloned();
        reference.insert(key.to_owned(), value.unwrap_or_else(|| "".into()));
    }
    put(
        &mut reference,
        "apiVersion",
        target
            .and_then(|target| loose(target, "apiVersion"))
            .filter(|version| version.as_str() != Some("")),
    );
    reference.into()
}

fn is_zero(value: &Value) -> bool {
    quantity(value).is_some_and(|quantity| quantity.is_zero())
}

/// One v1 metric source as v2 expresses it.
fn metric_spec_from_v1(metric: &Value) -> Value {
    let mut out = Map::new();
    put(&mut out, "type", loose(metric, "type"));
    for kind in [
        "object",
        "pods",
        "resource",
        "containerResource",
        "external",
    ] {
        let Some(source) = loose(metric, kind) else {
            continue;
        };
        let get = |key: &str| loose(source, key);
        let mut target = Map::new();
        let mut converted = Map::new();
        let target_type = match kind {
            "object" => {
                converted.insert("describedObject".to_owned(), reference(get("target")));
                converted.insert(
                    "metric".to_owned(),
                    identifier(get("metricName"), get("selector")),
                );
                let average = get("averageValue");
                let value = get("targetValue").filter(|v| average.is_none() || !is_zero(v));
                let zero = Value::from("0");
                put(
                    &mut target,
                    "value",
                    value.or(average.is_none().then_some(&zero)),
                );
                put(&mut target, "averageValue", average);
                if average.is_none() {
                    "Value"
                } else {
                    "AverageValue"
                }
            }
            "pods" => {
                converted.insert(
                    "metric".to_owned(),
                    identifier(get("metricName"), get("selector")),
                );
                let zero = Value::from("0");
                put(
                    &mut target,
                    "averageValue",
                    get("targetAverageValue").or(Some(&zero)),
                );
                "AverageValue"
            }
            "external" => {
                converted.insert(
                    "metric".to_owned(),
                    identifier(get("metricName"), get("metricSelector")),
                );
                put(&mut target, "value", get("targetValue"));
                put(&mut target, "averageValue", get("targetAverageValue"));
                if get("targetValue").is_none() {
                    "AverageValue"
                } else {
                    "Value"
                }
            }
            _ => {
                put(&mut converted, "name", get("name"));
                if kind == "containerResource" {
                    put(&mut converted, "container", get("container"));
                }
                put(
                    &mut target,
                    "averageUtilization",
                    get("targetAverageUtilization"),
                );
                put(&mut target, "averageValue", get("targetAverageValue"));
                if get("targetAverageUtilization").is_none() {
                    "AverageValue"
                } else {
                    "Utilization"
                }
            }
        };
        target.insert("type".to_owned(), target_type.into());
        converted.insert("target".to_owned(), target.into());
        out.insert(kind.to_owned(), converted.into());
    }
    out.into()
}

fn metric_status_from_v1(metric: &Value) -> Value {
    let mut out = Map::new();
    put(&mut out, "type", loose(metric, "type"));
    let zero = Value::from("0");
    for kind in [
        "object",
        "pods",
        "resource",
        "containerResource",
        "external",
    ] {
        let Some(source) = loose(metric, kind) else {
            continue;
        };
        let get = |key: &str| loose(source, key);
        let mut current = Map::new();
        let mut converted = Map::new();
        match kind {
            "object" => {
                converted.insert("describedObject".to_owned(), reference(get("target")));
                converted.insert(
                    "metric".to_owned(),
                    identifier(get("metricName"), get("selector")),
                );
                put(&mut current, "value", get("currentValue").or(Some(&zero)));
                put(&mut current, "averageValue", get("averageValue"));
            }
            "pods" => {
                converted.insert(
                    "metric".to_owned(),
                    identifier(get("metricName"), get("selector")),
                );
                put(
                    &mut current,
                    "averageValue",
                    get("currentAverageValue").or(Some(&zero)),
                );
            }
            "external" => {
                converted.insert(
                    "metric".to_owned(),
                    identifier(get("metricName"), get("metricSelector")),
                );
                put(&mut current, "value", get("currentValue").or(Some(&zero)));
                put(&mut current, "averageValue", get("currentAverageValue"));
            }
            _ => {
                put(&mut converted, "name", get("name"));
                if kind == "containerResource" {
                    put(&mut converted, "container", get("container"));
                }
                put(
                    &mut current,
                    "averageUtilization",
                    get("currentAverageUtilization"),
                );
                put(
                    &mut current,
                    "averageValue",
                    get("currentAverageValue").or(Some(&zero)),
                );
            }
        }
        converted.insert("current".to_owned(), current.into());
        out.insert(kind.to_owned(), converted.into());
    }
    out.into()
}

fn rules_from_annotation(rules: &Value) -> Value {
    let mut out = Map::new();
    put(
        &mut out,
        "stabilizationWindowSeconds",
        loose(rules, "stabilizationWindowSeconds"),
    );
    put(&mut out, "selectPolicy", loose(rules, "selectPolicy"));
    if let Some(policies) = loose(rules, "policies").and_then(Value::as_array) {
        let policies: Vec<Value> = policies
            .iter()
            .map(|policy| {
                json!({
                    "type": loose(policy, "type").cloned().unwrap_or_else(|| "".into()),
                    "value": loose(policy, "value").cloned().unwrap_or_else(|| 0.into()),
                    "periodSeconds":
                        loose(policy, "periodSeconds").cloned().unwrap_or_else(|| 0.into()),
                })
            })
            .collect();
        out.insert("policies".to_owned(), policies.into());
    }
    put(&mut out, "tolerance", loose(rules, "tolerance"));
    out.into()
}

fn condition_from_v1(condition: &Value) -> Value {
    let mut out = Map::new();
    for key in ["type", "status"] {
        let value = loose(condition, key).cloned();
        out.insert(key.to_owned(), value.unwrap_or_else(|| "".into()));
    }
    out.insert(
        "lastTransitionTime".to_owned(),
        loose(condition, "lastTransitionTime")
            .cloned()
            .unwrap_or_default(),
    );
    for key in ["reason", "message", "observedGeneration"] {
        put(&mut out, key, loose(condition, key));
    }
    out.into()
}

fn annotation<T: serde::de::DeserializeOwned>(object: &Value, key: &str) -> Option<T> {
    let text = at(object, "metadata/annotations")?.get(key)?.as_str()?;
    serde_json::from_str(text).ok()
}

/// The v2 form of a v1 object. An object that is not v1 is left alone.
pub(super) fn to_v2(object: &mut Value) {
    if string(object, "apiVersion") != V1 {
        return;
    }
    let spec = object.get("spec").cloned().unwrap_or_default();
    let status = object.get("status").cloned().unwrap_or_default();

    let mut v2_spec = Map::new();
    copy(&spec, &mut v2_spec, &["scaleTargetRef", "minReplicas"]);
    v2_spec.insert(
        "maxReplicas".to_owned(),
        int(&spec, "maxReplicas").unwrap_or(0).into(),
    );
    let mut metrics: Vec<Value> = Vec::new();
    if let Some(others) = annotation::<Option<Vec<Value>>>(object, METRICS) {
        metrics.extend(others.unwrap_or_default().iter().map(metric_spec_from_v1));
    }
    if let Some(utilization) = access::field(&spec, "targetCPUUtilizationPercentage") {
        let mut cpu = default_cpu_metric();
        cpu["resource"]["target"]["averageUtilization"] = utilization.clone();
        metrics.push(cpu);
    }
    if metrics.is_empty() {
        let mut cpu = default_cpu_metric();
        cpu["resource"]["target"]["averageUtilization"] = DEFAULT_CPU_UTILIZATION.into();
        metrics.push(cpu);
    }
    v2_spec.insert("metrics".to_owned(), metrics.into());
    if let Some(behavior) = annotation::<Value>(object, BEHAVIOR) {
        let mut v2_behavior = Map::new();
        for key in ["scaleUp", "scaleDown"] {
            if let Some(rules) = loose(&behavior, key) {
                v2_behavior.insert(key.to_owned(), rules_from_annotation(rules));
            }
        }
        if !v2_behavior.is_empty() {
            v2_spec.insert("behavior".to_owned(), v2_behavior.into());
        }
    }

    let mut v2_status = Map::new();
    copy(
        &status,
        &mut v2_status,
        &["observedGeneration", "lastScaleTime"],
    );
    if let Some(replicas) = int(&status, "currentReplicas").filter(|n| *n != 0) {
        v2_status.insert("currentReplicas".to_owned(), replicas.into());
    }
    v2_status.insert(
        "desiredReplicas".to_owned(),
        int(&status, "desiredReplicas").unwrap_or(0).into(),
    );
    let mut current =
        access::field(&status, "currentCPUUtilizationPercentage").map(|utilization| {
            vec![json!({
                "type": "Resource",
                "resource": {"name": "cpu", "current": {"averageUtilization": utilization}},
            })]
        });
    if let Some(statuses) = annotation::<Option<Vec<Value>>>(object, CURRENT_METRICS) {
        current = Some(
            statuses
                .unwrap_or_default()
                .iter()
                .map(metric_status_from_v1)
                .collect(),
        );
    }
    v2_status.insert(
        "currentMetrics".to_owned(),
        current.map_or(Value::Null, Value::from),
    );
    if let Some(conditions) = annotation::<Option<Vec<Value>>>(object, CONDITIONS) {
        let conditions: Vec<Value> = conditions
            .unwrap_or_default()
            .iter()
            .map(condition_from_v1)
            .collect();
        if !conditions.is_empty() {
            v2_status.insert("conditions".to_owned(), conditions.into());
        }
    }

    drop_round_trip_annotations(object);
    object["apiVersion"] = V2.into();
    object["spec"] = v2_spec.into();
    object["status"] = v2_status.into();
}

fn as_v2(object: &Value) -> Value {
    let mut converted = object.clone();
    to_v2(&mut converted);
    converted
}

/// Runs a step of the v2 strategy on a v1 object.
fn through_v2(object: &mut Value, step: impl FnOnce(&mut Value)) {
    to_v2(object);
    step(object);
    to_v1(object);
}

fn default_min_replicas(object: &mut Value) {
    if let Some(spec) = access::child_mut(object, "spec") {
        access::default_to(spec, "minReplicas", 1);
    }
}

impl Conversion for HorizontalPodAutoscalerV1 {
    fn serves_stored(&self) -> bool {
        false
    }

    fn local(&self, object: &mut Value, target: Target) -> bool {
        match target {
            Target::Served => to_v1(object),
            Target::Storage => to_v2(object),
        }
        true
    }
}

impl Strategy for HorizontalPodAutoscalerV1 {
    fn generation(&self) -> Generation {
        Generation::Fixed
    }

    fn conversion(&self) -> Option<&dyn Conversion> {
        Some(self)
    }

    fn columns(&self) -> &'static [Column] {
        HorizontalPodAutoscaler.columns()
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        HorizontalPodAutoscaler.cells(&as_v2(object))
    }

    fn prepare_for_create(&self, ctx: &Context<'_>, object: &mut Value) {
        default_min_replicas(object);
        through_v2(object, |object| {
            HorizontalPodAutoscaler.prepare_for_create(ctx, object);
        });
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        default_min_replicas(object);
        let old = as_v2(old);
        through_v2(object, |object| {
            if ctx.subresource == Some("status") {
                object["spec"] = old["spec"].clone();
            } else {
                object["status"] = old["status"].clone();
            }
            HorizontalPodAutoscaler.prepare_for_update(ctx, object, &old);
            if object["spec"] != old["spec"] {
                let generation = at(&old, "metadata/generation")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                object["metadata"]["generation"] = (generation + 1).into();
            }
        });
    }

    fn validate(&self, ctx: &Context<'_>, object: &Value) -> ErrorList {
        HorizontalPodAutoscaler.validate(ctx, &as_v2(object))
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        HorizontalPodAutoscaler.validate_update(ctx, &as_v2(object), &as_v2(old))
    }
}
