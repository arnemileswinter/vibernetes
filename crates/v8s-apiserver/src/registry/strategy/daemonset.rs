use serde_json::json;
use v8s_api::selector::labels::label_selector_as_selector;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{
    at, child_mut, default_to, existing_mut, field, int, list, map, remove, string, string_map,
};
use super::apimachinery::{
    self, immutable, nonnegative, not_more_than_100_percent, parse_label_selector,
    positive_int_or_percent,
};
use super::deployment::int_or_percent_value;
use super::podspec::{self, Options};
use super::replicaset::{validate_collision_count, validate_runs_forever};
use super::scale::format_labels;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct DaemonSet;

#[cfg(test)]
mod tests;

const COLUMNS: [Column; 11] = [
    NAME_COLUMN,
    Column::new(
        "Desired",
        "integer",
        "desiredNumberScheduled is the total number of nodes that should be running the daemon \
         pod (including nodes correctly running the daemon pod). More info: \
         https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/",
    ),
    Column::new(
        "Current",
        "integer",
        "currentNumberScheduled is the number of nodes that are running at least 1 daemon pod \
         and are supposed to run the daemon pod. More info: \
         https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/",
    ),
    Column::new(
        "Ready",
        "integer",
        "numberReady is the number of nodes that should be running the daemon pod and have one \
         or more of the daemon pod running with a Ready Condition.",
    ),
    Column::new(
        "Up-to-date",
        "integer",
        "updatedNumberScheduled is the total number of nodes that are running updated daemon \
         pod.",
    ),
    Column::new(
        "Available",
        "integer",
        "numberAvailable is the number of nodes that should be running the daemon pod and have \
         one or more of the daemon pod running and available (ready for at least \
         spec.minReadySeconds).",
    ),
    Column::new(
        "Node Selector",
        "string",
        "nodeSelector is a selector which must be true for the pod to fit on a node. Selector \
         which must match a node's labels for the pod to be scheduled on that node. More info: \
         https://kubernetes.io/docs/concepts/configuration/assign-pod-node/",
    ),
    AGE_COLUMN,
    Column::new(
        "Containers",
        "string",
        "Names of each container in the template.",
    )
    .wide(),
    Column::new(
        "Images",
        "string",
        "Images referenced by each container in the template.",
    )
    .wide(),
    Column::new(
        "Selector",
        "string",
        "selector is the label query to identify pods that are managed by the daemon set. Must \
         match in order to be controlled. It must match the pod template's labels. More info: \
         https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors",
    )
    .wide(),
];

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn set_defaults(object: &mut Value, old: Option<&Value>) {
    let Some(spec) = child_mut(object, "spec") else {
        return;
    };
    if let Some(strategy) = child_mut(spec, "updateStrategy") {
        default_to(strategy, "type", "RollingUpdate");
        if string(strategy, "type") == "RollingUpdate"
            && let Some(rolling_update) = child_mut(strategy, "rollingUpdate")
        {
            default_to(rolling_update, "maxUnavailable", 1);
            default_to(rolling_update, "maxSurge", 0);
        }
    }
    default_to(spec, "revisionHistoryLimit", 10);
    if let Some(template) = existing_mut(spec, "template") {
        podspec::set_template_defaults(template, old.and_then(|old| at(old, "spec/template")));
    }
}

fn validate_rolling_update(rolling_update: &Value, path: &Path) -> ErrorList {
    let zero = json!(0);
    let amount = |key: &str| field(rolling_update, key).unwrap_or(&zero);
    let (unavailable, surge) = (amount("maxUnavailable"), amount("maxSurge"));
    let (unavailable_path, surge_path) = (path.child("maxUnavailable"), path.child("maxSurge"));
    let mut errors = positive_int_or_percent(unavailable, &unavailable_path);
    errors.append(positive_int_or_percent(surge, &surge_path));
    errors.append(not_more_than_100_percent(unavailable, &unavailable_path));
    errors.append(not_more_than_100_percent(surge, &surge_path));
    match (
        int_or_percent_value(unavailable) != 0,
        int_or_percent_value(surge) != 0,
    ) {
        (true, true) => errors.push(Error::invalid(
            &surge_path,
            surge,
            "may not be set when maxUnavailable is non-zero",
        )),
        (false, false) => errors.push(Error::required(
            &unavailable_path,
            "cannot be 0 when maxSurge is 0",
        )),
        _ => {}
    }
    errors
}

fn validate_update_strategy(strategy: &Value, path: &Path) -> ErrorList {
    match string(strategy, "type") {
        "OnDelete" => ErrorList::new(),
        "RollingUpdate" => match field(strategy, "rollingUpdate") {
            None => Error::required(&path.child("rollingUpdate"), "").into(),
            Some(rolling_update) => {
                validate_rolling_update(rolling_update, &path.child("rollingUpdate"))
            }
        },
        _ => Error::not_supported(path, strategy, &["RollingUpdate", "OnDelete"]).into(),
    }
}

fn validate_spec(object: &Value, old: Option<&Value>) -> ErrorList {
    let path = Path::new("spec");
    let spec = spec(object);
    let empty = json!({});
    let template = field(spec, "template").unwrap_or(&empty);
    let template_path = path.child("template");
    let options =
        Options::for_template(Some(template), old.and_then(|old| at(old, "spec/template")));
    let selector = field(spec, "selector");
    let mut errors = apimachinery::label_selector(
        selector,
        &path.child("selector"),
        options.allow_invalid_label_value_in_selector,
    );
    let labels = at(template, "metadata/labels");
    let set = string_map(template.get("metadata").unwrap_or(&Value::Null), "labels")
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    if label_selector_as_selector(parse_label_selector(selector).as_ref())
        .is_ok_and(|selector| !selector.matches(&set))
    {
        errors.push(Error::invalid(
            &template_path.child("metadata").child("labels"),
            BadValue::Json(labels.cloned().unwrap_or_else(|| json!({}))),
            "`selector` does not match template `labels`",
        ));
    }
    if let Some(selector) = selector
        && map(selector, "matchLabels").is_empty()
        && list(selector, "matchExpressions").is_empty()
    {
        errors.push(Error::invalid(
            &path.child("selector"),
            selector,
            "empty selector is invalid for daemonset",
        ));
    }
    errors.append(podspec::validate_template(
        template,
        &template_path,
        &options,
    ));
    errors.append(validate_runs_forever(template, &template_path, "DaemonSet"));
    errors.append(nonnegative(
        int(spec, "minReadySeconds").unwrap_or(0),
        &path.child("minReadySeconds"),
    ));
    errors.append(validate_update_strategy(
        field(spec, "updateStrategy").unwrap_or(&Value::Null),
        &path.child("updateStrategy"),
    ));
    if let Some(limit) = int(spec, "revisionHistoryLimit") {
        errors.append(nonnegative(limit, &path.child("revisionHistoryLimit")));
    }
    errors
}

fn validate_status(object: &Value, old: &Value) -> ErrorList {
    let path = Path::new("status");
    let status = object.get("status").unwrap_or(&Value::Null);
    let mut errors = ErrorList::new();
    for key in [
        "currentNumberScheduled",
        "numberMisscheduled",
        "desiredNumberScheduled",
        "numberReady",
        "observedGeneration",
        "updatedNumberScheduled",
        "numberAvailable",
        "numberUnavailable",
        "collisionCount",
    ] {
        errors.append(nonnegative(int(status, key).unwrap_or(0), &path.child(key)));
    }
    errors.append(validate_collision_count(object, old));
    errors
}

impl Strategy for DaemonSet {
    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let count = |key: &str| {
            at(object, &format!("status/{key}"))
                .and_then(Value::as_i64)
                .unwrap_or(0)
        };
        let template = at(object, "spec/template").unwrap_or(&Value::Null);
        let (names, images) = podspec::container_cells(template);
        let pod_spec = template.get("spec").unwrap_or(&Value::Null);
        vec![
            count("desiredNumberScheduled").into(),
            count("currentNumberScheduled").into(),
            count("numberReady").into(),
            count("updatedNumberScheduled").into(),
            count("numberAvailable").into(),
            format_labels(string_map(pod_spec, "nodeSelector"), "<none>").into(),
            names.into(),
            images.into(),
            apimachinery::format_label_selector(at(object, "spec/selector")).into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        set_defaults(object, None);
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource != Some("status") {
            set_defaults(object, Some(old));
        }
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_spec(object, None)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.subresource == Some("status") {
            return validate_status(object, old);
        }
        let mut errors = immutable(
            at(object, "spec/selector"),
            at(old, "spec/selector"),
            &Path::new("spec").child("selector"),
        );
        errors.append(validate_spec(object, Some(old)));
        errors
    }
}
