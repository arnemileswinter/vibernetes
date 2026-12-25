use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, child_mut, default_to, existing_mut, field, int, map, string_map};
use super::apimachinery::nonnegative;
use super::podspec::{self, Options};
use super::scale::{self, format_labels};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy, field_at};

pub struct ReplicationController;

const COLUMNS: [Column; 8] = [
    NAME_COLUMN,
    Column::new(
        "Desired",
        "integer",
        "Replicas is the number of desired replicas. This is a pointer to distinguish between \
         explicit zero and unspecified. Defaults to 1. More info: \
         https://kubernetes.io/docs/concepts/workloads/controllers/replicationcontroller#what-is-a-replicationcontroller",
    ),
    Column::new(
        "Current",
        "integer",
        "Replicas is the most recently observed number of replicas. More info: \
         https://kubernetes.io/docs/concepts/workloads/controllers/replicationcontroller#what-is-a-replicationcontroller",
    ),
    Column::new(
        "Ready",
        "integer",
        "The number of ready replicas for this replication controller.",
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
        "Selector is a label query over pods that should match the Replicas count. If Selector \
         is empty, it is defaulted to the labels present on the Pod template. Label keys and \
         values that must match in order to be controlled by this replication controller, if \
         empty defaulted to labels on Pod template. More info: \
         https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#label-selectors",
    )
    .wide(),
];

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn set_defaults(object: &mut Value, old: Option<&Value>) {
    let labels = at(object, "spec/template/metadata/labels").cloned();
    if let Some(spec) = child_mut(object, "spec") {
        default_to(spec, "replicas", 1);
        if let Some(template) = existing_mut(spec, "template") {
            podspec::set_template_defaults(template, old.and_then(|old| at(old, "spec/template")));
        }
        if let Some(labels) = &labels
            && map(spec, "selector").is_empty()
        {
            super::access::set(spec, "selector", labels.clone());
        }
    }
    if let Some(labels) = labels
        && let Some(metadata) = child_mut(object, "metadata")
        && map(metadata, "labels").is_empty()
    {
        super::access::set(metadata, "labels", labels);
    }
}

fn validate_spec(object: &Value, old: Option<&Value>) -> ErrorList {
    let path = Path::new("spec");
    let spec = spec(object);
    let mut errors = ErrorList::new();
    for key in ["replicas", "minReadySeconds"] {
        if let Some(value) = int(spec, key) {
            errors.append(nonnegative(value, &path.child(key)));
        }
    }
    if map(spec, "selector").is_empty() {
        errors.push(Error::required(&path.child("selector"), ""));
    }
    let template = field(spec, "template");
    let options = Options::for_template(template, old.and_then(|old| at(old, "spec/template")));
    errors.append(podspec::validate_template_for_selector(
        template,
        string_map(spec, "selector"),
        &path.child("template"),
        &options,
    ));
    errors
}

fn validate_status(object: &Value) -> ErrorList {
    let path = Path::new("status");
    let status = object.get("status").unwrap_or(&Value::Null);
    let count = |key: &str| int(status, key).unwrap_or(0);
    let mut errors = ErrorList::new();
    for key in [
        "replicas",
        "fullyLabeledReplicas",
        "readyReplicas",
        "availableReplicas",
        "observedGeneration",
    ] {
        errors.append(nonnegative(count(key), &path.child(key)));
    }
    for key in ["fullyLabeledReplicas", "readyReplicas", "availableReplicas"] {
        if count(key) > count("replicas") {
            errors.push(Error::invalid(
                &path.child(key),
                count(key),
                "cannot be greater than status.replicas",
            ));
        }
    }
    if count("availableReplicas") > count("readyReplicas") {
        errors.push(Error::invalid(
            &path.child("availableReplicas"),
            count("availableReplicas"),
            "cannot be greater than readyReplicas",
        ));
    }
    errors
}

impl Strategy for ReplicationController {
    fn generation(&self) -> Generation {
        Generation::Spec
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["status.replicas"]
    }

    fn field(&self, object: &Value, name: &str) -> String {
        match name {
            "status.replicas" => at(object, "status/replicas")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                .to_string(),
            _ => field_at(object, name),
        }
    }

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let count = |path: &str| at(object, path).and_then(Value::as_i64).unwrap_or(0);
        let (names, images) =
            podspec::container_cells(at(object, "spec/template").unwrap_or(&Value::Null));
        vec![
            count("spec/replicas").into(),
            count("status/replicas").into(),
            count("status/readyReplicas").into(),
            names.into(),
            images.into(),
            format_labels(string_map(spec(object), "selector"), "<none>").into(),
        ]
    }

    fn foreign_subresources(&self) -> &'static [&'static str] {
        &["scale"]
    }

    fn subresource_view(&self, subresource: &str, object: &Value) -> Option<Value> {
        (subresource == "scale").then(|| scale::view(object, scale::map_selector(object)))
    }

    fn update_subresource(&self, subresource: &str, object: Value, old: &Value) -> Option<Value> {
        (subresource == "scale").then(|| scale::apply(&object, old))
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        super::access::remove(object, "status");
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
        match ctx.subresource {
            Some("status") => validate_status(object),
            _ => validate_spec(object, Some(old)),
        }
    }
}
