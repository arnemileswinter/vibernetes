use v8s_api::ident::GroupResource;
use v8s_api::meta::validation::{ValidateNameFn, name_is_dns_label};
use v8s_api::status::Status;
use v8s_api::value::{Map, Value};

use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

const FINALIZER: &str = "kubernetes";
const NAME_LABEL: &str = "kubernetes.io/metadata.name";
/// Namespaces the cluster cannot do without.
const IMMORTAL: [&str; 3] = ["default", "kube-system", "kube-public"];

pub struct Namespace;

fn object_at<'a>(object: &'a mut Value, field: &str) -> Option<&'a mut Map<String, Value>> {
    object
        .as_object_mut()?
        .entry(field)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
}

fn spec_finalizers(object: &Value) -> Option<&Value> {
    object.get("spec")?.get("finalizers")
}

fn set_spec_finalizers(object: &mut Value, finalizers: Option<Value>) {
    if let Some(spec) = object_at(object, "spec") {
        match finalizers {
            Some(finalizers) => spec.insert("finalizers".to_owned(), finalizers),
            None => spec.remove("finalizers"),
        };
    }
}

fn label_with_name(object: &mut Value) {
    let name = object.pointer("/metadata/name").cloned();
    let labels = object_at(object, "metadata").and_then(|metadata| {
        metadata
            .entry("labels")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
    });
    if let (Some(labels), Some(name)) = (labels, name) {
        labels.insert(NAME_LABEL.to_owned(), name);
    }
}

impl Strategy for Namespace {
    fn name_validator(&self) -> ValidateNameFn {
        name_is_dns_label
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn returns_deleted_object(&self) -> bool {
        true
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["status.phase"]
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new("Status", "string", "The status of the namespace"),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![object.pointer("/status/phase").cloned().unwrap_or_default()]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(status) = object_at(object, "status") {
            status.clear();
            status.insert("phase".to_owned(), "Active".into());
        }
        let mut finalizers = spec_finalizers(object)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if !finalizers.iter().any(|f| f == FINALIZER) {
            finalizers.push(FINALIZER.into());
        }
        set_spec_finalizers(object, Some(finalizers.into()));
        label_with_name(object);
    }

    fn prepare_for_update(&self, ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if ctx.subresource != Some("finalize") {
            set_spec_finalizers(object, spec_finalizers(old).cloned());
        }
        label_with_name(object);
    }

    fn update_subresource(&self, subresource: &str, object: Value, old: &Value) -> Option<Value> {
        if subresource != "finalize" {
            return None;
        }
        let mut result = old.clone();
        set_spec_finalizers(&mut result, spec_finalizers(&object).cloned());
        Some(result)
    }

    fn begin_delete(&self, object: &mut Value) -> Result<bool, Status> {
        let name = object
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if IMMORTAL.contains(&name) {
            return Err(Status::forbidden(
                &GroupResource::new("", "namespaces"),
                name,
                "this namespace may not be deleted",
            ));
        }
        let held = spec_finalizers(object)
            .and_then(Value::as_array)
            .is_some_and(|finalizers| !finalizers.is_empty());
        if held && let Some(status) = object_at(object, "status") {
            status.insert("phase".to_owned(), "Terminating".into());
        }
        Ok(held)
    }
}
