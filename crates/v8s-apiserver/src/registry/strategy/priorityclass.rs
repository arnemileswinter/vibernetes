use serde_json::json;
use v8s_api::ident::GroupVersionResource;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::{BootstrapObject, Context, Generation, Strategy};

pub struct PriorityClass;

const SYSTEM_CLASSES: [(&str, i64, &str); 2] = [
    (
        "system-node-critical",
        2_000_001_000,
        "Used for system critical pods that must not be moved from their current node.",
    ),
    (
        "system-cluster-critical",
        2_000_000_000,
        "Used for system critical pods that must run in the cluster, but can be moved to \
         another node if necessary.",
    ),
];

pub(super) fn bootstrap_objects() -> Vec<BootstrapObject> {
    SYSTEM_CLASSES
        .iter()
        .map(|&(name, value, description)| BootstrapObject {
            gvr: GroupVersionResource::from_static("scheduling.k8s.io", "v1", "priorityclasses"),
            namespace: None,
            object: json!({
                "metadata": {"name": name},
                "value": value,
                "description": description,
            }),
        })
        .collect()
}

impl Strategy for PriorityClass {
    fn generation(&self) -> Generation {
        Generation::Fixed
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(top) = object.as_object_mut() {
            top.entry("preemptionPolicy")
                .or_insert_with(|| "PreemptLowerPriority".into());
        }
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        let value = |o: &Value| o.get("value").and_then(Value::as_i64).unwrap_or(0);
        if value(object) != value(old) {
            errors.push(Error::forbidden(
                &Path::new("value"),
                "may not be changed in an update.",
            ));
        }
        if object.get("preemptionPolicy") != old.get("preemptionPolicy") {
            errors.push(Error::invalid(
                &Path::new("preemptionPolicy"),
                object
                    .get("preemptionPolicy")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
                "field is immutable",
            ));
        }
        errors
    }
}
