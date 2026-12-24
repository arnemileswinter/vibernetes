use std::time::Duration;

use v8s_api::value::Value;

use super::{Generation, Strategy, field_at};
use crate::registry::resource::StorageClass;

/// Events of both API groups.
pub struct Event;

impl Strategy for Event {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn storage_class(&self) -> StorageClass {
        StorageClass::Volatile
    }

    fn ttl(&self) -> Option<Duration> {
        Some(Duration::from_secs(3600))
    }

    fn allow_create_on_update(&self) -> bool {
        true
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &[
            "involvedObject.kind",
            "involvedObject.namespace",
            "involvedObject.name",
            "involvedObject.uid",
            "involvedObject.apiVersion",
            "involvedObject.resourceVersion",
            "involvedObject.fieldPath",
            "regarding.kind",
            "regarding.namespace",
            "regarding.name",
            "regarding.uid",
            "regarding.apiVersion",
            "regarding.resourceVersion",
            "regarding.fieldPath",
            "reason",
            "reportingComponent",
            "reportingController",
            "source",
            "type",
        ]
    }

    fn field(&self, object: &Value, name: &str) -> String {
        match name {
            "source" => field_at(object, "source.component"),
            "reportingComponent" if object.get(name).is_none() => {
                field_at(object, "source.component")
            }
            _ => field_at(object, name),
        }
    }
}
