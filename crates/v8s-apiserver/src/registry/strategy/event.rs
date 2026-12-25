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

    /// The two groups name the same things differently; a selector in the terms of one
    /// finds the events written through the other.
    fn field(&self, object: &Value, name: &str) -> String {
        let first = |paths: &[&str]| {
            let found = paths.iter().map(|path| field_at(object, path));
            found
                .into_iter()
                .find(|value| !value.is_empty())
                .unwrap_or_default()
        };
        match name {
            "source" => first(&[
                "source.component",
                "deprecatedSource.component",
                "reportingComponent",
                "reportingController",
            ]),
            "reportingComponent" | "reportingController" => {
                first(&["reportingComponent", "reportingController"])
            }
            _ => match name.split_once('.') {
                Some(("involvedObject" | "regarding", part)) => first(&[
                    &format!("involvedObject.{part}"),
                    &format!("regarding.{part}"),
                ]),
                _ => field_at(object, name),
            },
        }
    }
}
