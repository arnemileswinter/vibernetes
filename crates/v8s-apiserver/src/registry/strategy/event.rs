use std::time::Duration;

use v8s_api::value::Value;

use v8s_api::ident::GroupVersionResource;

use super::{Alias, Generation, Strategy, field_at};
use crate::registry::resource::StorageClass;

/// Events, as the core group shapes them. Those of `events.k8s.io` are the same objects.
pub struct Event;

/// The Events of `events.k8s.io`.
pub struct GroupEvent;

/// The fields the two groups name differently, as (core, `events.k8s.io`).
const RENAMED: [(&str, &str); 7] = [
    ("involvedObject", "regarding"),
    ("message", "note"),
    ("reportingComponent", "reportingController"),
    ("source", "deprecatedSource"),
    ("firstTimestamp", "deprecatedFirstTimestamp"),
    ("lastTimestamp", "deprecatedLastTimestamp"),
    ("count", "deprecatedCount"),
];

/// `object` with the fields of one group renamed to those of the other; `to_core` says
/// which way.
fn renamed(mut object: Value, to_core: bool) -> Value {
    let Some(fields) = object.as_object_mut() else {
        return object;
    };
    for (core, group) in RENAMED {
        let (from, to) = if to_core {
            (group, core)
        } else {
            (core, group)
        };
        if let Some(value) = fields.remove(from) {
            fields.insert(to.to_owned(), value);
        }
    }
    let api_version = if to_core { "v1" } else { "events.k8s.io/v1" };
    fields.insert("apiVersion".to_owned(), api_version.into());
    fields.insert("kind".to_owned(), "Event".into());
    object
}

impl Alias for GroupEvent {
    fn target(&self) -> GroupVersionResource {
        GroupVersionResource::from_static("", "v1", "events")
    }

    fn as_target(&self, object: Value) -> Value {
        let mut object = renamed(object, true);
        // The core shape always names the object an event is about.
        if let Some(fields) = object.as_object_mut() {
            fields
                .entry("involvedObject")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
        }
        object
    }

    fn as_alias(&self, object: Value) -> Value {
        renamed(object, false)
    }
}

impl Strategy for GroupEvent {
    fn alias(&self) -> Option<&'static dyn Alias> {
        Some(&GroupEvent)
    }

    fn storage_class(&self) -> StorageClass {
        StorageClass::Volatile
    }
}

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
