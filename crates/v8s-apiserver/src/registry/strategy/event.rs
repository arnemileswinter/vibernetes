use std::time::Duration;

use v8s_api::ident::GroupVersionResource;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{field, string};
use super::apimachinery::qualified_name;
use super::{Alias, Context, Generation, Strategy, field_at};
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

/// The longest `reportingInstance`, `action` and `reason`, and the longest `message`.
const NAME_LENGTH_LIMIT: usize = 128;
const NOTE_LENGTH_LIMIT: usize = 1024;

fn too_long(key: &str, limit: usize) -> Error {
    let detail = format!("can have at most {limit} characters");
    Error::invalid(&Path::new(key), "", detail)
}

/// What holds for an event whichever group it was written through. Events of
/// `events.k8s.io` arrive here in the core shape, so errors name the core fields.
fn validate(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let namespace = field_at(object, "metadata.namespace");
    let involved = object.get("involvedObject").unwrap_or(&Value::Null);
    let involved_namespace = string(involved, "namespace");
    let timed = field(object, "eventTime").is_some();
    let agree = match (timed, involved_namespace.is_empty()) {
        (false, true) => namespace.is_empty() || namespace == "default",
        (false, false) => namespace == involved_namespace,
        (true, true) => namespace == "default" || namespace == "kube-system",
        (true, false) => true,
    };
    if !agree {
        errors.push(Error::invalid(
            &Path::new("involvedObject").child("namespace"),
            involved_namespace,
            "does not match event.namespace",
        ));
    }
    if !timed {
        return errors;
    }

    let controller_path = Path::new("reportingComponent");
    let controller = string(object, "reportingComponent");
    if controller.is_empty() {
        errors.push(Error::required(&controller_path, ""));
    }
    errors.append(qualified_name(controller, &controller_path));
    for key in ["reportingInstance", "action", "reason"] {
        let value = string(object, key);
        if value.is_empty() {
            errors.push(Error::required(&Path::new(key), ""));
        }
        if value.len() > NAME_LENGTH_LIMIT {
            errors.push(too_long(key, NAME_LENGTH_LIMIT));
        }
    }
    if string(object, "message").len() > NOTE_LENGTH_LIMIT {
        errors.push(too_long("message", NOTE_LENGTH_LIMIT));
    }
    errors
}

impl Strategy for Event {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn messages(object: &Value) -> Vec<String> {
        validate(object).iter().map(ToString::to_string).collect()
    }

    #[test]
    fn an_event_without_event_time_lives_in_the_namespace_of_its_object() {
        let event = json!({
            "metadata": {"name": "a", "namespace": "apps"},
            "involvedObject": {"kind": "Pod", "namespace": "apps", "name": "p"},
        });
        assert_eq!(messages(&event), Vec::<String>::new());
        let elsewhere = json!({
            "metadata": {"name": "a", "namespace": "apps"},
            "involvedObject": {"kind": "Pod", "namespace": "other", "name": "p"},
        });
        assert_eq!(
            messages(&elsewhere),
            ["involvedObject.namespace: Invalid value: \"other\": does not match event.namespace"]
        );
    }

    #[test]
    fn an_event_about_a_cluster_object_lives_in_default() {
        let event = json!({
            "metadata": {"name": "a", "namespace": "default"},
            "involvedObject": {"kind": "Node", "name": "n"},
        });
        assert_eq!(messages(&event), Vec::<String>::new());
        let elsewhere = json!({
            "metadata": {"name": "a", "namespace": "apps"},
            "involvedObject": {"kind": "Node", "name": "n"},
        });
        assert_eq!(messages(&elsewhere).len(), 1);
    }

    #[test]
    fn an_event_with_event_time_names_who_reports_what() {
        let event = json!({
            "metadata": {"name": "a", "namespace": "apps"},
            "involvedObject": {"kind": "Pod", "namespace": "apps", "name": "p"},
            "eventTime": "2026-01-01T00:00:00.000000Z",
            "reportingComponent": "example.com/controller",
            "reportingInstance": "controller-0",
            "action": "Testing",
            "reason": "Tested",
        });
        assert_eq!(messages(&event), Vec::<String>::new());

        let mut bare = event;
        for key in ["reportingInstance", "action", "reason"] {
            bare[key] = Value::Null;
        }
        assert_eq!(
            messages(&bare),
            [
                "reportingInstance: Required value",
                "action: Required value",
                "reason: Required value",
            ]
        );
    }
}
