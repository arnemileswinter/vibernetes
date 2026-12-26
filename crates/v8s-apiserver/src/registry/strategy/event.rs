use std::time::Duration;

use v8s_api::ident::GroupVersionResource;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::time::Time;
use v8s_api::value::Value;
use v8s_store::Limit;

use super::access::{field, int, string};
use super::apimachinery::{immutable, qualified_name};
use super::{Alias, Column, Context, Generation, NAME_COLUMN, Strategy, field_at, time_since};
use crate::registry::resource::StorageClass;

/// On the events of all namespaces.
const LIMIT: Limit = Limit::Shared(32 << 20);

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

static COLUMNS: [Column; 10] = [
    Column::new(
        "Last Seen",
        "string",
        "lastTimestamp is the time at which the most recent occurrence of this event was \
         recorded.",
    ),
    Column::new(
        "Type",
        "string",
        "type is the type of this event (Normal, Warning), new types could be added in the future",
    ),
    Column::new(
        "Reason",
        "string",
        "reason is a short, machine understandable string that gives the reason for the \
         transition into the object's current status.",
    ),
    Column::new(
        "Object",
        "string",
        "involvedObject is the object that this event is about.",
    ),
    Column::new(
        "Subobject",
        "string",
        "fieldPath if referring to a piece of an object instead of an entire object, this string \
         should contain a valid JSON/Go field access statement, such as \
         desiredState.manifest.containers[2].",
    )
    .wide(),
    Column::new(
        "Source",
        "string",
        "source is the component reporting this event. Should be a short machine understandable \
         string.",
    )
    .wide(),
    Column::new(
        "Message",
        "string",
        "message is a human-readable description of the status of this operation.",
    ),
    Column::new(
        "First Seen",
        "string",
        "firstTimestamp is the time at which the event was first recorded. (Time of server \
         receipt is in TypeMeta.)",
    )
    .wide(),
    Column::new(
        "Count",
        "string",
        "count is the number of times this event has occurred.",
    )
    .wide(),
    NAME_COLUMN.wide(),
];

/// The cells of an event in the core shape.
fn cells(object: &Value, now: Time) -> Vec<Value> {
    let first = field(object, "firstTimestamp").or_else(|| field(object, "eventTime"));
    let (last, count) = match field(object, "series") {
        Some(series) => (
            field(series, "lastObservedTime"),
            int(series, "count").unwrap_or(0),
        ),
        // An event of `events.k8s.io` that happened once has no count.
        None => (
            field(object, "lastTimestamp").or(first),
            int(object, "count")
                .filter(|count| *count != 0)
                .unwrap_or(1),
        ),
    };
    let involved = object.get("involvedObject").unwrap_or(&Value::Null);
    let mut target = string(involved, "kind").to_lowercase();
    let name = string(involved, "name");
    if !name.is_empty() {
        target.push('/');
        target.push_str(name);
    }
    let source = object.get("source").unwrap_or(&Value::Null);
    let either = |key, reporting| match string(source, key) {
        "" => string(object, reporting),
        found => found,
    };
    let mut reporter = either("component", "reportingComponent").to_owned();
    let instance = either("host", "reportingInstance");
    if !instance.is_empty() {
        reporter.push_str(", ");
        reporter.push_str(instance);
    }
    vec![
        time_since(last, now).into(),
        string(object, "type").into(),
        string(object, "reason").into(),
        target.into(),
        string(involved, "fieldPath").into(),
        reporter.into(),
        string(object, "message").trim().into(),
        time_since(first, now).into(),
        count.into(),
    ]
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

    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        cells(&renamed(object.clone(), true), crate::registry::now())
    }

    fn storage_class(&self) -> StorageClass {
        StorageClass::Volatile(LIMIT)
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
/// `events.k8s.io` arrive here in the core shape, so errors name the core fields, except
/// for `controller`, the name of the reporting controller's field.
fn validate(object: &Value, controller: &str) -> ErrorList {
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

    let controller_path = Path::new(controller);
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

fn validate_series(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let Some(series) = field(object, "series") else {
        return errors;
    };
    if int(series, "count").unwrap_or(0) < 2 {
        let path = Path::new("series.count");
        errors.push(Error::invalid(&path, "", "should be at least 2"));
    }
    if field(series, "lastObservedTime").is_none() {
        let path = Path::new("series.lastObservedTime");
        errors.push(Error::required(&path, ""));
    }
    errors
}

/// What `events.k8s.io` asks of a new event besides [`validate`]: a time, a known type,
/// and none of the fields only the core group fills in.
fn validate_new(object: &Value) -> ErrorList {
    let mut errors = validate_series(object);
    if field(object, "eventTime").is_none() {
        errors.push(Error::required(&Path::new("eventTime"), ""));
    }
    let kind = string(object, "type");
    if !["Normal", "Warning"].contains(&kind) {
        errors.push(Error::invalid(
            &Path::new("type"),
            "",
            format!("has invalid value: {kind}"),
        ));
    }
    for key in ["firstTimestamp", "lastTimestamp", "count", "source"] {
        if !is_empty(object.get(key)) {
            errors.push(Error::invalid(&Path::new(key), "", "needs to be unset"));
        }
    }
    errors
}

/// Whether a field says nothing: a zero or empty value is the same as none.
fn is_empty(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Bool(value)) => !value,
        Some(Value::Number(number)) => number.as_f64() == Some(0.0),
        Some(Value::String(text)) => text.is_empty(),
        Some(Value::Array(items)) => items.is_empty(),
        Some(Value::Object(fields)) => fields.values().all(|field| is_empty(Some(field))),
    }
}

/// Whether two values of a field say the same, up to fields that say nothing.
fn same(new: Option<&Value>, old: Option<&Value>) -> bool {
    match (new, old) {
        (Some(Value::Object(new)), Some(Value::Object(old))) => new
            .keys()
            .chain(old.keys())
            .all(|key| same(new.get(key), old.get(key))),
        _ => new == old || (is_empty(new) && is_empty(old)),
    }
}

/// `events.k8s.io` lets an update change the series and nothing else.
fn validate_unchanged(object: &Value, old: &Value, controller: &str) -> ErrorList {
    let mut errors = ErrorList::new();
    if !same(object.get("series"), old.get("series")) {
        errors.append(validate_series(object));
    }
    for (key, shown) in [
        ("involvedObject", "involvedObject"),
        ("reason", "reason"),
        ("message", "message"),
        ("source", "source"),
        ("firstTimestamp", "firstTimestamp"),
        ("lastTimestamp", "lastTimestamp"),
        ("count", "count"),
        ("type", "type"),
        ("eventTime", "eventTime"),
        ("action", "action"),
        ("related", "related"),
        ("reportingComponent", controller),
        ("reportingInstance", "reportingInstance"),
    ] {
        let (new, old) = (object.get(key), old.get(key));
        if !same(new, old) {
            errors.append(immutable(new, old, &Path::new(shown)));
        }
    }
    errors
}

const CORE_CONTROLLER: &str = "reportingComponent";
const GROUP_CONTROLLER: &str = "reportingController";

impl Strategy for Event {
    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        cells(object, crate::registry::now())
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn validate(&self, ctx: &Context<'_>, object: &Value) -> ErrorList {
        if ctx.alias.is_none() {
            return validate(object, CORE_CONTROLLER);
        }
        let mut errors = validate(object, GROUP_CONTROLLER);
        errors.append(validate_new(object));
        errors
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        if ctx.alias.is_none() {
            return validate(object, CORE_CONTROLLER);
        }
        let mut errors = validate(object, GROUP_CONTROLLER);
        errors.append(validate_unchanged(object, old, GROUP_CONTROLLER));
        errors
    }

    fn storage_class(&self) -> StorageClass {
        StorageClass::Volatile(LIMIT)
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

    fn texts(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    fn messages(object: &Value) -> Vec<String> {
        texts(&validate(object, CORE_CONTROLLER))
    }

    #[test]
    fn rows_read_like_those_of_upstream() {
        let now = "2001-01-11T00:00:00Z".parse().unwrap();
        let (two, three) = ("2001-01-09T00:00:00Z", "2001-01-08T00:00:00Z");
        let (micro_two, micro_three) =
            ("2001-01-09T00:00:00.000000Z", "2001-01-08T00:00:00.000000Z");
        let node = json!({"component": "kubelet", "host": "Node1"});
        let row = |fields: Value, last: &str, source: &str, first: &str, count: i64| {
            let mut event = json!({
                "involvedObject": {
                    "kind": "Deployment",
                    "name": "Deployment Name",
                    "fieldPath": "spec.containers{foo}",
                },
                "reason": "Event Reason",
                "message": " Message Data\n",
                "type": "Warning",
            });
            for (key, value) in fields.as_object().unwrap() {
                event[key] = value.clone();
            }
            let expected = json!([
                last,
                "Warning",
                "Event Reason",
                "deployment/Deployment Name",
                "spec.containers{foo}",
                source,
                "Message Data",
                first,
                count,
            ]);
            assert_eq!(Value::from(cells(&event, now)), expected, "{event}");
        };
        let counted = json!({
            "source": {"component": "kubelet"},
            "firstTimestamp": three,
            "lastTimestamp": two,
            "count": 6,
        });
        row(counted, "2d", "kubelet", "3d", 6);
        let on_node =
            json!({"source": node, "firstTimestamp": three, "lastTimestamp": two, "count": 6});
        row(on_node, "2d", "kubelet, Node1", "3d", 6);
        let no_first =
            json!({"source": node, "eventTime": micro_three, "lastTimestamp": three, "count": 1});
        row(no_first, "3d", "kubelet, Node1", "3d", 1);
        let no_last =
            json!({"source": node, "eventTime": micro_three, "firstTimestamp": three, "count": 1});
        row(no_last, "3d", "kubelet, Node1", "3d", 1);
        let neither = json!({"source": node, "eventTime": micro_three, "count": 1});
        row(neither, "3d", "kubelet, Node1", "3d", 1);
        let series = json!({
            "source": node,
            "eventTime": micro_three,
            "series": {"count": 2, "lastObservedTime": micro_two},
        });
        row(series, "2d", "kubelet, Node1", "3d", 2);
        let single = json!({"source": node, "eventTime": micro_three});
        row(single, "3d", "kubelet, Node1", "3d", 1);
        let reported = json!({
            "reportingComponent": "kubelet",
            "reportingInstance": "test",
            "firstTimestamp": three,
            "lastTimestamp": two,
            "count": 6,
        });
        row(reported, "2d", "kubelet, test", "3d", 6);
        row(json!({}), "<unknown>", "", "<unknown>", 1);

        let nameless = json!({"involvedObject": {"kind": "Pod"}});
        assert_eq!(cells(&nameless, now)[3], "pod");
    }

    #[test]
    fn a_row_is_the_same_in_either_group() {
        let event = json!({
            "involvedObject": {"kind": "Pod", "name": "p"},
            "message": "m",
            "source": {"component": "c"},
            "series": {"count": 3},
            "reportingComponent": "r",
            "reportingInstance": "i",
        });
        let shown = GroupEvent.cells(&renamed(event.clone(), false));
        assert_eq!(shown, Event.cells(&event));
        assert_eq!(shown[3..8], ["pod/p", "", "c, i", "m", "<unknown>"]);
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

    /// A valid event of `events.k8s.io`, in the core shape.
    fn grouped() -> Value {
        json!({
            "metadata": {"name": "test", "namespace": "kube-system"},
            "involvedObject": {"apiVersion": "v2", "kind": "Node", "name": "test-node", "uid": "1"},
            "eventTime": "2026-01-01T00:00:00.000000Z",
            "reportingComponent": "k8s.io/my-controller",
            "reportingInstance": "node-xyz",
            "action": "Do",
            "reason": "Because",
            "type": "Normal",
        })
    }

    fn with(key: &str, value: Value) -> Value {
        let mut event = grouped();
        event[key] = value;
        event
    }

    fn create(event: &Value) -> Vec<String> {
        let mut errors = validate(event, GROUP_CONTROLLER);
        errors.append(validate_new(event));
        texts(&errors)
    }

    #[test]
    fn a_new_event_of_the_events_group_is_complete_and_has_no_core_fields() {
        assert_eq!(create(&grouped()), [""; 0]);
        let series = |count: i64, time: Value| json!({"count": count, "lastObservedTime": time});
        let time = json!("2026-01-01T00:00:00.000000Z");
        assert_eq!(create(&with("series", series(2, time.clone()))), [""; 0]);
        for (key, value, error) in [
            (
                "type",
                json!("test-type"),
                "type: Invalid value: \"\": has invalid value: test-type",
            ),
            (
                "firstTimestamp",
                json!("2026-01-01T00:00:00Z"),
                "firstTimestamp: Invalid value: \"\": needs to be unset",
            ),
            (
                "lastTimestamp",
                json!("2026-01-01T00:00:00Z"),
                "lastTimestamp: Invalid value: \"\": needs to be unset",
            ),
            (
                "count",
                json!(1),
                "count: Invalid value: \"\": needs to be unset",
            ),
            (
                "source",
                json!({"host": "test-host"}),
                "source: Invalid value: \"\": needs to be unset",
            ),
            (
                "series",
                series(0, time),
                "series.count: Invalid value: \"\": should be at least 2",
            ),
            (
                "series",
                series(2, Value::Null),
                "series.lastObservedTime: Required value",
            ),
            (
                "reportingInstance",
                Value::Null,
                "reportingInstance: Required value",
            ),
            ("reason", Value::Null, "reason: Required value"),
            ("action", Value::Null, "action: Required value"),
            (
                "message",
                json!("a".repeat(1025)),
                "message: Invalid value: \"\": can have at most 1024 characters",
            ),
        ] {
            assert_eq!(create(&with(key, value)), [error], "{key}");
        }
        // Without a time the namespaces are to agree as well.
        assert_eq!(
            create(&with("eventTime", Value::Null)),
            [
                "involvedObject.namespace: Invalid value: \"\": does not match event.namespace",
                "eventTime: Required value",
            ]
        );
        let unnamed = create(&with("reportingComponent", json!("my-contr@ller")));
        assert_eq!(unnamed.len(), 1);
        assert!(unnamed[0].starts_with("reportingController: Invalid value"));
        assert_eq!(create(&with("source", json!({"host": ""}))), [""; 0]);
    }

    #[test]
    fn an_update_of_the_events_group_changes_only_the_series() {
        let update = |new: &Value| texts(&validate_unchanged(new, &grouped(), GROUP_CONTROLLER));
        assert_eq!(update(&grouped()), [""; 0]);
        let time = "2026-01-01T00:00:05.000000Z";
        let series = json!({"count": 2, "lastObservedTime": time});
        assert_eq!(update(&with("series", series)), [""; 0]);
        assert_eq!(
            update(&with(
                "series",
                json!({"count": 1, "lastObservedTime": time})
            )),
            ["series.count: Invalid value: \"\": should be at least 2"]
        );
        for (key, value) in [
            ("involvedObject", json!({"kind": "Pod"})),
            ("reason", json!("other")),
            ("message", json!("new")),
            ("source", json!({"component": "c"})),
            ("firstTimestamp", json!("2026-01-01T00:00:00Z")),
            ("lastTimestamp", json!("2026-01-01T00:00:00Z")),
            ("count", json!(2)),
            ("type", json!("Warning")),
            ("eventTime", json!(time)),
            ("action", json!("Undo")),
            ("related", json!({"kind": "Pod", "name": "p"})),
            ("reportingInstance", json!("node-abc")),
        ] {
            let errors = update(&with(key, value));
            assert_eq!(errors.len(), 1, "{key}");
            assert!(errors[0].starts_with(&format!("{key}: Invalid value: ")));
            assert!(errors[0].ends_with(": field is immutable"), "{key}");
        }
        for (key, value) in [
            ("message", json!("")),
            ("count", json!(0)),
            ("source", json!({})),
        ] {
            assert_eq!(update(&with(key, value)), [""; 0], "{key}");
        }
    }
}
