//! A pod that sets every field the API's schema has for pods, for the tests of the ways a
//! pod leaves the agent. The agent's own pod type may know fewer fields; none may be lost.

use serde_json::{Map, Value, json};
use v8s_api::schema::{Kind, Schema, Tables};

fn filled(schema: Schema<'_>) -> Value {
    match schema.kind() {
        Kind::Bool => json!(true),
        Kind::Int32 | Kind::Int64 => json!(1),
        Kind::String => json!("a"),
        Kind::Bytes => json!("YQ=="),
        Kind::Time => json!("2026-01-02T03:04:05Z"),
        Kind::MicroTime => json!("2026-01-02T03:04:05.000006Z"),
        Kind::Quantity => json!("1"),
        Kind::IntOrString => json!(8080),
        Kind::Any | Kind::RawExtension => json!({"a": "b"}),
        Kind::Struct => {
            let fields = schema.fields();
            let fields = fields.map(|field| (field.name().to_owned(), filled(field.schema())));
            Value::Object(fields.collect::<Map<_, _>>())
        }
        Kind::Map => json!({"a": schema.additional().map(filled)}),
        Kind::List => json!([schema.items().map(filled)]),
        kind => panic!("pods have no field of the kind {kind:?}"),
    }
}

/// Its name, namespace and uid are `a`, and so is every other text.
pub(crate) fn pod() -> Value {
    let mut pod = filled(Tables::builtin().kind("", "v1", "Pod").unwrap());
    pod["apiVersion"] = json!("v1");
    pod["kind"] = json!("Pod");
    pod
}

#[test]
fn the_newest_fields_are_set() {
    let pod = pod();
    for field in [
        "/spec/podNetwork",
        "/spec/containers/0/hostCgroupNamespace",
        "/spec/ephemeralContainers/0/hostCgroupNamespace",
        "/spec/initContainers/0/securityContext/cgroupOptions/mountMode",
        "/spec/securityContext/seccompProfile/oci/ref",
        "/status/extraNodeAllocatableResources/0/requests/a",
        "/status/volumeStatuses/0/name",
    ] {
        assert!(pod.pointer(field).is_some_and(|v| !v.is_null()), "{field}");
    }
}
