//! Every built-in kind against the upstream example object of that kind.

#![allow(clippy::unwrap_used, reason = "test helpers fail by panicking")]

use std::fs;
use std::path::Path;

use serde_json::Value;
use v8s_api::schema::{Kind, Schema, Tables, prune, strict_errors, validate};
use v8s_api::status::field;

const TESTDATA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor/kubernetes/v1.38.0/testdata"
);

/// The JSON fixtures with the schema of their kind.
fn fixtures() -> Vec<(String, Vec<u8>, Schema<'static>)> {
    let mut fixtures = Vec::new();
    for entry in fs::read_dir(TESTDATA).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let bytes = fs::read(&path).unwrap();
        let object: Value = serde_json::from_slice(&bytes).unwrap();
        let api_version = object["apiVersion"].as_str().unwrap();
        let (group, version) = api_version.rsplit_once('/').unwrap_or(("", api_version));
        let kind = object["kind"].as_str().unwrap();
        let schema = Tables::builtin()
            .kind(group, version, kind)
            .unwrap_or_else(|| panic!("{name}: kind is not in the registry"));
        fixtures.push((name, bytes, schema));
    }
    fixtures.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(fixtures.len() > 100, "{} fixtures", fixtures.len());
    fixtures
}

#[test]
fn every_fixture_has_a_protobuf_twin() {
    for (name, _, _) in fixtures() {
        let twin = Path::new(TESTDATA).join(name.replace(".json", ".pb"));
        assert!(twin.exists(), "{name}");
    }
}

#[test]
fn fixtures_are_valid_and_strict() {
    for (name, bytes, schema) in fixtures() {
        let object: Value = serde_json::from_slice(&bytes).unwrap();
        let errors = validate(&object, schema, &field::Path::default(), false);
        assert!(errors.is_empty(), "{name}: {errors:?}");
        assert_eq!(strict_errors(Some(schema), &bytes).unwrap(), [], "{name}");
    }
}

#[test]
fn pruning_leaves_fixtures_untouched() {
    for (name, bytes, schema) in fixtures() {
        let object: Value = serde_json::from_slice(&bytes).unwrap();
        let mut pruned = object.clone();
        assert_eq!(
            prune(&mut pruned, schema, false),
            Vec::<String>::new(),
            "{name}"
        );
        assert_eq!(pruned, object, "{name}");
    }
}

/// Walks a value along its schema and reports every object key that does not
/// resolve to a field with a protobuf encoding.
fn unmapped(value: &Value, schema: Schema<'_>, path: &str, top: bool, out: &mut Vec<String>) {
    match value {
        Value::Object(object) if schema.kind() == Kind::Map => {
            for (key, child) in object {
                unmapped(
                    child,
                    schema.additional().unwrap(),
                    &format!("{path}.{key}"),
                    false,
                    out,
                );
            }
        }
        Value::Object(object) if schema.describes_objects() => {
            for (key, child) in object {
                let at = format!("{path}.{key}");
                match schema.field(key) {
                    Some(_) if top && (key == "apiVersion" || key == "kind") => {}
                    Some(field) if field.proto().is_some() => {
                        unmapped(child, field.schema(), &at, false, out);
                    }
                    _ => out.push(at),
                }
            }
        }
        Value::Array(items) => {
            if let Some(item) = schema.items() {
                for (i, child) in items.iter().enumerate() {
                    unmapped(child, item, &format!("{path}[{i}]"), false, out);
                }
            }
        }
        Value::Object(_) if !matches!(schema.kind(), Kind::Any | Kind::RawExtension) => {
            out.push(path.to_owned());
        }
        _ => {}
    }
}

#[test]
fn every_fixture_field_has_protobuf_information() {
    for (name, bytes, schema) in fixtures() {
        let object: Value = serde_json::from_slice(&bytes).unwrap();
        let mut missing = Vec::new();
        unmapped(&object, schema, "", true, &mut missing);
        assert!(missing.is_empty(), "{name}: {missing:?}");
    }
}
