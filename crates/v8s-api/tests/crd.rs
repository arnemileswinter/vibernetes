//! Tables built at run time from structural schemas, driven through
//! pruning, defaulting and validation the way custom resources are.

#![allow(
    clippy::unwrap_used,
    clippy::needless_pass_by_value,
    reason = "test helpers take literals and fail by panicking"
)]

use serde_json::{Value, json};
use v8s_api::schema::{
    Correlated, Kind, ListType, OwnedSchema, StrictError, apply_defaults, prune, prune_metadata,
    prune_nulls, strict_errors, validate, validate_update,
};
use v8s_api::status::field::{Path, Reported};

fn table(schema: Value) -> OwnedSchema {
    OwnedSchema::from_openapi(&schema).unwrap()
}

fn properties(names: &[&str]) -> Value {
    let properties: serde_json::Map<String, Value> = names
        .iter()
        .map(|name| ((*name).to_owned(), json!({})))
        .collect();
    json!({ "properties": properties })
}

#[track_caller]
fn assert_pruned(schema: Value, root: bool, input: Value, expected: Value, unknown: &[&str]) {
    let table = table(schema);
    let mut value = input;
    assert_eq!(prune(&mut value, table.root(), root), unknown);
    assert_eq!(value, expected);
}

#[test]
fn prune_scalars_and_arrays() {
    assert_pruned(json!({}), false, json!(4), json!(4), &[]);
    assert_pruned(
        json!({ "items": {} }),
        false,
        json!([1, 2]),
        json!([1, 2]),
        &[],
    );
    assert_pruned(
        json!({ "items": properties(&["a", "c"]) }),
        false,
        json!([{"a": 1}, {"b": 1}, {"a": 1, "b": 2, "c": 3}]),
        json!([{"a": 1}, {}, {"a": 1, "c": 3}]),
        &["[1].b", "[2].b"],
    );
    assert_pruned(
        json!({}),
        false,
        json!([{"a": 1}, {"b": 1}, {"a": 1, "b": 2, "c": 3}]),
        json!([{}, {}, {}]),
        &["[0].a", "[1].b", "[2].a", "[2].b", "[2].c"],
    );
}

#[test]
fn prune_nested_objects() {
    assert_pruned(
        json!({ "properties": {
            "array": { "items": properties(&["a", "c"]) },
            "specified": properties(&["a", "c"]),
        }}),
        false,
        json!({"array": [{"a": 1}, {"b": 1}, {"a": 1, "b": 2, "c": 3}], "unspecified": {"a": 1},
               "specified": {"a": 1, "b": 2, "c": 3}}),
        json!({"array": [{"a": 1}, {}, {"a": 1, "c": 3}], "specified": {"a": 1, "c": 3}}),
        &["array[1].b", "array[2].b", "specified.b", "unspecified"],
    );
}

#[test]
fn prune_additional_properties() {
    let input = json!({"a": 1, "b": 1, "c": {"a": 1, "b": 2, "c": {"a": 1}}});
    let expected = json!({"a": 1, "c": {"a": 1, "b": 2, "c": {}}});
    assert_pruned(
        json!({ "properties": { "a": {}, "c": { "additionalProperties": { "type": "integer" } } } }),
        false,
        input,
        expected.clone(),
        &["b", "c.c.a"],
    );
    assert_pruned(
        json!({ "properties": { "a": {}, "c": { "additionalProperties": false } } }),
        false,
        json!({"a": 1, "b": 1, "c": {"a": 1, "b": 2, "c": {"a": 1, "apiVersion": "unknown"}}}),
        expected,
        &["b", "c.c.a", "c.c.apiVersion"],
    );
}

#[test]
fn prune_respects_preserve_unknown_fields() {
    let object = json!({ "type": "object" });
    let preserving = json!({ "type": "object", "x-kubernetes-preserve-unknown-fields": true });
    let keyed = json!({ "type": "object", "additionalProperties": {
        "type": "object", "properties": { "specified": object }
    }});
    let mut keyed_preserving = keyed.clone();
    keyed_preserving["x-kubernetes-preserve-unknown-fields"] = json!(true);
    let schema = json!({
        "type": "object",
        "x-kubernetes-preserve-unknown-fields": true,
        "properties": {
            "alpha": { "type": "string" },
            "beta": { "type": "number" },
            "pruning": { "type": "object", "properties": { "preserving": preserving, "pruning": object } },
            "preserving": {
                "type": "object",
                "x-kubernetes-preserve-unknown-fields": true,
                "properties": {
                    "preserving": preserving,
                    "preservingUnknownType": { "x-kubernetes-preserve-unknown-fields": true },
                    "pruning": object,
                },
            },
            "keyedPreserving": keyed_preserving,
            "keyed": keyed,
        },
    });
    let keyed_value = json!({"foo": {"specified": {"unspecified": "bar"}, "unspecified": "bar"}});
    let input = json!({
        "unspecified": "bar",
        "alpha": "abc",
        "beta": 42.0,
        "unspecifiedObject": {"unspecified": "bar"},
        "pruning": {
            "unspecified": "bar",
            "unspecifiedObject": {"unspecified": "bar"},
            "pruning": {"unspecified": "bar"},
            "apiVersion": "unknown",
            "preserving": {"unspecified": "bar"},
        },
        "preserving": {
            "unspecified": "bar",
            "unspecifiedObject": {"unspecified": "bar"},
            "pruning": {"unspecified": "bar"},
            "preserving": {"unspecified": "bar"},
            "preservingUnknownType": [{"foo": true}, {"bar": true}],
        },
        "keyedPreserving": keyed_value,
        "keyed": keyed_value,
    });
    let expected = json!({
        "unspecified": "bar",
        "alpha": "abc",
        "beta": 42.0,
        "unspecifiedObject": {"unspecified": "bar"},
        "pruning": { "pruning": {}, "preserving": {"unspecified": "bar"} },
        "preserving": {
            "unspecified": "bar",
            "unspecifiedObject": {"unspecified": "bar"},
            "pruning": {},
            "preserving": {"unspecified": "bar"},
            "preservingUnknownType": [{"foo": true}, {"bar": true}],
        },
        "keyedPreserving": {"foo": {"specified": {}}},
        "keyed": {"foo": {"specified": {}}},
    });
    let table = table(schema);
    let mut value = input;
    let unknown = prune(&mut value, table.root(), false);
    assert_eq!(value, expected);
    assert_eq!(
        unknown,
        [
            "keyed.foo.specified.unspecified",
            "keyed.foo.unspecified",
            "keyedPreserving.foo.specified.unspecified",
            "keyedPreserving.foo.unspecified",
            "preserving.pruning.unspecified",
            "pruning.apiVersion",
            "pruning.pruning.unspecified",
            "pruning.unspecified",
            "pruning.unspecifiedObject",
        ]
    );
}

fn resource(extra: Value) -> Value {
    let mut resource = json!({
        "apiVersion": "foo/v1",
        "kind": "Foo",
        "unspecified": "bar",
        "metadata": { "name": "instance", "unspecified": "bar" },
        "spec": { "unspecified": "bar" },
    });
    for (key, value) in extra.as_object().unwrap() {
        resource["spec"][key] = value.clone();
    }
    resource
}

fn embedded(spec: Value) -> Value {
    json!({ "type": "object", "x-kubernetes-embedded-resource": true, "properties": { "spec": spec } })
}

#[test]
fn prune_keeps_type_and_object_meta_of_embedded_resources() {
    let schema = json!({ "type": "object", "properties": {
        "pruned": embedded(json!({ "type": "object" })),
        "preserving": {
            "type": "object",
            "x-kubernetes-embedded-resource": true,
            "x-kubernetes-preserve-unknown-fields": true,
        },
        "nested": embedded(json!({ "type": "object", "properties": {
            "embedded": embedded(json!({ "type": "object" })),
        }})),
    }});
    let input = json!({
        "apiVersion": "foo/v1",
        "kind": "Foo",
        "metadata": { "name": "instance", "unspecified": "bar" },
        "unspecified": "bar",
        "pruned": resource(json!({})),
        "preserving": resource(json!({})),
        "nested": resource(json!({ "embedded": resource(json!({})) })),
    });
    let kept = |spec: Value| {
        json!({
            "apiVersion": "foo/v1",
            "kind": "Foo",
            "metadata": { "name": "instance", "unspecified": "bar" },
            "spec": spec,
        })
    };
    let unknown = [
        "nested.spec.embedded.spec.unspecified",
        "nested.spec.embedded.unspecified",
        "nested.spec.unspecified",
        "nested.unspecified",
        "pruned.spec.unspecified",
        "pruned.unspecified",
        "unspecified",
    ];
    let expected = json!({
        "pruned": kept(json!({})),
        "preserving": resource(json!({})),
        "nested": kept(json!({ "embedded": kept(json!({})) })),
    });
    assert_pruned(
        schema.clone(),
        false,
        input.clone(),
        expected.clone(),
        &unknown,
    );

    let mut as_root = expected;
    as_root["apiVersion"] = json!("foo/v1");
    as_root["kind"] = json!("Foo");
    as_root["metadata"] = json!({ "name": "instance", "unspecified": "bar" });
    assert_pruned(schema.clone(), true, input.clone(), as_root, &unknown);

    let table = table(schema);
    let mut value = input;
    value["metadata"]["creationTimestamp"] = Value::Null;
    assert_eq!(
        prune_metadata(&mut value, table.root(), true),
        [
            "metadata.unspecified",
            "nested.metadata.unspecified",
            "nested.spec.embedded.metadata.unspecified",
            "preserving.metadata.unspecified",
            "pruned.metadata.unspecified",
        ]
    );
    assert_eq!(value["metadata"], json!({ "name": "instance" }));
    assert_eq!(
        value["nested"]["spec"]["embedded"]["metadata"],
        json!({ "name": "instance" })
    );
    assert_eq!(value["unspecified"], "bar");
}

#[track_caller]
fn assert_defaulted(schema: Value, input: Value, expected: Value) {
    let table = table(schema);
    let mut value = input;
    apply_defaults(&mut value, table.root()).unwrap();
    assert_eq!(value, expected);
}

fn defaults(pairs: &[(&str, &str)]) -> Value {
    let properties: serde_json::Map<String, Value> = pairs
        .iter()
        .map(|(name, default)| ((*name).to_owned(), json!({ "default": default })))
        .collect();
    json!({ "properties": properties })
}

#[test]
fn defaults_of_many_elements_are_bounded() {
    let text = "d".repeat(1024);
    let schema = json!({
        "items": { "properties": { "a": { "default": text }, "b": { "default": "b" } } }
    });
    let elements = |count: usize| Value::Array(vec![json!({}); count]);
    let default = json!({ "a": text, "b": "b" });
    assert_defaulted(
        schema.clone(),
        elements(10),
        Value::Array(vec![default; 10]),
    );

    // A gigabyte, were each element given its own.
    let mut value = elements(1 << 20);
    assert!(apply_defaults(&mut value, table(schema).root()).is_err());
    let size = serde_json::to_vec(&value).unwrap().len();
    assert!((6 << 20..12 << 20).contains(&size), "{size}");
}

#[test]
fn defaults_fill_missing_fields() {
    assert_defaulted(json!({ "default": "foo" }), json!(4), json!(4));
    assert_defaulted(
        json!({ "items": { "default": "foo" } }),
        json!([1, 2]),
        json!([1, 2]),
    );
    assert_defaulted(
        json!({ "items": defaults(&[("a", "A"), ("b", "B"), ("c", "C")]) }),
        json!([{"a": 1}, {"b": 1}, {"c": 1}]),
        json!([{"a": 1, "b": "B", "c": "C"}, {"a": "A", "b": 1, "c": "C"}, {"a": "A", "b": "B", "c": 1}]),
    );
    assert_defaulted(
        json!({ "properties": {
            "array": { "items": defaults(&[("a", "A"), ("b", "B")]) },
            "object": defaults(&[("a", "N"), ("b", "O")]),
            "additionalProperties": { "additionalProperties": defaults(&[("a", "alpha"), ("b", "beta")]) },
            "foo": { "default": "bar" },
        }}),
        json!({"array": [{"a": 1}, {"b": 2}], "object": {"a": 1},
               "additionalProperties": {"x": {"a": 1}, "y": {"b": 2}}}),
        json!({"array": [{"a": 1, "b": "B"}, {"a": "A", "b": 2}], "object": {"a": 1, "b": "O"},
               "additionalProperties": {"x": {"a": 1, "b": "beta"}, "y": {"a": "alpha", "b": 2}},
               "foo": "bar"}),
    );
    assert_defaulted(
        json!({ "items": defaults(&[("a", "A")]) }),
        json!([{}, {"a": 1}, {"a": 0}, {"a": 0.0}, {"a": ""}, {"a": null}, {"a": []}, {"a": {}}]),
        json!([{"a": "A"}, {"a": 1}, {"a": 0}, {"a": 0.0}, {"a": ""}, {"a": "A"}, {"a": []}, {"a": {}}]),
    );
}

#[test]
fn defaults_replace_null_only_where_null_is_not_allowed() {
    assert_defaulted(
        json!({ "nullable": true, "items": defaults(&[("a", "A")]) }),
        json!([null]),
        json!([null]),
    );
    assert_defaulted(
        json!({ "items": { "default": "A" } }),
        json!([null]),
        json!(["A"]),
    );
    let nullable = json!({ "nullable": true, "default": "A" });
    let plain = json!({ "default": "A" });
    assert_defaulted(
        json!({ "properties": { "a": nullable } }),
        json!({"a": null}),
        json!({"a": null}),
    );
    assert_defaulted(
        json!({ "properties": { "a": plain } }),
        json!({"a": null}),
        json!({"a": "A"}),
    );
    assert_defaulted(
        json!({ "additionalProperties": nullable }),
        json!({"a": null}),
        json!({"a": null}),
    );
    assert_defaulted(
        json!({ "additionalProperties": plain }),
        json!({"a": null}),
        json!({"a": "A"}),
    );
    assert_defaulted(
        json!({ "additionalProperties": true }),
        json!({"a": null}),
        json!({"a": null}),
    );
}

#[test]
fn nulls_without_default_are_dropped_before_defaulting() {
    let table = table(json!({ "items": { "properties": {
        "a": { "default": "A" },
        "b": { "nullable": true },
        "c": { "default": "C", "nullable": true },
        "d": {},
    }}}));
    let mut value = json!([{"a": null}, {"b": null}, {"c": null}, {"d": null}, {"e": null}]);
    prune_nulls(&mut value, Some(table.root()));
    assert_eq!(
        value,
        json!([{"a": null}, {"b": null}, {"c": null}, {}, {"e": null}])
    );

    let mut untouched = json!([1, null]);
    prune_nulls(&mut untouched, None);
    assert_eq!(untouched, json!([1, null]));
}

fn errors(schema: &Value, object: Value) -> Vec<String> {
    let table = table(schema.clone());
    let mut errors: Vec<String> = validate(&object, table.root(), &Path::default(), false)
        .iter()
        .map(ToString::to_string)
        .collect();
    errors.sort();
    errors
}

#[test]
fn types_are_checked_with_upstream_messages() {
    let object = json!({ "properties": { "field": { "type": "object" } } });
    for (value, ty) in [
        (json!("foo"), "string"),
        (json!(42), "integer"),
        (json!(true), "boolean"),
        (json!(1.2), "number"),
        (json!([]), "array"),
        (json!(null), "null"),
    ] {
        let expected = format!(
            r#"field: Invalid value: "{ty}": field in body must be of type object: "{ty}""#
        );
        assert_eq!(errors(&object, json!({ "field": value })), [expected]);
    }
    assert!(errors(&object, json!({ "field": {} })).is_empty());

    let nullable = json!({ "properties": { "field": { "type": "object", "nullable": true } } });
    assert!(errors(&nullable, json!({ "field": null })).is_empty());

    let int_or_string =
        json!({ "properties": { "field": { "x-kubernetes-int-or-string": true } } });
    assert!(errors(&int_or_string, json!({ "field": 42 })).is_empty());
    assert!(errors(&int_or_string, json!({ "field": "foo" })).is_empty());
    for (value, ty) in [
        (json!(null), "null"),
        (json!(true), "boolean"),
        (json!(1.2), "number"),
        (json!({}), "object"),
    ] {
        let expected = format!(
            r#"field: Invalid value: "{ty}": field in body must be of type integer,string: "{ty}""#
        );
        assert_eq!(
            errors(&int_or_string, json!({ "field": value })),
            [expected]
        );
    }

    let integer = json!({ "properties": { "field": { "type": "integer" } } });
    assert!(errors(&integer, json!({ "field": 3.0 })).is_empty());
    assert_eq!(
        errors(&integer, json!({ "field": 3.5 })),
        [
            r#"<nil>: Invalid value: "": Checked value must be of type integer (default format) in field"#,
            r#"field: Invalid value: "number": field in body must be of type integer: "number""#,
        ]
    );
}

#[test]
fn numbers_fit_their_format() {
    let schema = json!({ "properties": {
        "int32": { "type": "integer", "format": "int32" },
        "int64": { "type": "integer", "format": "int64" },
        "float": { "type": "number", "format": "float" },
        "double": { "type": "number", "format": "double" },
    }});
    for valid in [
        json!({ "int32": i32::MIN, "int64": i64::MIN, "float": f32::MIN, "double": f64::MIN }),
        json!({ "int32": 0, "int64": 0, "float": 0, "double": 0 }),
        json!({ "int32": i32::MAX, "int64": i64::MAX, "float": f32::MAX, "double": f64::MAX }),
    ] {
        assert_eq!(errors(&schema, valid), Vec::<String>::new());
    }
    let largest = f64::from(f32::MAX);
    for (object, ty, format) in [
        (json!({ "int32": 2_147_483_648_i64 }), "integer", "int32"),
        (json!({ "int32": -2_147_483_649_i64 }), "integer", "int32"),
        (json!({ "float": largest * 1.1 }), "number", "float"),
        (json!({ "float": -largest * 1.1 }), "number", "float"),
    ] {
        let expected = format!(
            r#"<nil>: Invalid value: "": Checked value must be of type {ty} with format {format} in {format}"#
        );
        assert_eq!(errors(&schema, object), [expected]);
    }
    for large in [1.1e19, -1.1e19] {
        assert_eq!(
            errors(&schema, json!({ "int64": large })),
            [
                r#"<nil>: Invalid value: "": Checked value must be of type integer with format int64 in int64"#,
                r#"int64: Invalid value: "float64": int64 in body must be of type int64: "float64""#,
            ]
        );
    }
    assert_eq!(
        errors(&schema, json!({ "int32": "1", "float": true })),
        [
            r#"float: Invalid value: "": float in body must be of type float: """#,
            r#"int32: Invalid value: "string": int32 in body must be of type integer: "string""#,
        ]
    );
}

#[test]
fn numbers_are_compared_by_value() {
    let schema = json!({ "properties": {
        "large": { "type": "integer", "maximum": 9_007_199_254_740_993_i64 },
        "step": { "type": "number", "multipleOf": 0.1 },
        "zero": { "type": "number", "minimum": 0 },
    }});
    let valid = json!({ "large": 9_007_199_254_740_992_i64, "step": 0.3, "zero": -0.0 });
    assert_eq!(errors(&schema, valid), Vec::<String>::new());
    let invalid = json!({ "large": 9_007_199_254_740_994_i64, "step": 0.35, "zero": -0.5 });
    assert_eq!(errors(&schema, invalid).len(), 3);
}

#[test]
fn a_value_of_an_enumeration_is_one_of_its_values() {
    let schema = json!({ "properties": {
        "int": { "type": "integer", "enum": [1, 2] },
        "number": { "type": "number", "enum": [1.0, 2.5] },
        "string": { "type": "string", "enum": ["a", "b"] },
        "nothing": { "type": "string", "nullable": true, "enum": ["a", null] },
    }});
    for valid in [
        json!({ "int": 1, "number": 2.5, "string": "b" }),
        json!({ "int": 2.0, "number": 1 }),
    ] {
        assert_eq!(errors(&schema, valid), Vec::<String>::new());
    }
    assert_eq!(
        errors(&schema, json!({ "int": "x", "string": true })),
        [
            r#"int: Invalid value: "string": int in body must be of type integer: "string""#,
            r#"int: Unsupported value: "x": supported values: "1", "2""#,
            r#"string: Invalid value: "boolean": string in body must be of type string: "boolean""#,
            r#"string: Unsupported value: true: supported values: "a", "b""#,
        ]
    );
    // As upstream, listing null does not make it a value.
    assert_eq!(errors(&schema, json!({ "nothing": null })).len(), 1);
}

#[test]
fn junctors_report_at_the_root_and_name_the_field() {
    let schema = json!({ "properties": { "field": {
        "x-kubernetes-int-or-string": true,
        "anyOf": [{ "type": "integer" }, { "type": "string" }],
    }}});
    assert!(errors(&schema, json!({ "field": 42 })).is_empty());
    assert_eq!(
        errors(&schema, json!({ "field": true })),
        [
            r#"<nil>: Invalid value: "": "field" must validate at least one schema (anyOf)"#,
            r#"field: Invalid value: "boolean": field in body must be of type integer,string: "boolean""#,
            r#"field: Invalid value: "boolean": field in body must be of type integer: "boolean""#,
        ]
    );

    let schema = json!({ "properties": { "field": {
        "type": "integer",
        "allOf": [{ "minimum": 3 }, { "maximum": 5 }],
        "oneOf": [{ "multipleOf": 2 }, { "multipleOf": 3 }],
        "not": { "enum": [9] },
    }}});
    assert!(errors(&schema, json!({ "field": 4 })).is_empty());
    assert_eq!(
        errors(&schema, json!({ "field": 6 })),
        [
            r#"<nil>: Invalid value: "": "field" must validate all the schemas (allOf)"#,
            r#"<nil>: Invalid value: "": "field" must validate one and only one schema (oneOf). Found 2 valid alternatives"#,
            "field: Invalid value: 6: field in body should be less than or equal to 5",
        ]
    );
    let not = r#"<nil>: Invalid value: "": "field" must not validate the schema (not)"#;
    assert!(
        errors(&schema, json!({ "field": 9 }))
            .iter()
            .any(|error| error == not)
    );
}

#[test]
fn the_alternative_that_fits_best_is_reported() {
    let clauses = json!([
        { "properties": { "kind": { "enum": ["udp"] } } },
        {
            "properties": { "kind": { "enum": ["tcp"] }, "port": { "minimum": 1 } },
            "required": ["host"],
        },
        { "properties": { "kind": { "enum": ["unix"] } } },
    ]);
    let object = json!({ "field": { "kind": "tcp", "port": 0 } });
    for (junctor, message) in [
        ("anyOf", "at least one schema (anyOf)"),
        ("oneOf", "one and only one schema (oneOf). Found none valid"),
    ] {
        // What the schema and the alternative both demand is reported once.
        let mut field = json!({ "type": "object", "required": ["host"], "properties": {
            "kind": { "type": "string" },
            "port": { "type": "integer" },
            "host": { "type": "string" },
        }});
        field[junctor] = clauses.clone();
        let schema = json!({ "properties": { "field": field } });
        assert_eq!(
            errors(&schema, object.clone()),
            [
                format!(r#"<nil>: Invalid value: "": "field" must validate {message}"#),
                "field.host: Required value".to_owned(),
                "field.port: Invalid value: 0: field.port in body should be greater than or \
                 equal to 1"
                    .to_owned(),
            ]
        );
    }

    // Among equals the first is reported.
    let schema = json!({ "properties": { "field": {
        "anyOf": [{ "maximum": 1 }, { "maximum": 2 }],
    }}});
    assert_eq!(
        errors(&schema, json!({ "field": 3 }))[1],
        "field: Invalid value: 3: field in body should be less than or equal to 1"
    );
}

#[test]
fn value_constraints_are_enforced() {
    let schema = json!({
        "type": "object",
        "required": ["name", "missing"],
        "minProperties": 2,
        "properties": {
            "name": { "type": "string", "minLength": 2, "maxLength": 4, "pattern": "^[a-z]+$" },
            "mode": { "type": "string", "enum": ["a", "b"] },
            "count": { "type": "integer", "minimum": 1, "maximum": 10, "exclusiveMaximum": true, "multipleOf": 2 },
            "ratio": { "type": "number", "minimum": 0.5, "exclusiveMinimum": true },
            "list": { "type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": true, "items": { "type": "string" } },
            "when": { "type": "string", "format": "date-time" },
            "address": { "type": "string", "format": "ipv4" },
            "id": { "type": "string", "format": "uuid" },
            "blob": { "type": "string", "format": "byte" },
            "labels": { "type": "object", "maxProperties": 1, "additionalProperties": { "type": "string" } },
        },
    });
    let valid = json!({
        "name": "abc", "missing": 1, "mode": "a", "count": 4, "ratio": 0.6, "list": ["x", "y"],
        "when": "2024-01-02T03:04:05Z", "address": "10.0.0.1",
        "id": "123e4567-e89b-12d3-a456-426614174000", "blob": "aGVsbG8=", "labels": { "a": "b" },
    });
    assert_eq!(errors(&schema, valid), Vec::<String>::new());

    assert_eq!(
        errors(&schema, json!({ "name": "TOOLONG" })),
        [
            "<nil>: Too few: 1: must have at least 2 items",
            "missing: Required value",
            "name: Too long: may not be more than 4 bytes",
        ]
    );
    let invalid = json!({
        "name": "a", "missing": 1, "mode": "c", "count": 11, "ratio": 0.5, "list": ["x", "x", 3],
        "when": "yesterday", "address": "10.0.0.256", "id": "nope", "blob": "***",
        "labels": { "a": "b", "c": 4 },
    });
    assert_eq!(
        errors(&schema, invalid),
        [
            r#"address: Invalid value: "10.0.0.256": address in body must be of type ipv4: "10.0.0.256""#,
            r#"blob: Invalid value: "": blob in body must be of type byte: invalid base64"#,
            "count: Invalid value: 11: count in body should be a multiple of 2",
            "count: Invalid value: 11: count in body should be less than 10",
            r#"id: Invalid value: "nope": id in body must be of type uuid: "nope""#,
            r#"labels.c: Invalid value: "integer": labels.c in body must be of type string: "integer""#,
            "labels: Too many: 2: must have at most 1 item",
            r#"list: Invalid value: "": list in body shouldn't contain duplicates"#,
            "list: Too many: 3: must have at most 2 items",
            r#"list[2]: Invalid value: "integer": list[2] in body must be of type string: "integer""#,
            r#"mode: Unsupported value: "c": supported values: "a", "b""#,
            "name: Too short: must be at least 2 characters",
            "ratio: Invalid value: 0.5: ratio in body should be greater than 0.5",
            r#"when: Invalid value: "yesterday": when in body must be of type date-time: "yesterday""#,
        ]
    );
}

#[test]
fn list_sets_and_maps_must_be_unique() {
    let schema = json!({ "properties": {
        "set": { "type": "array", "x-kubernetes-list-type": "set", "items": { "type": "string" } },
        "map": {
            "type": "array",
            "x-kubernetes-list-type": "map",
            "x-kubernetes-list-map-keys": ["name", "port"],
            "items": { "type": "object", "properties": {
                "name": { "type": "string" },
                "port": { "type": "integer", "default": 80 },
                "value": { "type": "string" },
            }},
        },
        "atomic": { "type": "array", "x-kubernetes-list-type": "atomic", "items": { "type": "string" } },
    }});
    let table = table(schema.clone());
    let map = table.root().child("map").unwrap();
    assert_eq!(map.list_type(), ListType::Map);
    assert_eq!(
        map.list_map_key(&json!({ "name": "a" })),
        Some(vec![json!("a"), json!(80)])
    );
    assert_eq!(
        table.root().child("set").unwrap().list_type(),
        ListType::Set
    );

    assert!(errors(&schema, json!({ "set": ["a", "b"], "atomic": ["a", "a"] })).is_empty());
    assert_eq!(
        errors(
            &schema,
            json!({
                "set": ["a", "b", "a", "a"],
                "map": [{ "name": "a", "port": 1 }, { "name": "a", "port": 2 }, { "name": "a", "port": 1, "value": "x" }],
            })
        ),
        [
            r#"map[2]: Duplicate value: {"name":"a","port":1}"#,
            r#"set[2]: Duplicate value: "a""#
        ]
    );
    assert_eq!(
        errors(&schema, json!({ "map": [{ "name": "a" }, 3] })),
        [
            r#"map[1]: Invalid value: "integer": map[1] in body must be of type object: "integer""#,
            "map[1]: Invalid value: 3: must be an object for an array of list-type map",
        ]
    );
}

#[test]
fn resources_need_type_and_well_formed_object_meta() {
    let schema = json!({ "type": "object", "properties": {
        "spec": { "type": "object" },
        "template": { "type": "object", "x-kubernetes-embedded-resource": true,
                      "x-kubernetes-preserve-unknown-fields": true },
    }});
    let table = table(schema);
    let check = |object: Value| -> Vec<String> {
        let mut errors: Vec<String> = validate(&object, table.root(), &Path::default(), true)
            .iter()
            .map(ToString::to_string)
            .collect();
        errors.sort();
        errors
    };
    let valid = json!({
        "apiVersion": "example.com/v1", "kind": "Foo", "metadata": { "name": "a", "labels": { "x": "y" } },
        "template": { "apiVersion": "v1", "kind": "Pod", "metadata": { "name": "p" }, "anything": 1 },
    });
    assert_eq!(check(valid), Vec::<String>::new());
    assert_eq!(
        check(json!({
            "kind": "foo bar",
            "metadata": { "name": "a/b", "labels": 3 },
            "template": { "apiVersion": "a/b/c", "kind": 3 },
        })),
        [
            "apiVersion: Required value",
            "kind: Invalid value: \"foo bar\": may have mixed case, but should otherwise match: a DNS-1035 label must consist of lower case alphanumeric characters or '-', start with an alphabetic character, and end with an alphanumeric character (e.g. 'my-name',  or 'abc-123', regex used for validation is '[a-z]([-a-z0-9]*[a-z0-9])?')",
            r#"metadata.labels: Invalid value: "integer": metadata.labels in body must be of type object: "integer""#,
            r#"metadata.name: Invalid value: "a/b": may not contain '/'"#,
            "template.apiVersion: Invalid value: \"a/b/c\": unexpected GroupVersion string: a/b/c",
            "template.kind: Invalid value: 3: must be a string",
        ]
    );
}

#[test]
fn custom_resource_strict_check_is_duplicates_then_pruned_paths() {
    let table = table(json!({ "type": "object", "properties": {
        "spec": { "type": "object", "properties": { "replicas": { "type": "integer" } } },
    }}));
    let body = br#"{"apiVersion":"example.com/v1","kind":"Foo","metadata":{"name":"a"},
        "spec":{"replicas":1,"replicas":2,"extra":true},"other":1}"#;
    let mut violations = strict_errors(None, body).unwrap();
    let mut object: Value = serde_json::from_slice(body).unwrap();
    violations.extend(
        prune(&mut object, table.root(), true)
            .into_iter()
            .map(StrictError::Unknown),
    );
    let texts: Vec<String> = violations.iter().map(ToString::to_string).collect();
    assert_eq!(
        texts,
        [
            r#"duplicate field "spec.replicas""#,
            r#"unknown field "other""#,
            r#"unknown field "spec.extra""#
        ]
    );
    assert_eq!(object["spec"], json!({ "replicas": 2 }));
}

#[test]
fn schema_shape_is_reflected_in_the_table() {
    let table = table(json!({
        "type": "object",
        "required": ["spec", "undeclared"],
        "properties": {
            "spec": {
                "type": "object",
                "x-kubernetes-map-type": "atomic",
                "properties": {
                    "port": { "x-kubernetes-int-or-string": true },
                    "count": { "type": "integer", "format": "int32", "default": 3 },
                    "big": { "type": "integer" },
                    "data": { "type": "string", "format": "byte" },
                    "raw": { "x-kubernetes-preserve-unknown-fields": true },
                    "rules": { "type": "string", "x-kubernetes-validations": [{ "rule": "self != ''" }] },
                },
            },
        },
    }));
    let root = table.root();
    assert_eq!(root.kind(), Kind::Struct);
    assert_eq!(root.required().collect::<Vec<_>>(), ["spec", "undeclared"]);
    let spec = root.field("spec").unwrap();
    assert!(spec.required() && spec.proto().is_none() && spec.schema().atomic());
    let spec = spec.schema();
    assert_eq!(spec.child("port").unwrap().kind(), Kind::IntOrString);
    assert_eq!(spec.child("count").unwrap().kind(), Kind::Int32);
    assert_eq!(spec.field("count").unwrap().default(), Some("3"));
    assert_eq!(spec.child("big").unwrap().kind(), Kind::Int64);
    assert_eq!(spec.child("data").unwrap().kind(), Kind::Bytes);
    let raw = spec.child("raw").unwrap();
    assert!(raw.kind() == Kind::Untyped && raw.preserve_unknown_fields());
    assert_eq!(
        spec.child("rules").unwrap().validation().rules(),
        Some(r#"[{"rule":"self != ''"}]"#)
    );
}

#[test]
fn root_is_the_given_schema_even_when_it_equals_a_nested_one() {
    let same = table(json!({ "type": "object", "properties": { "a": { "type": "object" } } }));
    assert_eq!(same.root().fields().len(), 1);
    assert_eq!(same.root().child("a").unwrap().fields().len(), 0);
    let nested = table(json!({ "items": { "items": {} } }));
    assert!(nested.root().items().unwrap().items().is_some());
}

#[test]
fn unsupported_schemas_are_rejected() {
    for (schema, message) in [
        (
            json!({ "$ref": "#/definitions/x" }),
            "'$ref' is not supported",
        ),
        (
            json!({ "properties": { "a": { "type": "tuple" } } }),
            "unsupported type \"tuple\"",
        ),
        (
            json!({ "properties": { "a": { "items": 3 } } }),
            "must be an object",
        ),
        (
            json!({ "type": "array", "x-kubernetes-list-type": "bag" }),
            "unsupported list type \"bag\"",
        ),
        (
            json!({ "maxLength": "long" }),
            "'maxLength' must be an integer",
        ),
    ] {
        let error = OwnedSchema::from_openapi(&schema).unwrap_err();
        assert_eq!(error.message, message, "{schema}");
    }
    let error = OwnedSchema::from_openapi(&json!({ "properties": { "a": { "type": "tuple" } } }))
        .unwrap_err();
    assert_eq!(error.to_string(), "a: unsupported type \"tuple\"");
}

/// The tables of upstream's `ratcheting_test.go` (v1.38): whether an update is valid.
#[test]
fn an_update_may_keep_what_was_already_invalid() {
    let update = |schema: &Value, new: Value, old: Value| {
        let table = table(schema.clone());
        let changes = Correlated::new(&new, &old, table.root());
        validate_update(&new, table.root(), &Path::default(), Some(&changes)).is_empty()
    };
    let medium = json!({"type": "number", "minimum": 50, "maximum": 10000});
    assert!(update(&medium, json!(1), json!(1)));
    assert!(!update(&medium, json!(1), json!(2)));

    let object = json!({"type": "object", "properties": {
        "zero": {"type": "number", "minimum": 0, "maximum": 0},
        "small": {"type": "number", "maximum": 50},
        "medium": medium,
        "large": {"type": "number", "minimum": 10000},
    }});
    let nested = json!({"type": "object", "properties": {"nested": object}});
    for (new, old, valid) in [
        (json!({"small": 500}), json!({"small": 500}), true),
        (
            json!({"small": 501}),
            json!({"small": 501, "medium": 500}),
            true,
        ),
        (json!({"small": 500}), json!({"small": 501}), false),
    ] {
        assert_eq!(update(&object, new.clone(), old.clone()), valid, "{new}");
        assert_eq!(
            update(&nested, json!({"nested": new}), json!({"nested": old})),
            valid,
            "{new}"
        );
    }

    let formats = json!({"type": "object", "properties": {
        "int32": {"type": "integer", "format": "int32"},
        "unrelated": {"type": "string"},
    }});
    let object = |n: i64, text: &str| json!({"int32": n, "unrelated": text});
    let above = i64::from(i32::MAX) + 1;
    assert!(update(&formats, object(above, "a"), object(above, "a")));
    assert!(update(&formats, object(above, "b"), object(above, "a")));
    assert!(!update(
        &formats,
        object(above + 1, "a"),
        object(above, "a")
    ));
}

#[test]
fn what_an_update_may_keep_does_not_hide_what_it_may_not() {
    let table = table(json!({
        "type": "object",
        "additionalProperties": {"type": "number", "maximum": 5},
    }));
    let old: Value = (0..1000).map(|i| (format!("{i:03}"), 9)).collect();
    let mut new = old.clone();
    new["999"] = json!(8);
    let changes = Correlated::new(&new, &old, table.root());
    let errors = validate_update(&new, table.root(), &Path::default(), Some(&changes));
    assert_eq!(errors.len(), 1);
}

#[test]
fn reports_are_bounded_in_number_and_size() {
    let numbers = table(json!({"type": "array", "items": {"type": "number", "maximum": 5}}));
    let wrong = json!(vec![9; 100_000]);
    let errors = validate(&wrong, numbers.root(), &Path::default(), false);
    assert_eq!(errors.len(), Reported::MAX_COUNT);
    assert!(errors.is_full());

    let maps = table(json!({"additionalProperties": {"items": properties(&["a"])}}));
    let key = "k".repeat(Reported::MAX_BYTES / 2);
    let mut long = json!({ key: vec![json!({"b": 1}); 1000] });
    let unknown = prune(&mut long, maps.root(), false);
    assert_eq!(unknown.len(), 2);
    assert_eq!(long[&"k".repeat(Reported::MAX_BYTES / 2)][999], json!({}));
}

#[test]
fn only_what_the_schema_describes_counts_as_unchanged() {
    let unchanged = |schema: Value, new: Value, old: Value| {
        let table = table(schema);
        Correlated::new(&new, &old, table.root()).unchanged()
    };
    let same = |schema: Value, value: Value| unchanged(schema, value.clone(), value);
    let string = json!({"type": "string"});
    let any = |more: Value| {
        let mut schema = json!({"type": "object", "x-kubernetes-preserve-unknown-fields": true});
        for (key, value) in more.as_object().unwrap() {
            schema[key] = value.clone();
        }
        schema
    };
    assert!(same(
        any(json!({"properties": {"a": string}})),
        json!({"a": "x"})
    ));
    assert!(!same(
        any(json!({"properties": {"a": string}})),
        json!({"b": "x"})
    ));
    assert!(same(
        json!({"type": "object", "additionalProperties": string}),
        json!({"b": "x"})
    ));
    assert!(!same(
        json!({"type": "object", "additionalProperties": true}),
        json!({"b": "x"})
    ));
    // The elements of a list map may move, those of other lists may not.
    let list =
        json!({"type": "array", "items": {"type": "object", "properties": {"name": string}}});
    let mut map = list.clone();
    map["x-kubernetes-list-type"] = "map".into();
    map["x-kubernetes-list-map-keys"] = json!(["name"]);
    let (ab, ba) = (
        json!([{"name": "a"}, {"name": "b"}]),
        json!([{"name": "b"}, {"name": "a"}]),
    );
    assert!(same(list.clone(), ab.clone()));
    assert!(!unchanged(list, ab.clone(), ba.clone()));
    assert!(unchanged(map, ab, ba));
}
