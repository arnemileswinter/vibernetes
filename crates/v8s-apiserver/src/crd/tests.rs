use serde_json::{Value, json};
use v8s_api::ident::{GroupVersionResource, ResourceRef, ResourceScope};
use v8s_api::meta::StoreEncoding;
use v8s_api::status::Status;
use v8s_api::status::field::ErrorType;
use v8s_store::{Config, Expect, Memory, Op, Store};

use super::types::Definition;
use super::*;
use crate::admission::{Chain, Outcome, Plugin, Request, Step};
use crate::registry::{Registry, WriteOptions};
use crate::{deprecation, remarks};

fn crd(mutate: impl FnOnce(&mut Value)) -> Value {
    let mut object = json!({
        "metadata": {"name": "plural.group.com", "resourceVersion": "42"},
        "spec": {
            "group": "group.com",
            "scope": "Cluster",
            "names": {
                "plural": "plural",
                "singular": "singular",
                "kind": "Plural",
                "listKind": "PluralList",
            },
            "versions": [{
                "name": "version",
                "served": true,
                "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object"}},
            }],
            "conversion": {"strategy": "None"},
        },
        "status": {"storedVersions": ["version"]},
    });
    mutate(&mut object);
    object
}

fn with_schema(schema: Value) -> Value {
    crd(|c| c["spec"]["versions"][0]["schema"]["openAPIV3Schema"] = schema)
}

fn webhook(mutate: impl FnOnce(&mut Value)) -> Value {
    crd(|c| {
        c["spec"]["conversion"] = json!({
            "strategy": "Webhook",
            "webhook": {
                "clientConfig": {"url": "https://example.com/webhook"},
                "conversionReviewVersions": ["v1"],
            },
        });
        mutate(&mut c["spec"]["conversion"]);
    })
}

fn found(errors: &v8s_api::status::field::ErrorList) -> Vec<(ErrorType, String)> {
    let mut found: Vec<_> = errors
        .iter()
        .map(|e| (e.error_type, e.field.clone()))
        .collect();
    found.sort_by(|a, b| a.1.cmp(&b.1));
    found
}

fn create_errors(object: &Value) -> Vec<(ErrorType, String)> {
    let parsed: Definition = serde_json::from_value(object.clone()).unwrap();
    found(&validation::validate_create(&parsed, object, None))
}

fn update_errors(object: &Value, old: &Value) -> Vec<(ErrorType, String)> {
    let parsed: Definition = serde_json::from_value(object.clone()).unwrap();
    let old: Definition = serde_json::from_value(old.clone()).unwrap();
    found(&validation::validate_update(&parsed, object, &old, None))
}

fn expect(object: &Value, mut expected: Vec<(ErrorType, &str)>) {
    expected.sort_by(|a, b| a.1.cmp(b.1));
    let expected: Vec<(ErrorType, String)> = expected
        .into_iter()
        .map(|(t, f)| (t, f.to_owned()))
        .collect();
    assert_eq!(create_errors(object), expected);
}

use ErrorType::{Duplicate, Forbidden, Invalid, NotSupported, Required, TooMany};

const SCHEMA: &str = "spec.validation.openAPIV3Schema";

#[test]
fn a_minimal_definition_is_valid() {
    expect(&crd(|_| {}), vec![]);
}

#[test]
fn invalid_types_are_refused() {
    let object = with_schema(json!({
        "type": "object",
        "properties": {"foo": {"type": "bogus"}},
    }));
    expect(
        &object,
        vec![(
            NotSupported,
            "spec.validation.openAPIV3Schema.properties[foo].type",
        )],
    );
}

#[test]
fn conversion_webhook_configuration() {
    let service = |port: i64| {
        webhook(|c| {
            c["webhook"]["clientConfig"] =
                json!({"service": {"name": "n", "namespace": "ns", "port": port}});
        })
    };
    expect(
        &service(0),
        vec![(Invalid, "spec.conversion.webhookClientConfig.service.port")],
    );
    expect(
        &service(65536),
        vec![(Invalid, "spec.conversion.webhookClientConfig.service.port")],
    );
    expect(&service(443), vec![]);
    expect(
        &webhook(|c| c["webhook"]["clientConfig"]["caBundle"] = "aW52YWxpZA==".into()),
        vec![],
    );
    expect(
        &webhook(|c| {
            c["webhook"]["clientConfig"]["service"] = json!({"name": "n", "namespace": "ns"});
        }),
        vec![(Required, "spec.conversion.webhookClientConfig")],
    );
    expect(
        &webhook(|c| c["webhook"]["clientConfig"]["url"] = "".into()),
        vec![
            (Invalid, "spec.conversion.webhookClientConfig.url"),
            (Invalid, "spec.conversion.webhookClientConfig.url"),
        ],
    );
    expect(
        &webhook(|c| c["strategy"] = "None".into()),
        vec![
            (Forbidden, "spec.conversion.webhookClientConfig"),
            (Forbidden, "spec.conversion.conversionReviewVersions"),
        ],
    );
    expect(
        &webhook(|c| c["webhook"]["conversionReviewVersions"] = json!([])),
        vec![(Required, "spec.conversion.conversionReviewVersions")],
    );
    expect(
        &webhook(|c| c["webhook"]["conversionReviewVersions"] = json!(["0v"])),
        vec![(Invalid, "spec.conversion.conversionReviewVersions[0]")],
    );
    expect(
        &webhook(|c| c["webhook"]["conversionReviewVersions"] = json!(["invalid-version", "v1"])),
        vec![],
    );
    expect(
        &webhook(|c| c["webhook"]["conversionReviewVersions"] = json!(["v1beta1", "v1beta2"])),
        vec![],
    );
    expect(
        &webhook(|c| c["webhook"]["conversionReviewVersions"] = json!(["v1", "v1"])),
        vec![(Invalid, "spec.conversion.conversionReviewVersions[1]")],
    );
    expect(
        &webhook(|c| *c = json!({"strategy": "Webhook"})),
        vec![
            (Required, "spec.conversion.webhookClientConfig"),
            (Required, "spec.conversion.conversionReviewVersions"),
        ],
    );
    expect(
        &crd(|c| c["spec"]["conversion"] = json!({"strategy": "non_existing_conversion"})),
        vec![(NotSupported, "spec.conversion.strategy")],
    );
}

#[test]
fn storage_and_stored_versions() {
    expect(
        &crd(|c| c["spec"]["versions"][0]["storage"] = false.into()),
        vec![(Invalid, "spec.versions")],
    );
    let two = crd(|c| {
        let mut second = c["spec"]["versions"][0].clone();
        second["name"] = "version2".into();
        c["spec"]["versions"].as_array_mut().unwrap().push(second);
        c["status"]["storedVersions"] = json!(["version", "version2"]);
    });
    expect(&two, vec![(Invalid, "spec.versions")]);
    expect(
        &crd(|c| c["status"]["storedVersions"] = json!(["other"])),
        vec![
            (Invalid, "status.storedVersions"),
            (Invalid, "status.storedVersions[0]"),
        ],
    );
    expect(
        &crd(|c| c["status"]["storedVersions"] = json!([])),
        vec![(Invalid, "status.storedVersions")],
    );
}

#[test]
fn names() {
    expect(
        &crd(|c| c["metadata"]["name"] = "plural.not.group.com".into()),
        vec![(Invalid, "metadata.name")],
    );
    let empty = json!({"metadata": {"name": "plural.group.com"}});
    expect(
        &empty,
        vec![
            (Required, "spec.group"),
            (Required, "spec.scope"),
            (Invalid, "spec.versions"),
            (Required, "spec.names.plural"),
            (Required, "spec.names.singular"),
            (Required, "spec.names.kind"),
            (Required, "spec.names.listKind"),
            (Invalid, "status.storedVersions"),
            (Invalid, "metadata.name"),
        ],
    );
    let bad = crd(|c| {
        c["spec"]["group"] = "group".into();
        c["metadata"]["name"] = "pl/ural.group".into();
        c["spec"]["scope"] = "bad-scope".into();
        c["spec"]["versions"][0]["name"] = "ve()*rsion".into();
        c["status"]["storedVersions"] = json!(["ve()*rsion"]);
        c["spec"]["names"] = json!({
            "plural": "pl/ural",
            "singular": "sing/ular",
            "kind": "ki/nd",
            "listKind": "list/kind",
        });
        c["status"]["acceptedNames"] = json!({
            "plural": "pl/ural",
            "singular": "sing/ular",
            "kind": "ki/nd",
            "listKind": "list/kind",
        });
    });
    expect(
        &bad,
        vec![
            (Invalid, "spec.group"),
            (NotSupported, "spec.scope"),
            (Invalid, "spec.versions[0].name"),
            (Invalid, "spec.names.plural"),
            (Invalid, "spec.names.singular"),
            (Invalid, "spec.names.kind"),
            (Invalid, "spec.names.listKind"),
            (Invalid, "status.acceptedNames.plural"),
            (Invalid, "status.acceptedNames.singular"),
            (Invalid, "status.acceptedNames.kind"),
            (Invalid, "status.acceptedNames.listKind"),
        ],
    );
    let same = crd(|c| {
        c["spec"]["group"] = "group.c(*&om".into();
        c["metadata"]["name"] = "plural.group.c(*&om".into();
        c["spec"]["names"]["listKind"] = "matching".into();
        c["spec"]["names"]["kind"] = "matching".into();
    });
    expect(
        &same,
        vec![(Invalid, "spec.group"), (Invalid, "spec.names.listKind")],
    );
}

#[test]
fn schema_shape_rules() {
    expect(
        &with_schema(json!({
            "type": "object",
            "properties": {"foo": {"type": "string"}},
            "additionalProperties": {"type": "string"},
        })),
        vec![
            (
                Forbidden,
                "spec.validation.openAPIV3Schema.additionalProperties",
            ),
            (
                Forbidden,
                "spec.validation.openAPIV3Schema.additionalProperties",
            ),
        ],
    );
    expect(
        &with_schema(json!({
            "type": "object",
            "properties": {"m": {"type": "object", "additionalProperties": {"type": "string"}}},
        })),
        vec![],
    );
    expect(
        &with_schema(json!({"type": "object", "x-kubernetes-preserve-unknown-fields": false})),
        vec![(
            Invalid,
            "spec.validation.openAPIV3Schema.x-kubernetes-preserve-unknown-fields",
        )],
    );
    expect(
        &crd(|c| {
            c["spec"]["versions"][0]
                .as_object_mut()
                .unwrap()
                .remove("schema");
        }),
        vec![(Required, "spec.versions[0].schema.openAPIV3Schema")],
    );
    expect(
        &crd(|c| c["spec"]["preserveUnknownFields"] = true.into()),
        vec![(Invalid, "spec.preserveUnknownFields")],
    );
    expect(
        &with_schema(json!({
            "type": "object",
            "properties": {"embedded": {"type": "object", "x-kubernetes-embedded-resource": true}},
        })),
        vec![(
            Required,
            "spec.validation.openAPIV3Schema.properties[embedded].properties",
        )],
    );
    expect(
        &with_schema(json!({
            "type": "object",
            "properties": {
                "embedded": {
                    "type": "object",
                    "x-kubernetes-embedded-resource": true,
                    "properties": {
                        "metadata": {"type": "object", "x-kubernetes-embedded-resource": true,
                            "properties": {"name": {"type": "string"}}},
                    },
                },
            },
        })),
        vec![(
            Forbidden,
            "spec.validation.openAPIV3Schema.properties[embedded].properties[metadata].\
             x-kubernetes-embedded-resource",
        )],
    );
    expect(
        &with_schema(json!({"type": "object", "additionalProperties": false})),
        vec![(
            Forbidden,
            "spec.validation.openAPIV3Schema.additionalProperties",
        )],
    );
    expect(
        &with_schema(json!({
            "type": "object",
            "properties": {
                "metadata": {"type": "number"},
                "apiVersion": {"type": "number"},
                "kind": {"type": "number"},
            },
        })),
        vec![
            (
                Invalid,
                "spec.validation.openAPIV3Schema.properties[metadata].type",
            ),
            (
                Invalid,
                "spec.validation.openAPIV3Schema.properties[apiVersion].type",
            ),
            (
                Invalid,
                "spec.validation.openAPIV3Schema.properties[kind].type",
            ),
        ],
    );
}

#[test]
fn non_structural_schemas_are_refused_with_the_upstream_reasons() {
    let object = with_schema(json!({
        "type": "object",
        "properties": {
            "a": {},
            "b": {"type": "array"},
            "c": {"type": "string", "anyOf": [{"type": "string", "description": "d"}]},
            "d": {"type": "object", "allOf": [{"properties": {"x": {}}}]},
        },
    }));
    let parsed: Definition = serde_json::from_value(object.clone()).unwrap();
    let errors = validation::validate_create(&parsed, &object, None);
    let texts: Vec<String> = errors.iter().map(ToString::to_string).collect();
    assert_eq!(
        texts,
        [
            format!(
                "{SCHEMA}.properties[a].type: Required value: must not be empty for specified object fields"
            ),
            format!("{SCHEMA}.properties[b].items: Required value: must be specified"),
            format!(
                "{SCHEMA}.properties[c].anyOf[0].description: Forbidden: must be empty to be structural"
            ),
            format!(
                "{SCHEMA}.properties[c].anyOf[0].type: Forbidden: must be empty to be structural"
            ),
            format!(
                "{SCHEMA}.properties[d].properties[x]: Required value: because it is defined in \
                 {SCHEMA}.properties[d].allOf[0].properties[x]"
            ),
        ]
    );
}

#[test]
fn int_or_string_any_of_is_structural() {
    expect(
        &with_schema(json!({
            "type": "object",
            "properties": {
                "port": {
                    "x-kubernetes-int-or-string": true,
                    "anyOf": [{"type": "integer"}, {"type": "string"}],
                },
                "other": {
                    "x-kubernetes-int-or-string": true,
                    "allOf": [{"anyOf": [{"type": "integer"}, {"type": "string"}]}, {"pattern": "^x"}],
                },
            },
        })),
        vec![],
    );
}

#[test]
fn defaults() {
    expect(
        &with_schema(json!({
            "type": "object",
            "properties": {"a": {"type": "number", "default": 42.0}},
        })),
        vec![],
    );
    let base = "spec.validation.openAPIV3Schema.properties";
    let object = with_schema(json!({
        "type": "object",
        "properties": {
            "a": {"type": "object", "properties": {"foo": {"type": "string"}},
                "default": {"foo": "ok", "bar": "pruned"}},
            "b": {"type": "integer", "default": "not a number"},
            "c": {"type": "string", "maxLength": 3, "default": "abcd"},
            "d": {"type": "array", "items": {"type": "string", "default": 1}},
        },
    }));
    expect(
        &object,
        vec![
            (Invalid, &format!("{base}[a].default")),
            (ErrorType::TypeInvalid, &format!("{base}[b].default")),
            (ErrorType::TooLong, &format!("{base}[c].default")),
            (ErrorType::TypeInvalid, &format!("{base}[d].items.default")),
        ],
    );
    // Defaults are only checked against a schema that is structural.
    let object = with_schema(json!({
        "type": "object",
        "properties": {
            "b": {"type": "integer", "default": "not a number"},
            "metadata": {"type": "object", "default": {}},
            "kind": {"type": "string", "default": "x"},
            "e": {"type": "string", "not": {"default": "x"}},
        },
    }));
    expect(
        &object,
        vec![
            (Forbidden, &format!("{base}[metadata].default")),
            (Forbidden, &format!("{base}[kind].default")),
            (Forbidden, &format!("{base}[e].not.default")),
        ],
    );
}

#[test]
fn list_types_and_map_keys() {
    let list = |extra: Value| {
        let mut schema = json!({"type": "array", "items": {"type": "object",
            "properties": {"k": {"type": "string"}, "o": {"type": "object"}},
            "required": ["k"]}});
        schema
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        with_schema(json!({"type": "object", "properties": {"l": schema}}))
    };
    let base = "spec.validation.openAPIV3Schema.properties[l]";
    expect(
        &list(json!({"x-kubernetes-list-type": "map", "x-kubernetes-list-map-keys": ["k"]})),
        vec![],
    );
    expect(
        &list(json!({"x-kubernetes-list-type": "map"})),
        vec![(Required, &format!("{base}.x-kubernetes-list-map-keys"))],
    );
    expect(
        &list(json!({"x-kubernetes-list-type": "bogus"})),
        vec![(NotSupported, &format!("{base}.x-kubernetes-list-type"))],
    );
    expect(
        &list(json!({"x-kubernetes-list-map-keys": ["k"]})),
        vec![(Required, &format!("{base}.x-kubernetes-list-type"))],
    );
    expect(
        &list(
            json!({"x-kubernetes-list-type": "map", "x-kubernetes-list-map-keys": ["o", "missing", "k", "k"]}),
        ),
        vec![
            (Invalid, &format!("{base}.items.properties[o].type")),
            (Required, &format!("{base}.items.properties[o].default")),
            (Invalid, &format!("{base}.x-kubernetes-list-map-keys")),
            (Invalid, &format!("{base}.x-kubernetes-list-map-keys")),
        ],
    );
    expect(
        &list(json!({"x-kubernetes-list-type": "set"})),
        vec![(Invalid, &format!("{base}.items.x-kubernetes-map-type"))],
    );
    expect(
        &with_schema(json!({"type": "object", "properties": {
            "l": {"type": "string", "x-kubernetes-list-type": "set"},
            "m": {"type": "string", "x-kubernetes-map-type": "bogus"},
            "u": {"type": "array", "items": {"type": "string"}, "uniqueItems": true},
        }})),
        vec![
            (
                Invalid,
                "spec.validation.openAPIV3Schema.properties[l].type",
            ),
            (
                Invalid,
                "spec.validation.openAPIV3Schema.properties[m].type",
            ),
            (
                NotSupported,
                "spec.validation.openAPIV3Schema.properties[m].x-kubernetes-map-type",
            ),
            (
                Forbidden,
                "spec.validation.openAPIV3Schema.properties[u].uniqueItems",
            ),
        ],
    );
}

#[test]
fn root_schema_with_status_subresource() {
    let with_status = |schema: Value| {
        crd(|c| {
            c["spec"]["versions"][0]["schema"]["openAPIV3Schema"] = schema;
            c["spec"]["versions"][0]["subresources"] = json!({"status": {}});
        })
    };
    expect(&with_status(json!({"type": "object"})), vec![]);
    expect(
        &with_status(json!({"type": "string"})),
        vec![
            (Invalid, "spec.validation.openAPIV3Schema.type"),
            (Invalid, "spec.validation.openAPIV3Schema.type"),
        ],
    );
    expect(
        &with_status(json!({"type": "object", "anyOf": [{"required": ["a"]}]})),
        vec![(Invalid, "spec.validation.openAPIV3Schema")],
    );
    expect(
        &with_schema(json!({"type": "object", "nullable": true})),
        vec![(Forbidden, "spec.validation.openAPIV3Schema.nullable")],
    );
    expect(
        &with_schema(json!({"type": "null"})),
        vec![
            (Invalid, "spec.validation.openAPIV3Schema.type"),
            (NotSupported, "spec.validation.openAPIV3Schema.type"),
            (Forbidden, "spec.validation.openAPIV3Schema.type"),
        ],
    );
}

#[test]
fn subresources_and_columns() {
    let scale =
        |scale: Value| crd(|c| c["spec"]["versions"][0]["subresources"] = json!({"scale": scale}));
    expect(
        &scale(
            json!({"specReplicasPath": ".spec.replicas", "statusReplicasPath": ".status.replicas",
            "labelSelectorPath": ".foo.selector"}),
        ),
        vec![(Invalid, "spec.subresources.scale.labelSelectorPath")],
    );
    expect(
        &scale(
            json!({"specReplicasPath": "spec.replicas", "statusReplicasPath": ".spec.replicas"}),
        ),
        vec![
            (Invalid, "spec.subresources.scale.specReplicasPath"),
            (Invalid, "spec.subresources.scale.statusReplicasPath"),
        ],
    );
    expect(
        &scale(json!({})),
        vec![
            (Required, "spec.subresources.scale.specReplicasPath"),
            (Required, "spec.subresources.scale.statusReplicasPath"),
        ],
    );
    let columns = crd(|c| {
        c["spec"]["versions"][0]["additionalPrinterColumns"] = json!([
            {"name": "ok", "type": "integer", "format": "int32", "jsonPath": ".spec.n"},
            {"name": "", "type": "bogus", "format": "bogus", "jsonPath": "spec.n"},
            {"name": "empty"},
        ]);
    });
    expect(
        &columns,
        vec![
            (Required, "spec.additionalPrinterColumns[1].name"),
            (Invalid, "spec.additionalPrinterColumns[1].type"),
            (Invalid, "spec.additionalPrinterColumns[1].format"),
            (Invalid, "spec.additionalPrinterColumns[1].JSONPath"),
            (Required, "spec.additionalPrinterColumns[2].type"),
            (Required, "spec.additionalPrinterColumns[2].JSONPath"),
        ],
    );
}

#[test]
fn selectable_fields() {
    let fields = |paths: &[&str]| {
        crd(|c| {
            c["spec"]["versions"][0]["schema"]["openAPIV3Schema"] = json!({
                "type": "object",
                "properties": {
                    "metadata": {"type": "object", "properties": {"name": {"type": "string"}}},
                    "spec": {"type": "object", "properties": {
                        "s": {"type": "string"}, "i": {"type": "integer"}, "b": {"type": "boolean"},
                        "o": {"type": "object"}, "l": {"type": "array", "items": {"type": "string"}},
                        "f1": {"type": "string"}, "f2": {"type": "string"}, "f3": {"type": "string"},
                        "f4": {"type": "string"}, "f5": {"type": "string"}, "f6": {"type": "string"},
                    }},
                },
            });
            c["spec"]["versions"][0]["selectableFields"] =
                paths.iter().map(|p| json!({"jsonPath": p})).collect();
        })
    };
    expect(&fields(&[".spec.s", ".spec.i", ".spec.b"]), vec![]);
    expect(
        &fields(&[
            ".spec.missing",
            ".spec.o",
            ".spec.l",
            "",
            ".spec.l[0]",
            "spec.s",
            ".metadata.name",
        ]),
        vec![
            (Invalid, "spec.selectableFields[0].jsonPath"),
            (Invalid, "spec.selectableFields[1].jsonPath"),
            (Invalid, "spec.selectableFields[2].jsonPath"),
            (Required, "spec.selectableFields[3].jsonPath"),
            (Invalid, "spec.selectableFields[4].jsonPath"),
            (Invalid, "spec.selectableFields[5].jsonPath"),
            (Invalid, "spec.selectableFields[6].jsonPath"),
        ],
    );
    expect(
        &fields(&[".spec.s", ".spec.s"]),
        vec![(Duplicate, "spec.selectableFields[1].jsonPath")],
    );
    expect(
        &fields(&[
            ".spec.s", ".spec.i", ".spec.b", ".spec.f1", ".spec.f2", ".spec.f3", ".spec.f4",
            ".spec.f5", ".spec.f6",
        ]),
        vec![(TooMany, "spec.selectableFields")],
    );
}

#[test]
fn per_version_differences_are_located_in_the_version() {
    let object = crd(|c| {
        let mut second = c["spec"]["versions"][0].clone();
        second["name"] = "version2".into();
        second["storage"] = false.into();
        second["schema"]["openAPIV3Schema"] = json!({"type": "object", "properties": {"x": {}}});
        c["spec"]["versions"].as_array_mut().unwrap().push(second);
    });
    expect(
        &object,
        vec![(
            Required,
            "spec.versions[1].schema.openAPIV3Schema.properties[x].type",
        )],
    );
}

#[test]
fn validation_rules_are_refused_without_a_checker() {
    let object = with_schema(json!({
        "type": "object",
        "x-kubernetes-validations": [{"rule": "self.spec.x > 0"}],
    }));
    expect(
        &object,
        vec![(
            Forbidden,
            "spec.validation.openAPIV3Schema.x-kubernetes-validations",
        )],
    );
    let malformed = with_schema(json!({
        "type": "object",
        "x-kubernetes-validations": [
            {"rule": " "},
            {"rule": "true", "message": " ", "reason": "Bogus", "fieldPath": ".missing"},
            {"rule": "true\n&& true"},
        ],
    }));
    let base = "spec.validation.openAPIV3Schema.x-kubernetes-validations";
    expect(
        &malformed,
        vec![
            (Required, &format!("{base}[0].rule")),
            (Invalid, &format!("{base}[1].message")),
            (NotSupported, &format!("{base}[1].reason")),
            (Invalid, &format!("{base}[1].fieldPath")),
            (Required, &format!("{base}[2].message")),
        ],
    );
}

#[test]
fn protected_groups_need_an_approval() {
    let protected = |annotation: Option<&str>| {
        crd(|c| {
            c["spec"]["group"] = "sigs.k8s.io".into();
            c["metadata"]["name"] = "plural.sigs.k8s.io".into();
            if let Some(annotation) = annotation {
                c["metadata"]["annotations"] = json!({"api-approved.kubernetes.io": annotation});
            }
        })
    };
    const PATH: &str = "metadata.annotations[api-approved.kubernetes.io]";
    expect(&protected(None), vec![(Required, PATH)]);
    expect(&protected(Some("bogus")), vec![(Invalid, PATH)]);
    expect(
        &protected(Some("https://github.com/kubernetes/kubernetes/pull/78458")),
        vec![],
    );
    expect(&protected(Some("unapproved, experimental")), vec![]);
    assert_eq!(update_errors(&protected(None), &protected(None)), vec![]);
}

#[test]
fn updates() {
    let established = |mutate: &dyn Fn(&mut Value)| {
        crd(|c| {
            c["status"]["conditions"] = json!([{"type": "Established", "status": "True"}]);
            mutate(c);
        })
    };
    let changed = |c: &mut Value| {
        c["spec"]["group"] = "abc.com".into();
        c["metadata"]["name"] = "plural.abc.com".into();
        c["spec"]["scope"] = "Namespaced".into();
        c["spec"]["names"] = json!({
            "plural": "plural2", "singular": "singular2", "kind": "Kind2", "listKind": "ListKind2",
        });
    };
    let old = crd(|_| {});
    assert_eq!(update_errors(&old, &old), vec![]);
    assert_eq!(
        update_errors(&crd(changed), &old),
        vec![
            (Invalid, "spec.group".to_owned()),
            (Invalid, "spec.names.plural".to_owned()),
        ]
    );
    assert_eq!(
        update_errors(&established(&changed), &established(&|_| {})),
        vec![
            (Invalid, "spec.group".to_owned()),
            (Invalid, "spec.names.kind".to_owned()),
            (Invalid, "spec.names.plural".to_owned()),
            (Invalid, "spec.scope".to_owned()),
        ]
    );
    let invalid_bundle = |c: &mut Value| {
        c["spec"]["conversion"] = json!({
            "strategy": "Webhook",
            "webhook": {
                "clientConfig": {"url": "https://example.com/webhook", "caBundle": "aW52YWxpZA=="},
                "conversionReviewVersions": ["v1"],
            },
        });
    };
    assert_eq!(update_errors(&crd(invalid_bundle), &old), vec![]);
    assert_eq!(
        update_errors(&established(&invalid_bundle), &established(&|_| {})),
        vec![(
            Invalid,
            "spec.conversion.webhookClientConfig.caBundle".to_owned()
        )]
    );
    assert_eq!(
        update_errors(&established(&invalid_bundle), &established(&invalid_bundle)),
        vec![]
    );
}

struct Fixture {
    registry: Registry,
    extensions: CustomResources,
    user: UserInfo,
}

async fn fixture() -> Fixture {
    fixture_with_store().await.0
}

async fn fixture_with_store() -> (Fixture, Store) {
    let store = Store::open(
        Box::new(Memory::new()),
        Registry::store_config(Config::default()),
    )
    .unwrap();
    let registry = Registry::new(store.clone());
    registry.bootstrap().await.unwrap();
    let fixture = Fixture {
        extensions: CustomResources::new(registry.clone()),
        registry,
        user: system_user("test"),
    };
    (fixture, store)
}

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn widgets_crd() -> Value {
    json!({
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {"plural": "widgets", "kind": "Widget", "shortNames": ["wd"]},
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "subresources": {"status": {}},
                "schema": {"openAPIV3Schema": {
                    "type": "object",
                    "properties": {
                        "spec": {
                            "type": "object",
                            "properties": {
                                "size": {"type": "integer", "minimum": 1, "default": 3},
                                "color": {"type": "string", "enum": ["red", "blue"]},
                            },
                        },
                        "status": {
                            "type": "object",
                            "properties": {"ready": {"type": "boolean"}},
                        },
                    },
                }},
            }],
        },
    })
}

impl Fixture {
    fn definition(name: &str) -> ResourceRef {
        ResourceScope::all(definitions()).object(name)
    }

    async fn create(&self, scope: &ResourceScope, body: &Value) -> Result<Value, Status> {
        self.registry
            .create(
                &self.user,
                scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
    }

    async fn update(&self, target: &ResourceRef, body: &Value) -> Result<Value, Status> {
        self.registry
            .update(
                &self.user,
                target,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .map(|w| parse(&w.object))
    }

    async fn define(&self, body: &Value) -> Value {
        let created = self
            .create(&ResourceScope::all(definitions()), body)
            .await
            .unwrap();
        self.extensions.sync().await.unwrap();
        self.get(&Self::definition(
            created["metadata"]["name"].as_str().unwrap(),
        ))
    }

    fn get(&self, target: &ResourceRef) -> Value {
        parse(&self.registry.get(target).unwrap())
    }
}

fn condition<'a>(object: &'a Value, kind: &str) -> &'a Value {
    object["status"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == kind)
        .unwrap_or(&Value::Null)
}

fn widgets() -> ResourceScope {
    ResourceScope::namespaced(
        GroupVersionResource::new("example.com", "v1", "widgets"),
        "default",
    )
}

#[tokio::test]
async fn a_definition_is_defaulted_accepted_and_established() {
    let f = fixture().await;
    let crd = f.define(&widgets_crd()).await;
    assert_eq!(crd["spec"]["names"]["singular"], "widget");
    assert_eq!(crd["spec"]["names"]["listKind"], "WidgetList");
    assert_eq!(crd["spec"]["conversion"], json!({"strategy": "None"}));
    assert_eq!(crd["status"]["storedVersions"], json!(["v1"]));
    assert_eq!(crd["status"]["acceptedNames"], crd["spec"]["names"]);
    let accepted = condition(&crd, "NamesAccepted");
    assert_eq!(accepted["status"], "True");
    assert_eq!(accepted["reason"], "NoConflicts");
    assert_eq!(accepted["message"], "no conflicts found");
    let established = condition(&crd, "Established");
    assert_eq!(established["status"], "True");
    assert_eq!(established["reason"], "InitialNamesAccepted");
    assert_eq!(crd["metadata"]["generation"], 1);

    // A pass without changes writes nothing.
    let revision = f.registry.revision();
    f.extensions.sync().await.unwrap();
    assert_eq!(f.registry.revision(), revision);
}

#[tokio::test]
async fn an_invalid_definition_is_refused() {
    let f = fixture().await;
    let mut body = widgets_crd();
    body["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["size"] = json!({});
    let status = f
        .create(&ResourceScope::all(definitions()), &body)
        .await
        .unwrap_err();
    assert_eq!(status.code, 422);
    assert_eq!(
        status.message,
        "CustomResourceDefinition.apiextensions.k8s.io \"widgets.example.com\" is invalid: \
         spec.validation.openAPIV3Schema.properties[spec].properties[size].type: Required value: \
         must not be empty for specified object fields"
    );
}

/// `leaf` after `levels` times `step`.
fn nested(levels: usize, leaf: Value, step: impl Fn(Value) -> Value) -> Value {
    (0..levels).fold(leaf, |inner, _| step(inner))
}

#[tokio::test]
async fn the_schemas_of_a_definition_nest_only_so_deep() {
    type Step = fn(Value) -> Value;
    let steps: [(&str, Step); 3] = [
        ("negations", |inner| json!({"not": inner})),
        ("lists", |inner| json!({"type": "array", "items": inner})),
        (
            "maps",
            |inner| json!({"type": "object", "additionalProperties": inner}),
        ),
    ];
    let f = fixture().await;
    let all = ResourceScope::all(definitions());
    for (name, step) in steps {
        let define = |levels: usize| {
            let schema = nested(levels, json!({"type": "string"}), step);
            let mut body = widgets_crd();
            body["metadata"]["name"] = format!("{name}.example.com").into();
            body["spec"]["names"] = json!({"plural": name, "kind": format!("{name}kind")});
            // The root is a level of its own.
            body["spec"]["versions"][0]["schema"]["openAPIV3Schema"] =
                json!({"type": "object", "properties": {"a": schema}});
            body
        };
        let refused = f.create(&all, &define(types::MAX_SCHEMA_LEVELS - 1)).await;
        let message = refused.unwrap_err().message;
        assert!(message.contains("deeper than 64 levels"), "{message}");
        // Negations are refused for what they say, after they were gone through.
        let result = f.create(&all, &define(types::MAX_SCHEMA_LEVELS - 2)).await;
        if let Err(status) = &result {
            assert!(!status.message.contains("levels"), "{}", status.message);
        }
        assert!(result.is_ok() || name == "negations");
        f.extensions.sync().await.unwrap();
    }
}

#[tokio::test]
async fn a_stored_definition_that_nests_too_deep_can_be_changed_and_deleted() {
    let (f, store) = fixture_with_store().await;
    let mut defined = f.define(&widgets_crd()).await;
    let schema = "/spec/versions/0/schema/openAPIV3Schema/properties/deep";
    let deep = |levels: usize| {
        nested(
            levels,
            json!({"type": "string"}),
            |inner| json!({"type": "array", "items": inner}),
        )
    };
    let root = "/spec/versions/0/schema/openAPIV3Schema/properties";
    defined.pointer_mut(root).unwrap()["deep"] = deep(90);
    let target = Fixture::definition("widgets.example.com");
    let info = f.registry.resource(&target.gvr).unwrap();
    let put = async |definition: &Value| {
        let stored = StoreEncoding::new(definition).unwrap();
        let put = Op::Put {
            key: info.key(None, "widgets.example.com"),
            value: stored.bytes,
            revision_at: Some(stored.rv_offset),
            expect: Expect::Any,
            ttl: None,
        };
        store.commit(vec![put]).await.unwrap();
    };
    put(&defined).await;

    let mut labelled = f.get(&target);
    labelled["metadata"]["labels"] = json!({"a": "b"});
    f.update(&target, &labelled).await.unwrap();
    let mut changed = f.get(&target);
    changed["spec"]["names"]["shortNames"] = json!(["w"]);
    let refused = f.update(&target, &changed).await.unwrap_err();
    assert!(refused.message.contains("deeper than 64 levels"));
    *changed.pointer_mut(schema).unwrap() = deep(10);
    f.update(&target, &changed).await.unwrap();

    let mut again = f.get(&target);
    *again.pointer_mut(schema).unwrap() = deep(90);
    let refused = f.update(&target, &again).await.unwrap_err();
    assert!(refused.message.contains("deeper than 64 levels"));

    put(&labelled).await;
    f.registry
        .delete(&f.user, &target, &DeleteOptions::default())
        .await
        .unwrap();
    f.extensions.sync().await.unwrap();
    assert_eq!(f.registry.get(&target).unwrap_err().code, 404);
}

#[tokio::test]
async fn an_object_is_only_stored_when_it_can_be_read_again() {
    let f = fixture().await;
    let mut body = widgets_crd();
    body["spec"]["versions"][0]["schema"]["openAPIV3Schema"] =
        json!({"type": "object", "x-kubernetes-preserve-unknown-fields": true});
    f.define(&body).await;
    let mut stored = 0;
    for levels in 110..=v8s_api::value::MAX_DEPTH - 1 {
        let name = format!("w{levels}");
        let deep = nested(levels, json!(1), |inner| json!({"a": inner}));
        let object = json!({"metadata": {"name": name}, "a": deep});
        match f.create(&widgets(), &object).await {
            Ok(mut created) => {
                stored = levels;
                created["metadata"]["labels"] = json!({"a": "b"});
                let target = widgets().object(name.as_str());
                f.update(&target, &created).await.unwrap();
                assert_eq!(f.get(&target)["metadata"]["labels"]["a"], "b");
            }
            Err(status) => {
                assert_eq!(status.code, 400);
                assert!(status.message.contains("managedFields would nest"));
            }
        }
    }
    assert!((115..126).contains(&stored), "{stored}");
}

#[tokio::test]
async fn custom_resources_are_pruned_defaulted_and_validated() {
    let f = fixture().await;
    assert_eq!(
        f.create(&widgets(), &json!({"metadata": {"name": "w"}}))
            .await
            .unwrap_err()
            .code,
        404
    );
    f.define(&widgets_crd()).await;

    let created = f
        .create(
            &widgets(),
            &json!({
                "apiVersion": "example.com/v1",
                "kind": "Widget",
                "metadata": {"name": "w", "labels": {"a": "b"}, "bogus": 1},
                "spec": {"color": "red", "unknown": true},
                "status": {"ready": true},
                "other": 1,
            }),
        )
        .await
        .unwrap();
    assert_eq!(created["spec"], json!({"color": "red", "size": 3}));
    assert_eq!(created["metadata"]["labels"], json!({"a": "b"}));
    assert_eq!(created["metadata"]["namespace"], "default");
    assert_eq!(created["metadata"]["generation"], 1);
    assert!(created["metadata"].get("bogus").is_none());
    assert!(created.get("status").is_none());
    assert!(created.get("other").is_none());

    let invalid = f
        .create(
            &widgets(),
            &json!({"metadata": {"name": "x"}, "spec": {"size": 0, "color": "green"}}),
        )
        .await
        .unwrap_err();
    assert_eq!(invalid.code, 422);
    assert_eq!(
        invalid.message,
        "Widget.example.com \"x\" is invalid: [spec.color: Unsupported value: \"green\": \
         supported values: \"red\", \"blue\", spec.size: Invalid value: 0: spec.size in body \
         should be greater than or equal to 1]"
    );
    let wrong_type = f
        .create(
            &widgets(),
            &json!({"metadata": {"name": "x"}, "spec": {"size": "big"}}),
        )
        .await
        .unwrap_err();
    assert_eq!(wrong_type.code, 422);
    assert_eq!(
        wrong_type.message,
        "Widget.example.com \"x\" is invalid: spec.size: Invalid value: \"string\": spec.size \
         in body must be of type integer: \"string\""
    );
    let wrong_metadata = f
        .create(
            &widgets(),
            &json!({"metadata": {"name": "x", "labels": {"a": 1}}, "spec": {"size": 1}}),
        )
        .await
        .unwrap_err();
    assert_eq!(wrong_metadata.code, 400, "{}", wrong_metadata.message);
}

#[tokio::test]
async fn an_object_with_too_large_defaults_is_refused() {
    let f = fixture().await;
    let mut crd = widgets_crd();
    crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["parts"] = json!({
        "type": "array",
        "items": {
            "type": "object",
            "properties": {"note": {"type": "string", "default": "n".repeat(1024)}},
        },
    });
    f.define(&crd).await;
    let widget = |name: &str, parts: usize| json!({"metadata": {"name": name}, "spec": {"parts": vec![json!({}); parts]}});
    let mut small = f.create(&widgets(), &widget("w", 10)).await.unwrap();
    assert_eq!(small["spec"]["parts"][9]["note"], "n".repeat(1024));

    let refused = f.create(&widgets(), &widget("x", 10_000)).await;
    assert_eq!(refused.unwrap_err().code, 413);
    small["spec"]["parts"] = vec![json!({}); 10_000].into();
    let refused = f.update(&widgets().object("w"), &small).await;
    assert_eq!(refused.unwrap_err().code, 413);
}

#[tokio::test]
async fn status_is_written_through_its_subresource_only() {
    let f = fixture().await;
    f.define(&widgets_crd()).await;
    let created = f
        .create(
            &widgets(),
            &json!({"metadata": {"name": "w"}, "spec": {"size": 1}}),
        )
        .await
        .unwrap();
    let target = widgets().object("w");

    let mut desired = created.clone();
    desired["status"] = json!({"ready": true});
    desired["spec"]["size"] = 2.into();
    let updated = f.update(&target, &desired).await.unwrap();
    assert!(updated.get("status").is_none());
    assert_eq!(updated["spec"]["size"], 2);
    assert_eq!(updated["metadata"]["generation"], 2);

    let mut desired = updated.clone();
    desired["status"] = json!({"ready": true});
    desired["spec"]["size"] = 5.into();
    let updated = f
        .update(&target.clone().subresource("status"), &desired)
        .await
        .unwrap();
    assert_eq!(updated["status"], json!({"ready": true}));
    assert_eq!(updated["spec"]["size"], 2);
    assert_eq!(updated["metadata"]["generation"], 2);
}

#[tokio::test]
async fn a_status_write_leaves_labels_finalizers_and_owners_alone() {
    let f = fixture().await;
    f.define(&widgets_crd()).await;
    let owner = json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "name": "owner",
        "uid": "11111111-2222-3333-4444-555555555555",
    });
    let created = f
        .create(
            &widgets(),
            &json!({
                "metadata": {
                    "name": "w",
                    "labels": {"tier": "kept"},
                    "annotations": {"note": "kept"},
                    "finalizers": ["example.com/hold"],
                    "ownerReferences": [owner],
                },
                "spec": {"size": 1},
            }),
        )
        .await
        .unwrap();
    let target = widgets().object("w").subresource("status");

    let mut desired = created.clone();
    desired["status"] = json!({"ready": true});
    desired["metadata"]["labels"] = json!({"tier": "taken"});
    desired["metadata"]["annotations"] = json!({});
    desired["metadata"]["finalizers"] = json!([]);
    desired["metadata"]["ownerReferences"][0]["name"] = "another".into();
    let updated = f.update(&target, &desired).await.unwrap();
    assert_eq!(updated["status"], json!({"ready": true}));
    for field in ["labels", "annotations", "finalizers", "ownerReferences"] {
        assert_eq!(
            updated["metadata"][field], created["metadata"][field],
            "{field}"
        );
    }

    let mut desired = updated.clone();
    desired["status"] = json!({"ready": false});
    if let Some(metadata) = desired["metadata"].as_object_mut() {
        metadata.remove("finalizers");
        metadata.remove("ownerReferences");
    }
    let updated = f.update(&target, &desired).await.unwrap();
    assert_eq!(updated["status"], json!({"ready": false}));
    for field in ["finalizers", "ownerReferences"] {
        assert_eq!(
            updated["metadata"][field], created["metadata"][field],
            "{field}"
        );
    }
}

#[tokio::test]
async fn conflicting_names_are_not_accepted() {
    let f = fixture().await;
    f.define(&widgets_crd()).await;
    let mut other = widgets_crd();
    other["metadata"]["name"] = "gadgets.example.com".into();
    other["spec"]["names"] =
        json!({"plural": "gadgets", "kind": "Widget", "shortNames": ["wd", "gd"]});
    let crd = f.define(&other).await;
    let accepted = condition(&crd, "NamesAccepted");
    assert_eq!(accepted["status"], "False");
    assert_eq!(accepted["reason"], "ListKindConflict");
    assert_eq!(accepted["message"], "\"WidgetList\" is already in use");
    let established = condition(&crd, "Established");
    assert_eq!(established["status"], "False");
    assert_eq!(established["reason"], "NotAccepted");
    assert_eq!(
        crd["status"]["acceptedNames"],
        json!({"plural": "gadgets", "kind": ""})
    );
    let gadgets = GroupVersionResource::new("example.com", "v1", "gadgets");
    assert!(f.registry.resource(&gadgets).is_err());
}

#[tokio::test]
async fn deleting_a_definition_deletes_its_instances() {
    let f = fixture().await;
    f.define(&widgets_crd()).await;
    for name in ["a", "b"] {
        f.create(&widgets(), &json!({"metadata": {"name": name}}))
            .await
            .unwrap();
    }
    let target = Fixture::definition("widgets.example.com");
    let deleted = f
        .registry
        .delete(&f.user, &target, &DeleteOptions::default())
        .await
        .unwrap();
    assert!(deleted.pending);
    let marked = parse(&deleted.object);
    assert_eq!(
        marked["metadata"]["finalizers"],
        json!(["customresourcecleanup.apiextensions.k8s.io"])
    );
    let terminating = condition(&marked, "Terminating");
    assert_eq!(terminating["status"], "True");
    assert_eq!(terminating["reason"], "InstanceDeletionPending");

    f.extensions.sync().await.unwrap();
    assert_eq!(f.registry.get(&target).unwrap_err().code, 404);
    f.extensions.sync().await.unwrap();
    assert_eq!(
        f.registry.get(&widgets().object("a")).unwrap_err().code,
        404
    );
    assert!(f.registry.resource(&widgets().gvr).is_err());

    // The same definition can come back, with no trace of the old instances.
    f.define(&widgets_crd()).await;
    assert!(
        f.registry
            .list(&widgets(), &ListOptions::default())
            .unwrap()
            .items
            .is_empty()
    );
}

#[tokio::test]
async fn a_definition_waits_for_instances_that_finalizers_hold() {
    let f = fixture().await;
    f.define(&widgets_crd()).await;
    let held = json!({"metadata": {"name": "w", "finalizers": ["example.com/hold"]}});
    f.create(&widgets(), &held).await.unwrap();
    let name = "widgets.example.com";
    let target = Fixture::definition(name);
    f.registry
        .delete(&f.user, &target, &DeleteOptions::default())
        .await
        .unwrap();
    f.extensions.sync().await.unwrap();
    let waiting = f.get(&target);
    let terminating = condition(&waiting, "Terminating");
    assert_eq!(terminating["status"], "True");
    assert_eq!(terminating["reason"], "InstanceDeletionInProgress");
    let revision = waiting["metadata"]["resourceVersion"].as_str().unwrap();
    assert!(f.extensions.retries().waits(name, revision));

    // Looking again writes nothing.
    let look_again = |after| f.extensions.retries().look_again(name, revision, after);
    let before = f.registry.revision();
    look_again(Duration::ZERO);
    f.extensions.sync().await.unwrap();
    assert!(f.extensions.retries().waits(name, revision));
    assert_eq!(f.registry.revision(), before);

    // No event of the definition tells that its last instance is gone.
    let instance = widgets().object("w");
    let mut released = f.get(&instance);
    released["metadata"]["finalizers"] = json!([]);
    f.update(&instance, &released).await.unwrap();
    f.extensions.sync().await.unwrap();
    assert!(f.registry.get(&target).is_ok());
    look_again(Duration::from_millis(100));
    let gone = async {
        while f.registry.get(&target).is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        () = f.extensions.run() => unreachable!(),
        gone = tokio::time::timeout(Duration::from_secs(4), gone) => gone.unwrap(),
    }
}

#[tokio::test]
async fn instances_of_a_definition_that_serves_no_version_are_deleted_with_it() {
    let f = fixture().await;
    f.define(&widgets_crd()).await;
    f.create(&widgets(), &json!({"metadata": {"name": "w"}}))
        .await
        .unwrap();
    let target = Fixture::definition("widgets.example.com");
    let mut unserved = f.get(&target);
    for version in unserved["spec"]["versions"].as_array_mut().unwrap() {
        version["served"] = false.into();
    }
    f.update(&target, &unserved).await.unwrap();
    f.extensions.sync().await.unwrap();
    assert!(f.registry.resource(&widgets().gvr).is_err());
    f.registry
        .delete(&f.user, &target, &DeleteOptions::default())
        .await
        .unwrap();
    f.extensions.sync().await.unwrap();
    assert_eq!(f.registry.get(&target).unwrap_err().code, 404);
    f.extensions.sync().await.unwrap();

    f.define(&widgets_crd()).await;
    let left = f.registry.list(&widgets(), &ListOptions::default());
    assert!(left.unwrap().items.is_empty());
}

#[tokio::test]
async fn deleted_definitions_leave_nothing_behind() {
    const COUNT: usize = 12;
    let f = fixture().await;
    let name = |i: usize| format!("widget{i}s.example.com");
    for round in 0..2 {
        for i in 0..COUNT {
            let mut definition = widgets_crd();
            definition["metadata"]["name"] = name(i).into();
            definition["spec"]["names"] = json!({
                "plural": format!("widget{i}s"),
                "kind": format!("Widget{i}"),
            });
            f.define(&definition).await;
        }
        let published = f.extensions.published();
        let versions: usize = published.groups.iter().map(|g| g.versions.len()).sum();
        assert_eq!((published.groups.len(), versions), (1, 1), "round {round}");
        assert_eq!(f.extensions.served.lock().unwrap().len(), COUNT);

        for i in 0..COUNT {
            let target = Fixture::definition(&name(i));
            f.registry
                .delete(&f.user, &target, &DeleteOptions::default())
                .await
                .unwrap();
        }
        f.extensions.sync().await.unwrap();
        f.extensions.sync().await.unwrap();
        assert!(f.extensions.served.lock().unwrap().is_empty());
        assert!(f.extensions.published().groups.is_empty());
        let gone = GroupVersionResource::new("example.com", "v1", "widget0s");
        assert!(f.registry.resource(&gone).is_err());
    }
}

#[tokio::test]
async fn protected_groups_report_their_approval() {
    let f = fixture().await;
    let mut body = widgets_crd();
    body["metadata"]["name"] = "widgets.example.k8s.io".into();
    body["metadata"]["annotations"] =
        json!({"api-approved.kubernetes.io": "unapproved, testing only"});
    body["spec"]["group"] = "example.k8s.io".into();
    let crd = f.define(&body).await;
    let approval = condition(&crd, "KubernetesAPIApprovalPolicyConformant");
    assert_eq!(approval["status"], "False");
    assert_eq!(approval["reason"], "UnapprovedAnnotation");
    assert_eq!(
        approval["message"],
        "not approved: \"unapproved, testing only\""
    );
}

fn gears_crd() -> Value {
    let schema = json!({"type": "object", "properties": {
        "spec": {"type": "object", "properties": {
            "replicas": {"type": "integer"},
            "teeth": {"type": "string"},
        }},
        "status": {"type": "object", "properties": {
            "replicas": {"type": "integer"},
            "selector": {"type": "string"},
            "conditions": {"type": "array", "items": {"type": "object", "properties": {
                "type": {"type": "string"},
                "status": {"type": "string"},
            }}},
        }},
    }});
    json!({
        "metadata": {"name": "gears.example.com"},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {"plural": "gears", "kind": "Gear"},
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "subresources": {"status": {}, "scale": {
                    "specReplicasPath": ".spec.replicas",
                    "statusReplicasPath": ".status.replicas",
                    "labelSelectorPath": ".status.selector",
                }},
                "additionalPrinterColumns": [
                    {"name": "Replicas", "type": "integer", "jsonPath": ".spec.replicas"},
                    {"name": "Teeth", "type": "string", "jsonPath": ".spec.teeth", "priority": 1},
                    {"name": "Ready", "type": "string",
                        "jsonPath": ".status.conditions[?(@.type==\"Ready\")].status"},
                    {"name": "Age", "type": "date", "jsonPath": ".metadata.creationTimestamp"},
                ],
                "selectableFields": [{"jsonPath": ".spec.teeth"}],
                "schema": {"openAPIV3Schema": schema},
            }],
        },
    })
}

fn gears(version: &str) -> ResourceScope {
    ResourceScope::namespaced(
        GroupVersionResource::new("example.com", version, "gears"),
        "default",
    )
}

fn gear(name: &str, replicas: i64, teeth: &str) -> Value {
    json!({
        "apiVersion": "example.com/v1",
        "kind": "Gear",
        "metadata": {"name": name},
        "spec": {"replicas": replicas, "teeth": teeth},
    })
}

#[tokio::test]
async fn scale_reads_and_writes_the_paths_of_the_definition() {
    let f = fixture().await;
    f.define(&gears_crd()).await;
    let created = f.create(&gears("v1"), &gear("g", 2, "many")).await.unwrap();
    let target = gears("v1").object("g");
    let mut with_status = created.clone();
    with_status["status"] = json!({"replicas": 1, "selector": "app=g"});
    f.update(&target.clone().subresource("status"), &with_status)
        .await
        .unwrap();

    let scale_target = target.clone().subresource("scale");
    let scale = f.get(&scale_target);
    assert_eq!(scale["kind"], "Scale");
    assert_eq!(scale["apiVersion"], "autoscaling/v1");
    assert_eq!(scale["metadata"]["name"], "g");
    assert_eq!(scale["metadata"]["namespace"], "default");
    assert_eq!(scale["metadata"]["uid"], created["metadata"]["uid"]);
    assert_eq!(scale["spec"], json!({"replicas": 2}));
    assert_eq!(scale["status"], json!({"replicas": 1, "selector": "app=g"}));

    let mut wanted = scale.clone();
    wanted["spec"]["replicas"] = 5.into();
    let scaled = f.update(&scale_target, &wanted).await.unwrap();
    assert_eq!(scaled["kind"], "Scale");
    assert_eq!(scaled["spec"]["replicas"], 5);
    let object = f.get(&target);
    assert_eq!(object["spec"], json!({"replicas": 5, "teeth": "many"}));
    assert_eq!(object["status"]["replicas"], 1);

    wanted["spec"]["replicas"] = (-1).into();
    wanted["metadata"]["resourceVersion"] = scaled["metadata"]["resourceVersion"].clone();
    let refused = f.update(&scale_target, &wanted).await.unwrap_err();
    assert_eq!(refused.code, 422);
    assert!(
        refused
            .message
            .contains(".spec.replicas: Invalid value: -1: should be a non-negative integer"),
        "{}",
        refused.message
    );
}

/// Refuses updates, and says as what it was asked about them.
struct Refusing;

impl Plugin for Refusing {
    fn name(&self) -> &'static str {
        "Refusing"
    }

    fn validate(
        &self,
        request: &Request<'_>,
        object: &Value,
        _outcome: &mut Outcome,
    ) -> Result<(), Status> {
        let replicas = |object: &Value| object["spec"]["replicas"].clone();
        let cause = format!(
            "{} {} {} to {}",
            request.kind.kind,
            object["kind"],
            request.old_object.map_or(Value::Null, replicas),
            replicas(object)
        );
        Err(request.forbidden(object, cause))
    }
}

#[tokio::test]
async fn admission_is_asked_about_the_scale_whatever_the_body_claims_to_be() {
    let f = fixture().await;
    f.define(&gears_crd()).await;
    f.create(&gears("v1"), &gear("g", 2, "many")).await.unwrap();
    let chain = Chain::new(vec![Step::sync(Refusing)]);
    f.registry.set_admission(Arc::new(chain));
    let target = gears("v1").object("g").subresource("scale");
    let mut scale = json!({"metadata": {"name": "g"}, "spec": {"replicas": 5}});
    let refused = f.update(&target, &scale).await.unwrap_err();
    assert_eq!(refused.code, 403);
    assert!(
        refused.message.ends_with(r#"Scale "Scale" 2 to 5"#),
        "{}",
        refused.message
    );
    for (api_version, kind) in [
        (
            "admissionregistration.k8s.io/v1",
            "ValidatingAdmissionPolicy",
        ),
        ("example.com/v1", "Gear"),
    ] {
        scale["apiVersion"] = api_version.into();
        scale["kind"] = kind.into();
        assert_eq!(f.update(&target, &scale).await.unwrap_err().code, 400);
    }
}

#[tokio::test]
async fn printer_columns_come_from_the_definition() {
    let f = fixture().await;
    f.define(&gears_crd()).await;
    f.define(&widgets_crd()).await;
    let info = f.registry.resource(&gears("v1").gvr).unwrap();
    let columns = info.strategy.custom_columns().unwrap();
    let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Name", "Replicas", "Teeth", "Ready", "Age"]);
    assert_eq!(columns[0].format, "name");
    assert_eq!(columns[2].priority, 1);

    let mut object = gear("g", 2, "many");
    object["status"] = json!({"conditions": [
        {"type": "Synced", "status": "False"},
        {"type": "Ready", "status": "True"},
    ]});
    object["metadata"]["creationTimestamp"] = "2001-01-01T00:00:00Z".into();
    let cells = info.strategy.cells(&object);
    assert_eq!(cells[..3], [json!(2), json!("many"), json!("True")]);
    assert!(cells[3].as_str().unwrap().ends_with('y'), "{}", cells[3]);
    object["metadata"]["creationTimestamp"] = "soon".into();
    object["spec"] = json!({"replicas": "two"});
    assert_eq!(
        info.strategy.cells(&object),
        [Value::Null, Value::Null, json!("True"), json!("<invalid>")]
    );

    // Without declared columns there is the age.
    let info = f.registry.resource(&widgets().gvr).unwrap();
    let columns = info.strategy.custom_columns().unwrap();
    let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["Name", "Age"]);
    assert_eq!(columns[1].kind, "date");
}

#[tokio::test]
async fn declared_fields_are_selectable() {
    let f = fixture().await;
    f.define(&gears_crd()).await;
    for (name, teeth) in [("a", "many"), ("b", "few"), ("c", "many")] {
        f.create(&gears("v1"), &gear(name, 1, teeth)).await.unwrap();
    }
    let select = |field: &str| {
        let options = ListOptions {
            field_selector: Some(field.to_owned()),
            ..ListOptions::default()
        };
        f.registry.list(&gears("v1"), &options).map(|list| {
            list.items
                .iter()
                .map(|item| parse(item)["metadata"]["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(select("spec.teeth=many").unwrap(), ["a", "c"]);
    assert_eq!(select("spec.teeth!=many,metadata.name!=x").unwrap(), ["b"]);
    let refused = select("spec.replicas=1").unwrap_err();
    assert_eq!(refused.code, 400);
    assert_eq!(refused.message, "field label not supported: spec.replicas");
}

fn two_versions(conversion: &Value) -> Value {
    let version = |name: &str, storage: bool, default: &str| {
        json!({
            "name": name,
            "served": true,
            "storage": storage,
            "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                "spec": {"type": "object", "properties": {
                    "teeth": {"type": "string", "default": default},
                    name: {"type": "string"},
                }},
            }}},
        })
    };
    json!({
        "metadata": {"name": "gears.example.com"},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {"plural": "gears", "kind": "Gear"},
            "versions": [version("v1", true, "one"), version("v2", false, "two")],
            "conversion": conversion,
        },
    })
}

#[tokio::test]
async fn requests_to_a_deprecated_version_are_warned_of_and_counted() {
    let f = fixture().await;
    let mut definition = two_versions(&json!({"strategy": "None"}));
    for version in definition["spec"]["versions"].as_array_mut().unwrap() {
        version["deprecated"] = true.into();
        version["subresources"] = json!({"status": {}});
    }
    definition["spec"]["versions"][1]["deprecationWarning"] = "gears are out of use".into();
    f.define(&definition).await;
    let warnings = async |version: &str, subresource: &str| {
        let info = f.registry.resource(&gears(version).gvr).unwrap();
        let remarks = remarks::collect(async { deprecation::remark(&info, subresource) });
        remarks.await.1
    };
    let series = || deprecation::tests::series(f.registry.catalog());
    assert!(series().is_empty());
    assert_eq!(
        warnings("v1", "").await,
        ["example.com/v1 Gear is deprecated"]
    );
    assert_eq!(warnings("v2", "status").await, ["gears are out of use"]);
    assert_eq!(warnings("v2", "scale").await, [""; 0]);
    assert_eq!(series(), ["gears/v1/", "gears/v2/status"]);

    let target = Fixture::definition("gears.example.com");
    let mut current = f.get(&target);
    let version = current["spec"]["versions"][1].as_object_mut().unwrap();
    version.remove("deprecated");
    version.remove("deprecationWarning");
    f.update(&target, &current).await.unwrap();
    f.extensions.sync().await.unwrap();
    assert_eq!(series(), ["gears/v1/"]);
    assert_eq!(
        warnings("v1", "").await,
        ["example.com/v1 Gear is deprecated; use example.com/v2 Gear"]
    );
    assert_eq!(warnings("v2", "").await, [""; 0]);

    f.registry
        .delete(&f.user, &target, &DeleteOptions::default())
        .await
        .unwrap();
    f.extensions.sync().await.unwrap();
    f.extensions.sync().await.unwrap();
    assert!(f.registry.resource(&gears("v1").gvr).is_err());
    assert!(series().is_empty());
}

#[tokio::test]
async fn versions_without_conversion_differ_in_api_version_and_schema() {
    let f = fixture().await;
    f.define(&two_versions(&json!({"strategy": "None"}))).await;
    let body = json!({
        "apiVersion": "example.com/v2",
        "kind": "Gear",
        "metadata": {"name": "g"},
        "spec": {"v1": "dropped on write", "v2": "kept"},
    });
    let created = f.create(&gears("v2"), &body).await.unwrap();
    assert_eq!(created["apiVersion"], "example.com/v2");
    // What is stored is pruned to the schema of the storage version.
    assert_eq!(created["spec"], json!({"teeth": "two"}));

    let other = f.get(&gears("v1").object("g"));
    assert_eq!(other["apiVersion"], "example.com/v1");
    assert_eq!(other["spec"], json!({"teeth": "two"}));
    assert_eq!(other["metadata"]["uid"], created["metadata"]["uid"]);
    assert_eq!(
        other["metadata"]["resourceVersion"],
        created["metadata"]["resourceVersion"]
    );
    let listed = f
        .registry
        .list(&gears("v2"), &ListOptions::default())
        .unwrap();
    assert_eq!(parse(&listed.items[0])["apiVersion"], "example.com/v2");

    // An update through one version is seen through the other.
    let mut desired = other.clone();
    desired["metadata"]["labels"] = json!({"seen": "yes"});
    let updated = f.update(&gears("v1").object("g"), &desired).await.unwrap();
    assert_eq!(updated["apiVersion"], "example.com/v1");
    let again = f.get(&gears("v2").object("g"));
    assert_eq!(again["metadata"]["labels"], json!({"seen": "yes"}));
    assert_eq!(again["apiVersion"], "example.com/v2");

    let options = ListOptions {
        resource_version: Some("0".to_owned()),
        ..ListOptions::default()
    };
    let mut watch = f.registry.watch(&gears("v2"), &options).await.unwrap();
    let WatchEvent::Added(first) = watch.next().await.unwrap() else {
        panic!("expected the object");
    };
    assert_eq!(parse(&first)["apiVersion"], "example.com/v2");
}

#[tokio::test]
async fn defaults_added_to_a_schema_apply_to_stored_objects_when_read() {
    let f = fixture().await;
    let mut crd = widgets_crd();
    let size = "/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties/size";
    crd.pointer_mut(size)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("default");
    let defined = f.define(&crd).await;
    let body = json!({"apiVersion": "example.com/v1", "kind": "Widget",
        "metadata": {"name": "w"}, "spec": {}});
    let created = f.create(&widgets(), &body).await.unwrap();
    assert_eq!(created["spec"], json!({}));

    let mut changed = defined.clone();
    changed.pointer_mut(size).unwrap()["default"] = 7.into();
    f.update(&Fixture::definition("widgets.example.com"), &changed)
        .await
        .unwrap();
    f.extensions.sync().await.unwrap();
    assert_eq!(f.get(&widgets().object("w"))["spec"], json!({"size": 7}));
}

/// Converts by moving `spec.v1` to `spec.v2` and back.
struct Renaming {
    calls: Mutex<Vec<(usize, String)>>,
}

impl Converter for Renaming {
    fn convert<'a>(&'a self, objects: Vec<Value>, api_version: &'a str) -> ConvertFuture<'a> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push((objects.len(), api_version.to_owned()));
            let (from, to) = match api_version {
                "example.com/v2" => ("v1", "v2"),
                _ => ("v2", "v1"),
            };
            Ok(objects
                .into_iter()
                .map(|mut object| {
                    object["apiVersion"] = api_version.into();
                    if let Some(value) = object["spec"].as_object_mut().and_then(|s| s.remove(from))
                    {
                        object["spec"][to] = value;
                    }
                    object["metadata"]["labels"] = json!({"converted": to});
                    object["metadata"]["generation"] = 99.into();
                    object
                })
                .collect())
        })
    }
}

struct Fixed(Arc<Renaming>);

impl Converters for Fixed {
    fn converter(&self, _definition: &str, _conversion: &Value) -> Arc<dyn Converter> {
        Arc::clone(&self.0) as Arc<dyn Converter>
    }
}

#[tokio::test]
async fn objects_leave_room_for_what_a_conversion_adds() {
    let mut f = fixture().await;
    let renaming = Arc::new(Renaming {
        calls: Mutex::default(),
    });
    f.extensions =
        CustomResources::new(f.registry.clone()).with_converters(Arc::new(Fixed(renaming)));
    let mut definition = two_versions(&json!({"strategy": "Webhook", "webhook": {
        "clientConfig": {"url": "https://example.com/convert"},
        "conversionReviewVersions": ["v1"],
    }}));
    for version in definition["spec"]["versions"].as_array_mut().unwrap() {
        version["schema"]["openAPIV3Schema"]["x-kubernetes-preserve-unknown-fields"] = true.into();
    }
    f.define(&definition).await;
    // The object is a level of its own.
    let deep = |name: &str, levels: usize| {
        let inner = nested(levels - 1, json!(1), |inner| json!({"a": inner}));
        json!({"apiVersion": "example.com/v1", "kind": "Gear",
            "metadata": {"name": name}, "deep": inner})
    };
    let refused = f.create(&gears("v1"), &deep("a", 112)).await.unwrap_err();
    assert_eq!(refused.code, 422);
    assert!(refused.message.contains("at most 111 levels"));
    f.create(&gears("v1"), &deep("b", 111)).await.unwrap();
    let list = f
        .registry
        .list_served(&gears("v2"), &ListOptions::default())
        .await
        .unwrap();
    assert_eq!(list.items.len(), 1);
}

#[tokio::test]
async fn a_converter_translates_between_versions() {
    let mut f = fixture().await;
    let renaming = Arc::new(Renaming {
        calls: Mutex::default(),
    });
    f.extensions = CustomResources::new(f.registry.clone())
        .with_converters(Arc::new(Fixed(Arc::clone(&renaming))));
    f.define(&two_versions(&json!({"strategy": "Webhook", "webhook": {
        "clientConfig": {"url": "https://example.com/convert"},
        "conversionReviewVersions": ["v1"],
    }})))
    .await;

    let body = json!({
        "apiVersion": "example.com/v2",
        "kind": "Gear",
        "metadata": {"name": "g"},
        "spec": {"v2": "value"},
    });
    let created = f.create(&gears("v2"), &body).await.unwrap();
    assert_eq!(created["apiVersion"], "example.com/v2");
    assert_eq!(created["spec"], json!({"teeth": "two", "v2": "value"}));
    // Only labels and annotations are taken from a converted object's metadata.
    assert_eq!(created["metadata"]["generation"], 1);
    assert_eq!(created["metadata"]["labels"], json!({"converted": "v2"}));

    // Reads answer at once; the conversion that leaves the process is a step of its own.
    let stored = f.registry.get(&gears("v2").object("g")).unwrap();
    assert_eq!(parse(&stored)["apiVersion"], "example.com/v1");
    assert_eq!(
        parse(&stored)["spec"],
        json!({"teeth": "two", "v1": "value"})
    );
    let info = f.registry.resource(&gears("v2").gvr).unwrap();
    let served = f
        .registry
        .served_form(&info, vec![stored.clone(), stored.clone()])
        .await
        .unwrap();
    let object = parse(&served[1]);
    assert_eq!(object["apiVersion"], "example.com/v2");
    assert_eq!(object["spec"], json!({"teeth": "two", "v2": "value"}));
    assert_eq!(
        renaming.calls.lock().unwrap().last().unwrap(),
        &(2, "example.com/v2".to_owned())
    );

    // Nothing is converted for a read at the stored version.
    let calls = renaming.calls.lock().unwrap().len();
    let info = f.registry.resource(&gears("v1").gvr).unwrap();
    let same = f.registry.served_form(&info, vec![stored]).await.unwrap();
    assert_eq!(parse(&same[0])["apiVersion"], "example.com/v1");
    assert_eq!(renaming.calls.lock().unwrap().len(), calls);
    let mut watch = f
        .registry
        .watch(
            &gears("v2"),
            &ListOptions {
                resource_version: Some("0".to_owned()),
                ..ListOptions::default()
            },
        )
        .await
        .unwrap();
    let WatchEvent::Added(first) = watch.next().await.unwrap() else {
        panic!("expected the object");
    };
    assert_eq!(parse(&first)["spec"]["v2"], "value");
    assert_eq!(renaming.calls.lock().unwrap().len(), calls + 1);
}

/// Breaks at the definition of gears for as long as it is told to.
struct Breaking(Arc<AtomicBool>);

impl Converters for Breaking {
    fn converter(&self, definition: &str, _conversion: &Value) -> Arc<dyn Converter> {
        let breaks = definition == "gears.example.com" && self.0.load(Ordering::Relaxed);
        assert!(!breaks, "no converter for {definition}");
        Arc::new(NoConverter)
    }
}

#[tokio::test]
async fn a_definition_that_panics_fails_alone_until_it_no_longer_does() {
    let mut f = fixture().await;
    let breaks = Arc::new(AtomicBool::new(true));
    f.extensions = CustomResources::new(f.registry.clone())
        .with_converters(Arc::new(Breaking(Arc::clone(&breaks))));
    let webhook = json!({"strategy": "Webhook", "webhook": {
        "clientConfig": {"url": "https://example.com/convert"},
        "conversionReviewVersions": ["v1"],
    }});
    let scope = ResourceScope::all(definitions());
    // First in the order of the pass, so that the other one comes after the panic.
    f.create(&scope, &two_versions(&webhook)).await.unwrap();
    let mut later = widgets_crd();
    later["metadata"]["name"] = "widgets.example.org".into();
    later["spec"]["group"] = "example.org".into();
    f.create(&scope, &later).await.unwrap();

    let failed = f.extensions.pass().await;
    let [(name, status)] = failed.as_slice() else {
        panic!("one definition fails: {failed:?}");
    };
    assert_eq!(name, "gears.example.com");
    assert!(
        status
            .message
            .contains("no converter for gears.example.com"),
        "{status}"
    );
    let served = GroupVersionResource::new("example.org", "v1", "widgets");
    assert!(f.registry.resource(&served).is_ok());
    assert!(f.registry.resource(&gears("v1").gvr).is_err());
    let published = f.extensions.published();
    assert!(published.group("example.org").is_some());
    assert!(published.group("example.com").is_none());
    assert!(f.extensions.loaded().check().is_ok());

    breaks.store(false, Ordering::Relaxed);
    f.extensions.sync().await.unwrap();
    assert!(f.registry.resource(&gears("v1").gvr).is_ok());

    // A change that breaks it leaves what was served before.
    breaks.store(true, Ordering::Relaxed);
    let target = Fixture::definition("gears.example.com");
    let mut changed = f.get(&target);
    changed["spec"]["names"]["shortNames"] = json!(["gr"]);
    f.update(&target, &changed).await.unwrap();
    assert_eq!(f.extensions.pass().await.len(), 1);
    assert!(f.registry.resource(&gears("v1").gvr).is_ok());
}

#[tokio::test]
async fn fields_of_the_served_version_select_among_converted_objects() {
    let mut f = fixture().await;
    let renaming = Arc::new(Renaming {
        calls: Mutex::default(),
    });
    f.extensions = CustomResources::new(f.registry.clone())
        .with_converters(Arc::new(Fixed(Arc::clone(&renaming))));
    let mut definition = two_versions(&json!({"strategy": "Webhook", "webhook": {
        "clientConfig": {"url": "https://example.com/convert"},
        "conversionReviewVersions": ["v1"],
    }}));
    definition["spec"]["versions"][0]["selectableFields"] = json!([{"jsonPath": ".spec.v1"}]);
    definition["spec"]["versions"][1]["selectableFields"] = json!([{"jsonPath": ".spec.v2"}]);
    f.define(&definition).await;
    for (name, value) in [("a", "x"), ("b", "y"), ("c", "x")] {
        let body = json!({
            "apiVersion": "example.com/v2",
            "kind": "Gear",
            "metadata": {"name": name},
            "spec": {"v2": value},
        });
        f.create(&gears("v2"), &body).await.unwrap();
    }

    // Stored objects hold `spec.v1`; the selector names a field of the version asked for.
    let options = ListOptions {
        field_selector: Some("spec.v2=x".to_owned()),
        ..ListOptions::default()
    };
    let list = f
        .registry
        .list_served(&gears("v2"), &options)
        .await
        .unwrap();
    let names: Vec<_> = list
        .items
        .iter()
        .map(|item| parse(item)["metadata"]["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["a", "c"]);

    let watching = ListOptions {
        resource_version: Some("0".to_owned()),
        ..options
    };
    let mut watch = f.registry.watch(&gears("v2"), &watching).await.unwrap();
    for expected in ["a", "c"] {
        let WatchEvent::Added(object) = watch.next().await.unwrap() else {
            panic!("expected an object");
        };
        assert_eq!(parse(&object)["metadata"]["name"], expected);
        assert_eq!(parse(&object)["spec"]["v2"], "x");
    }
    let body = json!({
        "apiVersion": "example.com/v2",
        "kind": "Gear",
        "metadata": {"name": "d"},
        "spec": {"v2": "y"},
    });
    f.create(&gears("v2"), &body).await.unwrap();
    let body = json!({
        "apiVersion": "example.com/v2",
        "kind": "Gear",
        "metadata": {"name": "e"},
        "spec": {"v2": "x"},
    });
    f.create(&gears("v2"), &body).await.unwrap();
    let WatchEvent::Added(object) = watch.next().await.unwrap() else {
        panic!("expected the matching object");
    };
    assert_eq!(parse(&object)["metadata"]["name"], "e");
}

#[tokio::test]
async fn a_collection_delete_selects_on_the_served_version() {
    let mut f = fixture().await;
    let renaming = Arc::new(Renaming {
        calls: Mutex::default(),
    });
    f.extensions = CustomResources::new(f.registry.clone())
        .with_converters(Arc::new(Fixed(Arc::clone(&renaming))));
    let mut definition = two_versions(&json!({"strategy": "Webhook", "webhook": {
        "clientConfig": {"url": "https://example.com/convert"},
        "conversionReviewVersions": ["v1"],
    }}));
    definition["spec"]["versions"][0]["selectableFields"] = json!([{"jsonPath": ".spec.v1"}]);
    definition["spec"]["versions"][1]["selectableFields"] = json!([{"jsonPath": ".spec.v2"}]);
    f.define(&definition).await;
    for (name, value) in [("a", "x"), ("b", "y"), ("c", "x")] {
        let body = json!({
            "apiVersion": "example.com/v2",
            "kind": "Gear",
            "metadata": {"name": name},
            "spec": {"v2": value},
        });
        f.create(&gears("v2"), &body).await.unwrap();
    }

    let selection = ListOptions {
        field_selector: Some("spec.v2=x".to_owned()),
        ..ListOptions::default()
    };
    let deleted = f
        .registry
        .delete_collection(&f.user, &gears("v2"), &selection, &DeleteOptions::default())
        .await
        .unwrap();
    assert_eq!(deleted.len(), 2);
    let left = f
        .registry
        .list(&gears("v2"), &ListOptions::default())
        .unwrap();
    let names: Vec<_> = left
        .items
        .iter()
        .map(|item| parse(item)["metadata"]["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["b"]);
}

#[tokio::test]
async fn webhook_conversion_fails_closed_without_a_way_to_call_it() {
    let f = fixture().await;
    f.define(&two_versions(&json!({"strategy": "Webhook", "webhook": {
        "clientConfig": {"url": "https://example.com/convert"},
        "conversionReviewVersions": ["v1"],
    }})))
    .await;
    let body = json!({"apiVersion": "example.com/v2", "kind": "Gear",
        "metadata": {"name": "g"}, "spec": {}});
    assert_eq!(f.create(&gears("v2"), &body).await.unwrap_err().code, 500);
    let body = json!({"apiVersion": "example.com/v1", "kind": "Gear",
        "metadata": {"name": "g"}, "spec": {}});
    f.create(&gears("v1"), &body).await.unwrap();
}

fn ruled_crd() -> Value {
    let mut crd = widgets_crd();
    let schema = &mut crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"];
    schema["properties"]["spec"]["x-kubernetes-validations"] = json!([
        {"rule": "!has(self.color) || self.size < 10", "message": "colored widgets are small"},
        {"rule": "self.size >= oldSelf.size", "reason": "FieldValueForbidden",
            "fieldPath": ".size",
            "messageExpression": "'size may not shrink below %d'.format([oldSelf.size])"},
    ]);
    schema["properties"]["spec"]["properties"]["parts"] = json!({
        "type": "array",
        "x-kubernetes-list-type": "map",
        "x-kubernetes-list-map-keys": ["name"],
        "items": {
            "type": "object",
            "required": ["name"],
            "properties": {"name": {"type": "string"}, "count": {"type": "integer"}},
            "x-kubernetes-validations": [{"rule": "self.count == oldSelf.count"}],
        },
    });
    crd
}

#[tokio::test]
async fn validation_rules_are_checked_and_evaluated() {
    let f = fixture().await;
    let mut broken = ruled_crd();
    broken["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["x-kubernetes-validations"]
        [0]["rule"] = "self.missing > 1".into();
    let refused = f
        .create(&ResourceScope::all(definitions()), &broken)
        .await
        .unwrap_err();
    assert_eq!(refused.code, 422);
    assert!(
        refused.message.contains(
            "spec.validation.openAPIV3Schema.properties[spec].x-kubernetes-validations[0].rule"
        ) && refused.message.contains("compilation failed"),
        "{}",
        refused.message
    );

    f.define(&ruled_crd()).await;
    let widget = |size: i64, color: Option<&str>, parts: Value| {
        let mut object = json!({
            "apiVersion": "example.com/v1",
            "kind": "Widget",
            "metadata": {"name": "w"},
            "spec": {"size": size, "parts": parts},
        });
        if let Some(color) = color {
            object["spec"]["color"] = color.into();
        }
        object
    };
    let refused = f
        .create(&widgets(), &widget(12, Some("red"), json!([])))
        .await
        .unwrap_err();
    assert_eq!(
        refused.message,
        "Widget.example.com \"w\" is invalid: spec: Invalid value: colored widgets are small"
    );

    let parts = json!([{"name": "a", "count": 1}, {"name": "b", "count": 2}]);
    let created = f
        .create(&widgets(), &widget(5, Some("red"), parts))
        .await
        .unwrap();
    let target = widgets().object("w");

    let mut smaller = created.clone();
    smaller["spec"]["size"] = 4.into();
    let refused = f.update(&target, &smaller).await.unwrap_err();
    assert_eq!(
        refused.message,
        "Widget.example.com \"w\" is invalid: spec.size: Forbidden: size may not shrink below 5"
    );

    // Entries of a list map are compared with the entry of the same key.
    let mut reordered = created.clone();
    reordered["spec"]["parts"] = json!([
        {"name": "b", "count": 2},
        {"name": "c", "count": 9},
        {"name": "a", "count": 1},
    ]);
    let updated = f.update(&target, &reordered).await.unwrap();
    let mut changed = updated.clone();
    changed["spec"]["parts"][2]["count"] = 3.into();
    let refused = f.update(&target, &changed).await.unwrap_err();
    assert_eq!(
        refused.message,
        "Widget.example.com \"w\" is invalid: spec.parts[2]: Invalid value: failed rule: \
         self.count == oldSelf.count"
    );
}

/// A definition with one more property of `spec`.
fn with_property(property: Value) -> Value {
    let mut crd = widgets_crd();
    crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["extra"] =
        property;
    crd
}

#[tokio::test]
async fn rules_select_escaped_names_and_the_name_of_every_resource() {
    let f = fixture().await;
    let mut crd = with_property(json!({
        "type": "object",
        "properties": {
            "a-b": {"type": "integer"},
            "namespace": {"type": "string"},
            "1up": {"type": "integer", "x-kubernetes-validations": [{"rule": "self > 0"}]},
            "day": {"type": "string", "format": "date"},
        },
        "x-kubernetes-preserve-unknown-fields": true,
        "x-kubernetes-validations": [
            {"rule": "!has(self.a__dash__b) || self.a__dash__b < 5", "message": "a-b"},
            {"rule": "!has(self.__namespace__) || self.__namespace__ != 'x'", "message": "ns"},
            {"rule": "!has(self.namespace) || self.namespace != 'z'", "message": "plain ns"},
            {"rule": "!has(self.day) || self.day.getFullYear() > 2000", "message": "day"},
        ],
    }));
    crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["x-kubernetes-validations"] =
        json!([{"rule": "self.metadata.name.startsWith('w')", "message": "name"}]);
    f.define(&crd).await;
    let create = async |name: &str, extra: Value| {
        let object = json!({"metadata": {"name": name}, "spec": {"extra": extra}});
        f.create(&widgets(), &object)
            .await
            .map_err(|refused| refused.message)
    };
    let valid = json!({"a-b": 4, "namespace": "y", "1up": 1, "day": "2024-02-29"});
    create("w", valid).await.unwrap();
    for (name, extra, problem) in [
        ("v", json!({}), "<nil>: Invalid value: name"),
        ("w1", json!({"a-b": 5}), "spec.extra: Invalid value: a-b"),
        (
            "w2",
            json!({"a-b": 5, "a__dash__b": 1}),
            "spec.extra: Invalid value: a-b",
        ),
        (
            "w3",
            json!({"namespace": "x"}),
            "spec.extra: Invalid value: ns",
        ),
        (
            "w6",
            json!({"namespace": "z"}),
            "spec.extra: Invalid value: plain ns",
        ),
        (
            "w4",
            json!({"day": "1999-12-31"}),
            "spec.extra: Invalid value: day",
        ),
        ("w5", json!({"1up": 0}), "spec.extra.1up: Invalid value: 0"),
    ] {
        let refused = create(name, extra).await.unwrap_err();
        assert!(refused.contains(problem), "{refused}");
    }
}

#[tokio::test]
async fn rules_cannot_use_what_the_schema_leaves_open() {
    let f = fixture().await;
    let open = |rule: &str| {
        with_property(json!({
            "type": "object",
            "properties": {"any": {"x-kubernetes-preserve-unknown-fields": true}},
            "x-kubernetes-preserve-unknown-fields": true,
            "x-kubernetes-validations": [{"rule": rule}],
        }))
    };
    for rule in ["self.unknown == 1", "has(self.any)"] {
        let refused = f
            .create(&ResourceScope::all(definitions()), &open(rule))
            .await
            .unwrap_err();
        assert!(
            refused.message.contains("undefined field"),
            "{}",
            refused.message
        );
    }
    f.define(&open("self == self")).await;
}

/// The cases of upstream's `TestDefaultValidationWithOptionalOldSelf` (v1.38) and what
/// its `ValidateDefaults` checks besides.
#[tokio::test]
async fn defaults_satisfy_rules_and_make_valid_metadata() {
    let f = fixture().await;
    let ruled = |rule: &str| {
        json!({"type": "string", "default": "default", "x-kubernetes-validations": [
            {"rule": rule, "optionalOldSelf": true, "message": "foobarErrorMessage"}]})
    };
    let embedded = |metadata: Value| {
        json!({
            "type": "object",
            "x-kubernetes-embedded-resource": true,
            "x-kubernetes-preserve-unknown-fields": true,
            "properties": {"metadata": metadata},
        })
    };
    let named = |name: &str| {
        embedded(json!({"type": "object", "properties": {
            "name": {"type": "string", "default": name}}}))
    };
    let path = "properties[extra]";
    for (property, at, problem) in [
        (ruled("oldSelf.hasValue()"), "", "foobarErrorMessage"),
        (
            named("no/name"),
            ".properties[metadata].properties[name]",
            "must result in valid metadata: metadata.name: Invalid value",
        ),
        (
            embedded(
                json!({"type": "object", "default": {"labels": {"a": "b c"}},
                "x-kubernetes-preserve-unknown-fields": true}),
            ),
            ".properties[metadata]",
            "must result in valid metadata: metadata.labels",
        ),
    ] {
        let refused = f
            .create(&ResourceScope::all(definitions()), &with_property(property))
            .await
            .unwrap_err();
        let at = format!("{path}{at}.default: Invalid value");
        assert!(
            refused.message.contains(&at) && refused.message.contains(problem),
            "{}",
            refused.message
        );
    }
    let mut crd = with_property(ruled("oldSelf.orValue(self) == self"));
    let properties = &mut crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]
        ["properties"];
    properties["pod"] = named("name");
    f.define(&crd).await;
}

fn large_part(depth: usize, i: usize, description: &str) -> Value {
    if depth > 0 {
        let properties: serde_json::Map<String, Value> = (0..6)
            .map(|i| (format!("field{i}"), large_part(depth - 1, i, description)))
            .collect();
        return json!({"type": "object", "description": description, "properties": properties});
    }
    match i % 3 {
        0 => json!({"type": "string", "description": description, "maxLength": 253}),
        1 => json!({"type": "integer", "description": description, "minimum": 0, "default": 1}),
        _ => json!({"type": "array", "description": description,
            "items": {"type": "string", "enum": ["Always", "Never", "IfNotPresent"]}}),
    }
}

/// A schema the size of the large definitions in the wild: a few hundred kilobytes,
/// most of it descriptions.
fn large_schema() -> Value {
    let description = "The desired behaviour of this part, as the controller reconciles it. \
                       Changing it rolls the workload. "
        .repeat(2);
    json!({"type": "object", "properties": {
        "spec": large_part(4, 0, &description),
        "status": {"type": "object", "x-kubernetes-preserve-unknown-fields": true},
    }})
}

fn resident_bytes() -> usize {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: usize = statm.split(' ').nth(1).unwrap().parse().unwrap();
    pages * 4096
}

#[tokio::test]
async fn large_definitions_cost_a_small_multiple_of_their_size() {
    const COUNT: usize = 12;
    let f = fixture().await;
    let schema = large_schema();
    let size = schema.to_string().len();
    assert!(size > 300_000, "{size}");
    let before = resident_bytes();
    for i in 0..COUNT {
        let mut crd = widgets_crd();
        crd["metadata"]["name"] = format!("big{i}s.example.com").into();
        crd["spec"]["names"] = json!({"plural": format!("big{i}s"), "kind": format!("Big{i}")});
        crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"] = schema.clone();
        f.create(&ResourceScope::all(definitions()), &crd)
            .await
            .unwrap();
    }
    f.extensions.sync().await.unwrap();
    f.extensions.sync().await.unwrap();
    let each = resident_bytes().saturating_sub(before) / COUNT;
    println!(
        "definition of {size} bytes: {each} resident bytes each while served, {}% of its size",
        each * 100 / size
    );
    let info = f
        .registry
        .resource(&GroupVersionResource::new("example.com", "v1", "big7s"))
        .unwrap();
    assert!(info.is_custom());
    // Stored once and held once as a schema table; the rest is what a pass over all
    // definitions leaves behind in the allocator, which varies from run to run.
    assert!(each < size * 10, "{each} bytes for {size}");
}

async fn document(response: http::Response<crate::serve::Body>) -> (Value, String) {
    assert_eq!(response.status(), 200);
    let etag = response.headers()[http::header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    let body = crate::serve::read_body(response.into_body(), 64 << 20)
        .await
        .unwrap();
    (parse(&body), etag)
}

#[tokio::test]
async fn served_definitions_are_published_in_discovery_and_openapi() {
    use crate::discovery::Discovery;
    use crate::openapi::OpenApi;

    let f = fixture().await;
    let custom = Arc::new(CustomResources::new(f.registry.clone()));
    let discovery = Discovery::builtin("10.0.0.1:6443").with_custom(Arc::clone(&custom));
    let openapi = OpenApi::new().with_custom(Arc::clone(&custom));
    let plain = http::HeaderMap::new();
    let get = |path: &str| discovery.respond(path, &plain, None);

    assert!(get("/apis/example.com").is_none());
    let (before, etag_before) = document(get("/apis").unwrap()).await;

    let mut crd = widgets_crd();
    crd["spec"]["names"]["categories"] = json!(["all"]);
    crd["spec"]["versions"][0]["subresources"]["scale"] = json!({
        "specReplicasPath": ".spec.size",
        "statusReplicasPath": ".status.size",
    });
    f.create(&ResourceScope::all(definitions()), &crd)
        .await
        .unwrap();
    custom.sync().await.unwrap();
    custom.sync().await.unwrap();

    let (groups, etag) = document(get("/apis").unwrap()).await;
    assert_ne!(etag, etag_before);
    let names = |list: &Value| -> Vec<String> {
        list["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let mut expected = names(&before);
    expected.push("example.com".to_owned());
    assert_eq!(names(&groups), expected);

    let (group, _) = document(get("/apis/example.com").unwrap()).await;
    assert_eq!(
        group,
        json!({
            "kind": "APIGroup",
            "apiVersion": "v1",
            "name": "example.com",
            "versions": [{"groupVersion": "example.com/v1", "version": "v1"}],
            "preferredVersion": {"groupVersion": "example.com/v1", "version": "v1"},
        })
    );

    let (resources, _) = document(get("/apis/example.com/v1").unwrap()).await;
    assert_eq!(resources["kind"], "APIResourceList");
    assert_eq!(resources["groupVersion"], "example.com/v1");
    let verbs = json!([
        "delete",
        "deletecollection",
        "get",
        "list",
        "patch",
        "create",
        "update",
        "watch"
    ]);
    let listed = resources["resources"].as_array().unwrap();
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0]["name"], "widgets");
    assert_eq!(listed[0]["singularName"], "widget");
    assert_eq!(listed[0]["namespaced"], true);
    assert_eq!(listed[0]["kind"], "Widget");
    assert_eq!(listed[0]["verbs"], verbs);
    assert_eq!(listed[0]["shortNames"], json!(["wd"]));
    assert_eq!(listed[0]["categories"], json!(["all"]));
    assert_eq!(listed[0]["storageVersionHash"].as_str().unwrap().len(), 12);
    assert_eq!(listed[1]["name"], "widgets/status");
    assert_eq!(listed[1]["verbs"], json!(["get", "patch", "update"]));
    assert_eq!(listed[2]["name"], "widgets/scale");
    assert_eq!(listed[2]["kind"], "Scale");
    assert_eq!(listed[2]["group"], "autoscaling");
    assert_eq!(listed[2]["version"], "v1");

    let mut aggregated = http::HeaderMap::new();
    aggregated.insert(
        http::header::ACCEPT,
        "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"
            .parse()
            .unwrap(),
    );
    let (list, _) = document(discovery.respond("/apis", &aggregated, None).unwrap()).await;
    let ours = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["metadata"]["name"] == "example.com")
        .unwrap();
    let resource = &ours["versions"][0]["resources"][0];
    assert_eq!(ours["versions"][0]["version"], "v1");
    assert_eq!(resource["resource"], "widgets");
    assert_eq!(resource["scope"], "Namespaced");
    assert_eq!(
        resource["responseKind"],
        json!({"group": "example.com", "version": "v1", "kind": "Widget"})
    );
    let subresources: Vec<&str> = resource["subresources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["subresource"].as_str().unwrap())
        .collect();
    assert_eq!(subresources, ["status", "scale"]);

    let open = async |path: &str| {
        let answer = openapi.respond(path, None, &plain, None).await;
        answer.unwrap().unwrap()
    };
    let (root, _) = document(open("/openapi/v3").await).await;
    let entry = root["paths"]["apis/example.com/v1"]["serverRelativeURL"]
        .as_str()
        .unwrap();
    assert!(entry.starts_with("/openapi/v3/apis/example.com/v1?hash="));
    assert!(root["paths"]["apis/apps/v1"].is_object());

    let (v3, v3_etag) = document(open("/openapi/v3/apis/example.com/v1").await).await;
    let model = &v3["components"]["schemas"]["com.example.v1.Widget"];
    assert_eq!(
        model["x-kubernetes-group-version-kind"],
        json!([{"group": "example.com", "kind": "Widget", "version": "v1"}])
    );
    assert_eq!(
        model["properties"]["spec"]["properties"]["size"]["default"],
        3
    );
    assert!(v3["components"]["schemas"]["com.example.v1.WidgetList"].is_object());
    let item = "/apis/example.com/v1/namespaces/{namespace}/widgets/{name}";
    for path in [
        "/apis/example.com/v1/widgets",
        "/apis/example.com/v1/namespaces/{namespace}/widgets",
        item,
        &format!("{item}/status"),
        &format!("{item}/scale"),
    ] {
        assert!(v3["paths"][path].is_object(), "{path}");
    }
    assert_eq!(
        v3["paths"][item]["get"]["x-kubernetes-action"],
        json!("get")
    );
    // Every reference resolves inside the document.
    let text = v3.to_string();
    for reference in text.split("\"#/components/schemas/").skip(1) {
        let name = reference.split('"').next().unwrap();
        assert!(v3["components"]["schemas"][name].is_object(), "{name}");
    }

    let (v2, _) = document(open("/openapi/v2").await).await;
    assert_eq!(v2["swagger"], "2.0");
    assert!(v2["definitions"]["com.example.v1.Widget"].is_object());
    assert!(v2["definitions"]["io.k8s.api.core.v1.Pod"].is_object());
    assert!(v2["paths"][item].is_object());
    assert!(v2["paths"]["/api/v1/pods"].is_object());
    let mut protobuf = http::HeaderMap::new();
    let form = "application/com.github.proto-openapi.spec.v2@v1.0+protobuf";
    protobuf.insert(http::header::ACCEPT, form.parse().unwrap());
    let answer = openapi.respond("/openapi/v2", None, &protobuf, None).await;
    let body = answer.unwrap().unwrap().into_body();
    let body = crate::serve::read_body(body, 64 << 20).await.unwrap();
    let names = |name: &[u8]| body.windows(name.len()).any(|part| part == name);
    assert!(names(b"com.example.v1.Widget") && names(item.as_bytes()));

    // An unchanged document is not sent again; a changed definition changes its tag.
    let mut known = http::HeaderMap::new();
    known.insert(http::header::IF_NONE_MATCH, v3_etag.parse().unwrap());
    let unchanged = openapi
        .respond("/openapi/v3/apis/example.com/v1", None, &known, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.status(), 304);

    let target = Fixture::definition("widgets.example.com");
    let mut stored = f.get(&target);
    stored["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["weight"] = json!({"type": "number"});
    f.update(&target, &stored).await.unwrap();
    custom.sync().await.unwrap();
    let (changed, changed_etag) = document(open("/openapi/v3/apis/example.com/v1").await).await;
    assert_ne!(changed_etag, v3_etag);
    assert!(
        changed["components"]["schemas"]["com.example.v1.Widget"]["properties"]["spec"]
            ["properties"]["weight"]
            .is_object()
    );

    // A definition that is gone is no longer published.
    f.registry
        .delete(&f.user, &target, &DeleteOptions::default())
        .await
        .unwrap();
    custom.sync().await.unwrap();
    custom.sync().await.unwrap();
    assert!(get("/apis/example.com").is_none());
    assert!(
        openapi
            .respond("/openapi/v3/apis/example.com/v1", None, &plain, None)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn a_rule_too_expensive_for_its_schema_is_refused() {
    let f = fixture().await;
    let pairwise = |names: Value| {
        let mut crd = widgets_crd();
        let spec =
            &mut crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"];
        spec["properties"]["names"] = names;
        spec["x-kubernetes-validations"] =
            json!([{"rule": "self.names.all(a, self.names.exists(b, a == b))"}]);
        crd
    };
    let unbounded = pairwise(json!({"type": "array", "items": {"type": "string"}}));
    let refused = f
        .create(&ResourceScope::all(definitions()), &unbounded)
        .await
        .unwrap_err();
    assert_eq!(refused.code, 422);
    let rule = "spec.validation.openAPIV3Schema.properties[spec].x-kubernetes-validations[0].rule";
    for expected in [
        format!(
            "{rule}: Forbidden: estimated rule cost exceeds budget by factor of more than 100x"
        ),
        format!("{rule}: Forbidden: contributed to estimated rule cost total exceeding cost limit"),
        "spec.validation.openAPIV3Schema: Forbidden: x-kubernetes-validations estimated rule \
         cost total for entire OpenAPIv3 schema exceeds budget by factor of more than 100x"
            .to_owned(),
    ] {
        assert!(refused.message.contains(&expected), "{}", refused.message);
    }

    f.define(&pairwise(json!({
        "type": "array",
        "maxItems": 10,
        "items": {"type": "string", "maxLength": 20},
    })))
    .await;
}

/// A definition of its own name around one schema.
fn rules_crd(index: usize, schema: &Value) -> Value {
    json!({
        "metadata": {"name": format!("rules{index}.example.com")},
        "spec": {
            "group": "example.com",
            "scope": "Namespaced",
            "names": {"plural": format!("rules{index}"), "kind": format!("Rules{index}")},
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {"openAPIV3Schema": schema},
            }],
        },
    })
}

/// Every schema with validation rules that upstream's end-to-end tests define
/// (`test/e2e/apimachinery/crd_validation_rules.go` and
/// `crd_validation_ratcheting.go`, v1.38): the ones they expect to be accepted fit the
/// cost limits, the others are refused.
#[tokio::test]
async fn the_rule_schemas_of_the_end_to_end_tests_are_judged_as_upstream_does() {
    let f = fixture().await;
    let schemas: Value =
        serde_json::from_str(include_str!("testdata/e2e_rule_schemas.json")).unwrap();
    let scope = ResourceScope::all(definitions());
    let accepted = schemas["accepted"].as_array().unwrap();
    for (index, schema) in accepted.iter().enumerate() {
        if let Err(refused) = f.create(&scope, &rules_crd(index, schema)).await {
            panic!("schema {index} is refused: {}", refused.message);
        }
    }
    // A field the schema does not have, a syntax error, and a rule too expensive.
    let mut messages = Vec::new();
    for (index, schema) in schemas["refused"].as_array().unwrap().iter().enumerate() {
        let status = f
            .create(&scope, &rules_crd(accepted.len() + index, schema))
            .await
            .unwrap_err();
        assert_eq!(status.code, 422, "{}", status.message);
        messages.push(status.message);
    }
    assert!(messages[2].contains("exceeds budget"), "{}", messages[2]);
}

fn merge(target: &mut Value, patch: &Value) {
    let Some(patch) = patch.as_object() else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = json!({});
    }
    let target = target.as_object_mut().unwrap();
    for (key, value) in patch {
        if value.is_null() {
            target.remove(key);
        } else {
            merge(target.entry(key.clone()).or_insert(Value::Null), value);
        }
    }
}

/// `TestRatchetingFunctionality` of upstream's
/// `apiextensions-apiserver/test/integration/ratcheting_test.go` (v1.38): the schema of
/// stored objects gets stricter, and what an update leaves alone is not held against it.
async fn run_ratcheting(status: bool) {
    let cases: Value = serde_json::from_str(include_str!("testdata/ratcheting.json")).unwrap();
    for case in cases.as_array().unwrap() {
        if status && case["skipStatus"] == true {
            continue;
        }
        let f = fixture().await;
        let mut crd = widgets_crd();
        if !status {
            crd["spec"]["versions"][0]["subresources"] = json!({});
        }
        let target = widgets().object("w");
        let target_status = target.clone().subresource("status");
        let mut schema = Value::Null;
        let mut defined = false;
        let mut created = false;
        for (index, step) in case["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{} step {index}, status {status}", case["name"]);
            let changed = if let Some(new) = step.get("schema") {
                schema = new.clone();
                true
            } else if let Some(patch) = step.get("merge") {
                merge(&mut schema, patch);
                true
            } else {
                false
            };
            if changed {
                let whole = if status {
                    json!({"type": "object", "properties": {"status": schema}})
                } else {
                    schema.clone()
                };
                let name = Fixture::definition("widgets.example.com");
                if defined {
                    crd = f.get(&name);
                }
                crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"] = whole;
                if defined {
                    if let Err(refused) = f.update(&name, &crd).await {
                        panic!("{at}: {}", refused.message);
                    }
                    f.extensions.sync().await.unwrap();
                } else {
                    f.define(&crd).await;
                    defined = true;
                }
                continue;
            }
            let (content, accepted) = match step.get("accepted") {
                Some(content) => (content, true),
                None => (&step["refused"], false),
            };
            let mut object = if status {
                json!({"status": content})
            } else {
                content.clone()
            };
            object["metadata"] = json!({"name": "w"});
            let result = if status {
                if !created {
                    f.create(&widgets(), &json!({"metadata": {"name": "w"}}))
                        .await
                        .unwrap();
                }
                f.update(&target_status, &object).await
            } else if created {
                f.update(&target, &object).await
            } else {
                f.create(&widgets(), &object).await
            };
            created = true;
            match result {
                Ok(_) => assert!(accepted, "{at} is accepted"),
                Err(refused) => {
                    assert_eq!(refused.code, 422, "{at}: {}", refused.message);
                    assert!(!accepted, "{at}: {}", refused.message);
                }
            }
        }
    }
}

#[tokio::test]
async fn unchanged_values_outlive_a_stricter_schema() {
    run_ratcheting(false).await;
}

#[tokio::test]
async fn unchanged_values_of_a_status_outlive_a_stricter_schema() {
    run_ratcheting(true).await;
}

#[tokio::test]
async fn a_list_that_repeats_an_element_may_go_on_doing_so() {
    let f = fixture().await;
    let mut crd = widgets_crd();
    let list = json!({"type": "array", "items": {"type": "integer"}});
    crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["list"] =
        list;
    f.define(&crd).await;
    let object = |name: &str, list: Value, size: i64| json!({"metadata": {"name": name}, "spec": {"list": list, "size": size}});
    for (name, list) in [("repeats", json!([1, 1])), ("unique", json!([1, 2]))] {
        f.create(&widgets(), &object(name, list, 1)).await.unwrap();
    }
    let name = Fixture::definition("widgets.example.com");
    let mut crd = f.get(&name);
    crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["list"]
        ["x-kubernetes-list-type"] = "set".into();
    f.update(&name, &crd).await.unwrap();
    f.extensions.sync().await.unwrap();

    f.update(
        &widgets().object("repeats"),
        &object("repeats", json!([1, 1]), 2),
    )
    .await
    .unwrap();
    let refused = f
        .update(
            &widgets().object("unique"),
            &object("unique", json!([1, 1]), 2),
        )
        .await
        .unwrap_err();
    assert!(
        refused.message.contains("spec.list[1]: Duplicate value: 1"),
        "{}",
        refused.message
    );
}

/// A whole float is an integer of a custom resource, as it is upstream; what judges and
/// shows the object reads the integer that is stored.
#[tokio::test]
async fn a_whole_float_is_the_integer_that_is_stored() {
    let f = fixture().await;
    let mut crd = gears_crd();
    let spec = &mut crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"];
    spec["properties"]["spokes"] = json!({"type": "integer", "default": 8.0});
    spec["x-kubernetes-validations"] = json!([
        {"rule": "self.replicas % 2 == 0 && self.spokes % 2 == 0"},
    ]);
    f.define(&crd).await;

    let body = gear("g", 0, "many")
        .to_string()
        .replace(r#""replicas":0"#, r#""replicas":4.0"#);
    let scope = gears("v1");
    let options = WriteOptions::default();
    let written = f
        .registry
        .create(&f.user, &scope, body.as_bytes(), &options)
        .await
        .unwrap();
    let object = parse(&written.object);
    assert_eq!(
        object["spec"],
        json!({"replicas": 4, "teeth": "many", "spokes": 8})
    );
    let target = scope.object("g");
    assert_eq!(f.get(&target)["spec"], object["spec"]);
    let scale = f.get(&target.clone().subresource("scale"));
    assert_eq!(scale["spec"], json!({"replicas": 4}));

    for replicas in ["3.0", "4.5", "4.00000001", "-4.0", "1e300"] {
        let body = body.replace("4.0", replicas).replace(r#""g""#, r#""h""#);
        let refused = f
            .registry
            .create(&f.user, &scope, body.as_bytes(), &options)
            .await
            .unwrap_err();
        assert_eq!(refused.code, 422, "{replicas}: {}", refused.message);
    }
}
