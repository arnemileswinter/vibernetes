//! Whether an OpenAPI v3 schema is structural: every node of the value tree has a type
//! and the logical junctors only constrain values.

use regex_lite::Regex;
use v8s_api::status::field::{Error, ErrorList, Path};

use super::types::{Items, Props, PropsOrBool};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Root,
    Item,
    Field,
}

/// The reason a schema cannot be read as a structural schema at all.
pub fn unsupported(schema: &Props) -> Option<&'static str> {
    let mut reason = None;
    schema.any(&mut |s| {
        reason = unsupported_here(s);
        reason.is_some()
    });
    reason
}

fn unsupported_here(s: &Props) -> Option<&'static str> {
    if !s.id.is_empty() {
        Some("OpenAPIV3Schema 'id' is not supported")
    } else if !s.schema.is_empty() {
        Some("OpenAPIV3Schema 'schema' is not supported")
    } else if s.reference.as_ref().is_some_and(|r| !r.is_empty()) {
        Some("OpenAPIV3Schema '$ref' is not supported")
    } else if !s.pattern_properties.is_empty() {
        Some("OpenAPIV3Schema 'patternProperties' is not supported")
    } else if !s.dependencies.is_empty() {
        Some("OpenAPIV3Schema 'dependencies' is not supported")
    } else if s.additional_items.is_some() {
        Some("OpenAPIV3Schema 'additionalItems' is not supported")
    } else if !s.definitions.is_empty() {
        Some("OpenAPIV3Schema 'definitions' is not supported")
    } else if matches!(&s.items, Some(Items::Array(a)) if !a.is_empty()) {
        Some("OpenAPIV3Schema 'items' must be a schema, but is an array")
    } else if s.x_preserve_unknown_fields == Some(false) {
        Some("internal error: 'x-kubernetes-preserve-unknown-fields' must be true or undefined")
    } else {
        None
    }
}

/// The violations of the structural-schema rules, ordered by their text.
pub fn validate(path: &Path, schema: &Props) -> ErrorList {
    let mut errors = Vec::new();
    invariants(schema, Level::Root, path, &mut errors);
    completeness(schema, path, &mut errors);
    errors.sort_by_cached_key(ToString::to_string);
    ErrorList(errors)
}

fn preserves(s: &Props) -> bool {
    s.x_preserve_unknown_fields == Some(true)
}

fn only_type(s: &Props, kind: &str) -> bool {
    *s == Props {
        kind: kind.to_owned(),
        ..Props::default()
    }
}

fn is_int_or_string_any_of(any_of: &[Props]) -> bool {
    matches!(any_of, [a, b] if only_type(a, "integer") && only_type(b, "string"))
}

fn invariants(s: &Props, level: Level, path: &Path, errors: &mut Vec<Error>) {
    if s.kind == "array" && s.items.is_none() {
        errors.push(Error::required(&path.child("items"), "must be specified"));
    }
    if let Some(items) = s.item() {
        invariants(items, Level::Item, &path.child("items"), errors);
    }
    for (name, property) in &s.properties {
        let path = path.child("properties").key(name);
        invariants(property, Level::Field, &path, errors);
    }
    if let Some(additional) = &s.additional_properties {
        let path = path.child("additionalProperties");
        if level == Level::Root {
            errors.push(Error::forbidden(&path, "must not be used at the root"));
        }
        if let PropsOrBool::Schema(schema) = additional {
            invariants(schema, Level::Field, &path, errors);
        }
    }

    if s.x_int_or_string && preserves(s) {
        errors.push(Error::invalid(
            &path.child("x-kubernetes-preserve-unknown-fields"),
            true,
            "must be false if x-kubernetes-int-or-string is true",
        ));
    }
    if s.x_int_or_string && s.x_embedded_resource {
        errors.push(Error::invalid(
            &path.child("x-kubernetes-embedded-resource"),
            true,
            "must be false if x-kubernetes-int-or-string is true",
        ));
    }

    let skip_any_of = is_int_or_string_any_of(&s.any_of);
    let skip_first_all_of = s
        .all_of
        .first()
        .is_some_and(|first| is_int_or_string_any_of(&first.any_of));
    value_validation(s, skip_any_of, skip_first_all_of, level, path, errors);

    let check_metadata = level == Level::Root || s.x_embedded_resource;
    let type_path = path.child("type");
    if s.x_embedded_resource && s.kind != "object" {
        let detail = "must be object if x-kubernetes-embedded-resource is true";
        if s.kind.is_empty() {
            errors.push(Error::required(&type_path, detail));
        } else {
            errors.push(Error::invalid(&type_path, s.kind.as_str(), detail));
        }
    } else if s.kind.is_empty() && !s.x_int_or_string && !preserves(s) {
        errors.push(Error::required(
            &type_path,
            match level {
                Level::Root => "must not be empty at the root",
                Level::Item => "must not be empty for specified array items",
                Level::Field => "must not be empty for specified object fields",
            },
        ));
    }
    if s.x_embedded_resource && s.additional_properties.is_some() {
        errors.push(Error::forbidden(
            &path.child("additionalProperties"),
            "must not be used if x-kubernetes-embedded-resource is set",
        ));
    }
    if level == Level::Root && !s.kind.is_empty() && s.kind != "object" {
        errors.push(Error::invalid(
            &type_path,
            s.kind.as_str(),
            "must be object at the root",
        ));
    }
    for name in ["kind", "apiVersion"] {
        if let Some(property) = s.properties.get(name)
            && check_metadata
            && property.kind != "string"
        {
            errors.push(Error::invalid(
                &path.child("properties").key(name).child("type"),
                property.kind.as_str(),
                "must be string",
            ));
        }
    }
    if let Some(metadata) = s.properties.get("metadata") {
        let path = path.child("properties").key("metadata");
        if check_metadata && metadata.kind != "object" {
            errors.push(Error::invalid(
                &path.child("type"),
                metadata.kind.as_str(),
                "must be object",
            ));
        }
        if level == Level::Root && !is_implicit_metadata(metadata) {
            errors.push(Error::forbidden(
                &path,
                "must not specify anything other than name and generateName, but metadata is \
                 implicitly specified",
            ));
        }
    }
    if s.x_embedded_resource && !preserves(s) && s.properties.is_empty() {
        errors.push(Error::required(
            &path.child("properties"),
            "must not be empty if x-kubernetes-embedded-resource is true without \
             x-kubernetes-preserve-unknown-fields",
        ));
    }
}

/// Root `metadata` may say nothing but its type and the `name` and `generateName`
/// properties.
fn is_implicit_metadata(metadata: &Props) -> bool {
    let mut rest = metadata.clone();
    if rest
        .properties
        .keys()
        .all(|k| k == "name" || k == "generateName")
    {
        rest.properties.clear();
    }
    rest.kind.clear();
    rest.default = None;
    rest == Props::default()
}

fn value_validation(
    v: &Props,
    skip_any_of: bool,
    skip_first_all_of_any_of: bool,
    level: Level,
    path: &Path,
    errors: &mut Vec<Error>,
) {
    if !skip_any_of {
        for (i, clause) in v.any_of.iter().enumerate() {
            nested(clause, false, level, &path.child("anyOf").index(i), errors);
        }
    }
    for (i, clause) in v.all_of.iter().enumerate() {
        let skip = skip_first_all_of_any_of && i == 0;
        nested(clause, skip, level, &path.child("allOf").index(i), errors);
    }
    for (i, clause) in v.one_of.iter().enumerate() {
        nested(clause, false, level, &path.child("oneOf").index(i), errors);
    }
    if let Some(not) = &v.not {
        nested(not, false, level, &path.child("not"), errors);
    }
    if !v.pattern.is_empty()
        && let Err(error) = Regex::new(&v.pattern)
    {
        errors.push(Error::invalid(
            &path.child("pattern"),
            v.pattern.as_str(),
            format!("must be a valid regular expression, but isn't: {error}"),
        ));
    }
}

fn nested(v: &Props, skip_any_of: bool, level: Level, path: &Path, errors: &mut Vec<Error>) {
    value_validation(v, skip_any_of, false, level, path, errors);
    if let Some(items) = v.item() {
        nested(items, false, level, &path.child("items"), errors);
    }
    for (name, property) in &v.properties {
        let path = path.child("properties").key(name);
        nested(property, false, Level::Field, &path, errors);
    }
    let mut forbid = |present: bool, field: &str, detail: &str| {
        if present {
            errors.push(Error::forbidden(&path.child(field), detail));
        }
    };
    forbid(!v.kind.is_empty(), "type", "must be empty to be structural");
    forbid(
        matches!(
            v.additional_properties,
            Some(PropsOrBool::Schema(_) | PropsOrBool::Bool(true))
        ),
        "additionalProperties",
        "must be undefined to be structural",
    );
    forbid(
        v.default.is_some(),
        "default",
        "must be undefined to be structural",
    );
    forbid(
        !v.title.is_empty(),
        "title",
        "must be empty to be structural",
    );
    forbid(
        !v.description.is_empty(),
        "description",
        "must be empty to be structural",
    );
    forbid(v.nullable, "nullable", "must be false to be structural");
    forbid(
        preserves(v),
        "x-kubernetes-preserve-unknown-fields",
        "must be false to be structural",
    );
    forbid(
        v.x_embedded_resource,
        "x-kubernetes-embedded-resource",
        "must be false to be structural",
    );
    forbid(
        v.x_int_or_string,
        "x-kubernetes-int-or-string",
        "must be false to be structural",
    );
    forbid(
        !v.x_list_map_keys.is_empty(),
        "x-kubernetes-list-map-keys",
        "must be empty to be structural",
    );
    forbid(
        v.x_list_type.is_some(),
        "x-kubernetes-list-type",
        "must be undefined to be structural",
    );
    forbid(
        v.x_map_type.is_some(),
        "x-kubernetes-map-type",
        "must be undefined to be structural",
    );
    forbid(
        !v.x_validations.is_empty(),
        "x-kubernetes-validations",
        "must be empty to be structural",
    );
    if v.properties.contains_key("metadata") {
        errors.push(Error::forbidden(
            &path.child("properties").key("metadata"),
            "must not be specified in a nested context",
        ));
    }
}

fn completeness(s: &Props, path: &Path, errors: &mut Vec<Error>) {
    if let Some(items) = s.item() {
        completeness(items, &path.child("items"), errors);
    }
    for (name, property) in &s.properties {
        completeness(property, &path.child("properties").key(name), errors);
    }
    if let Some(PropsOrBool::Schema(additional)) = &s.additional_properties {
        completeness(additional, &path.child("additionalProperties"), errors);
    }
    value_completeness(s, Some(s), path, path, errors);
}

/// Everything a junctor of `v` mentions must exist in the structure `s`.
fn value_completeness(
    v: &Props,
    s: Option<&Props>,
    s_path: &Path,
    v_path: &Path,
    errors: &mut Vec<Error>,
) {
    let Some(s) = s else {
        errors.push(Error::required(
            s_path,
            format!("because it is defined in {v_path}"),
        ));
        return;
    };
    if let Some(not) = &v.not {
        nested_completeness(not, Some(s), s_path, &v_path.child("not"), errors);
    }
    for (name, clauses) in [
        ("allOf", &v.all_of),
        ("anyOf", &v.any_of),
        ("oneOf", &v.one_of),
    ] {
        for (i, clause) in clauses.iter().enumerate() {
            let v_path = v_path.child(name).index(i);
            nested_completeness(clause, Some(s), s_path, &v_path, errors);
        }
    }
}

fn nested_completeness(
    v: &Props,
    s: Option<&Props>,
    s_path: &Path,
    v_path: &Path,
    errors: &mut Vec<Error>,
) {
    let Some(structure) = s else {
        errors.push(Error::required(
            s_path,
            format!("because it is defined in {v_path}"),
        ));
        return;
    };
    value_completeness(v, s, s_path, v_path, errors);
    if let Some(items) = v.item() {
        nested_completeness(
            items,
            structure.item(),
            &s_path.child("items"),
            &v_path.child("items"),
            errors,
        );
    }
    for (name, property) in &v.properties {
        let s_path = s_path.child("properties").key(name);
        let v_path = v_path.child("properties").key(name);
        match structure.properties.get(name) {
            Some(field) => nested_completeness(property, Some(field), &s_path, &v_path, errors),
            None => errors.push(Error::required(
                &s_path,
                format!("because it is defined in {v_path}"),
            )),
        }
    }
}
