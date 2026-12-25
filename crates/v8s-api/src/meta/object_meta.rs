//! Validation of object metadata, of whole objects and of those embedded in others.

use serde_json::{Map, Value};

use super::validation::{ValidateNameFn, is_dns1123_label, is_label_value, is_qualified_name};
use crate::ident::parse_api_version;
use crate::status::field::{Error, ErrorList, Path};

const ORPHAN: &str = "orphan";
const FOREGROUND: &str = "foregroundDeletion";
const TOTAL_ANNOTATION_SIZE_LIMIT: usize = 256 * 1024;

fn text<'a>(metadata: &'a Map<String, Value>, key: &str) -> &'a str {
    metadata
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn string_map<'a>(
    metadata: &'a Map<String, Value>,
    key: &str,
) -> impl Iterator<Item = (&'a str, &'a str)> {
    metadata
        .get(key)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.as_str(), v.as_str().unwrap_or_default()))
}

/// Validates the metadata of an object, which is at `path`.
#[must_use]
pub fn validate_object_meta(
    metadata: &Map<String, Value>,
    namespaced: bool,
    name_fn: ValidateNameFn,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();

    let generation = metadata.get("generation").and_then(Value::as_i64);
    if let Some(generation) = generation.filter(|generation| *generation < 0) {
        errors.push(Error::invalid(
            &path.child("generation"),
            generation,
            "must be greater than or equal to 0",
        ));
    }

    let generate_name = text(metadata, "generateName");
    for message in name_fn(generate_name, true)
        .into_iter()
        .filter(|_| !generate_name.is_empty())
    {
        errors.push(Error::invalid(
            &path.child("generateName"),
            generate_name,
            message,
        ));
    }
    let name = text(metadata, "name");
    if name.is_empty() {
        errors.push(Error::required(
            &path.child("name"),
            "name or generateName is required",
        ));
    } else {
        for message in name_fn(name, false) {
            errors.push(Error::invalid(&path.child("name"), name, message));
        }
    }

    let namespace = text(metadata, "namespace");
    if namespaced {
        if namespace.is_empty() {
            errors.push(Error::required(&path.child("namespace"), ""));
        } else {
            for message in is_dns1123_label(namespace) {
                errors.push(Error::invalid(&path.child("namespace"), namespace, message));
            }
        }
    } else if !namespace.is_empty() {
        errors.push(Error::forbidden(
            &path.child("namespace"),
            "not allowed on this type",
        ));
    }

    let labels = path.child("labels");
    for (key, value) in string_map(metadata, "labels") {
        for message in is_qualified_name(key) {
            errors.push(Error::invalid(&labels, key, message));
        }
        for message in is_label_value(value) {
            errors.push(Error::invalid(&labels, value, message));
        }
    }

    let annotations = path.child("annotations");
    let mut size = 0;
    for (key, value) in string_map(metadata, "annotations") {
        for message in is_qualified_name(&key.to_lowercase()) {
            errors.push(Error::invalid(&annotations, key, message));
        }
        size += key.len() + value.len();
    }
    if size > TOTAL_ANNOTATION_SIZE_LIMIT {
        errors.push(Error::too_long(&annotations, TOTAL_ANNOTATION_SIZE_LIMIT));
    }

    let owners = path.child("ownerReferences");
    let mut controllers = 0;
    let references = metadata.get("ownerReferences").and_then(Value::as_array);
    for (i, reference) in references.into_iter().flatten().enumerate() {
        let at = owners.index(i);
        let field = |key| reference.get(key).and_then(Value::as_str).unwrap_or("");
        if parse_api_version(field("apiVersion")).is_err() {
            errors.push(Error::invalid(
                &at.child("apiVersion"),
                field("apiVersion"),
                "version must not be empty",
            ));
        } else if field("apiVersion").is_empty() {
            errors.push(Error::invalid(
                &at.child("apiVersion"),
                "",
                "version must not be empty",
            ));
        }
        for key in ["kind", "name", "uid"] {
            if field(key).is_empty() {
                errors.push(Error::invalid(
                    &at.child(key),
                    "",
                    format!("{key} must not be empty"),
                ));
            }
        }
        if reference.get("controller").and_then(Value::as_bool) == Some(true) {
            controllers += 1;
            if controllers == 2 {
                errors.push(Error::invalid(
                    &owners,
                    "",
                    "Only one reference can have Controller set to true",
                ));
            }
        }
    }

    let finalizer_path = path.child("finalizers");
    let finalizers: Vec<&str> = metadata
        .get("finalizers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    for name in &finalizers {
        if errors.is_full() {
            break;
        }
        for message in is_qualified_name(name) {
            errors.push(Error::invalid(&finalizer_path, *name, message));
        }
    }
    if finalizers.contains(&ORPHAN) && finalizers.contains(&FOREGROUND) {
        errors.push(Error::invalid(
            &finalizer_path,
            finalizers.join(","),
            format!("finalizer {ORPHAN} and {FOREGROUND} cannot be both set"),
        ));
    }
    errors
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::validation::name_is_dns_subdomain;
    use super::*;
    use crate::status::field::Reported;

    #[test]
    fn a_mistake_in_every_element_is_reported_for_the_first() {
        let finalizers: Vec<String> = (0..350_000).map(|i| format!("_{i}")).collect();
        let metadata = json!({"name": "a", "finalizers": finalizers});
        let errors = validate_object_meta(
            metadata.as_object().unwrap(),
            false,
            name_is_dns_subdomain,
            &Path::new("metadata"),
        );
        assert_eq!(errors.len(), Reported::MAX_COUNT);
        assert!(errors.aggregate().unwrap().len() < 100_000);
    }
}
