//! Object metadata on the write path: the fields the server owns, and validation.

use v8s_api::ident::parse_api_version;
use v8s_api::meta::validation::{
    ValidateNameFn, is_dns1123_label, is_label_value, is_qualified_name,
};
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::{Map, Value};

pub(crate) const FINALIZER_ORPHAN: &str = "orphan";
pub(crate) const FINALIZER_FOREGROUND: &str = "foregroundDeletion";
const FINALIZER_KUBERNETES: &str = "kubernetes";

const TOTAL_ANNOTATION_SIZE_LIMIT: usize = 256 * 1024;
const GENERATED_NAME_MAX_BASE: usize = 58;
const SUFFIX_ALPHABET: &[u8; 27] = b"bcdfghjklmnpqrstvwxz2456789";
const SUFFIX_LENGTH: usize = 5;

static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);

pub(crate) fn metadata(object: &Value) -> &Map<String, Value> {
    object
        .get("metadata")
        .and_then(Value::as_object)
        .unwrap_or(&EMPTY)
}

/// A string field of the metadata; empty if absent.
pub(crate) fn meta_str<'a>(object: &'a Value, key: &str) -> &'a str {
    metadata(object)
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

pub(crate) fn finalizers(object: &Value) -> Vec<&str> {
    metadata(object)
        .get("finalizers")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

pub(crate) fn is_deleting(object: &Value) -> bool {
    !meta_str(object, "deletionTimestamp").is_empty()
}

/// Sets a metadata field, or removes it with `None`. The object must have passed decoding,
/// which guarantees that it and its metadata are JSON objects.
pub(crate) fn set_meta(object: &mut Value, key: &str, value: Option<Value>) {
    let Some(top) = object.as_object_mut() else {
        return;
    };
    let metadata = top
        .entry("metadata")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(metadata) = metadata.as_object_mut() else {
        return;
    };
    match value {
        Some(value) => metadata.insert(key.to_owned(), value),
        None => metadata.remove(key),
    };
}

/// Copies a metadata field from `from`, removing it if `from` does not have it.
pub(crate) fn copy_meta(object: &mut Value, from: &Value, key: &str) {
    set_meta(object, key, metadata(from).get(key).cloned());
}

fn random<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    // The system generator does not fail on the supported platforms once the process runs.
    let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut buf);
    buf
}

/// A random version 4 UUID in its canonical text form.
pub(crate) fn new_uid() -> String {
    let mut b: [u8; 16] = random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        hex(&b[0..4]),
        hex(&b[4..6]),
        hex(&b[6..8]),
        hex(&b[8..10]),
        hex(&b[10..16])
    )
}

/// A name from a `generateName` prefix: the prefix, cut so the result stays a valid name,
/// and five characters that cannot spell a word.
pub(crate) fn generate_name(base: &str) -> String {
    let mut cut = base.len().min(GENERATED_NAME_MAX_BASE);
    while !base.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut name = String::with_capacity(cut + SUFFIX_LENGTH);
    name.push_str(&base[..cut]);
    for byte in random::<SUFFIX_LENGTH>() {
        // 27 does not divide 256; the bias is irrelevant for collision avoidance.
        name.push(char::from(
            SUFFIX_ALPHABET[usize::from(byte) % SUFFIX_ALPHABET.len()],
        ));
    }
    name
}

fn string_map<'a>(object: &'a Value, key: &str) -> impl Iterator<Item = (&'a str, &'a str)> {
    metadata(object)
        .get(key)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.as_str(), v.as_str().unwrap_or_default()))
}

fn validate_finalizer(name: &str, path: &Path, errors: &mut ErrorList) {
    for message in is_qualified_name(name) {
        errors.push(Error::invalid(path, name, message));
    }
    let standard = [FINALIZER_KUBERNETES, FINALIZER_ORPHAN, FINALIZER_FOREGROUND];
    if !name.contains('/') && !standard.contains(&name) {
        errors.push(Error::invalid(
            path,
            name,
            "name is neither a standard finalizer name nor is it fully qualified",
        ));
    }
}

/// Validates the metadata of an object that is about to be stored.
pub(crate) fn validate(object: &Value, namespaced: bool, name_fn: ValidateNameFn) -> ErrorList {
    let path = Path::new("metadata");
    let mut errors = ErrorList::new();

    if metadata(object)
        .get("generation")
        .and_then(Value::as_i64)
        .is_some_and(|g| g < 0)
    {
        errors.push(Error::invalid(
            &path.child("generation"),
            meta_str(object, "generation"),
            "must be greater than or equal to 0",
        ));
    }

    let generate_name = meta_str(object, "generateName");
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
    let name = meta_str(object, "name");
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

    let namespace = meta_str(object, "namespace");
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
    for (key, value) in string_map(object, "labels") {
        for message in is_qualified_name(key) {
            errors.push(Error::invalid(&labels, key, message));
        }
        for message in is_label_value(value) {
            errors.push(Error::invalid(&labels, value, message));
        }
    }

    let annotations = path.child("annotations");
    let mut size = 0;
    for (key, value) in string_map(object, "annotations") {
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
    let references = metadata(object)
        .get("ownerReferences")
        .and_then(Value::as_array);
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
    let finalizers = finalizers(object);
    for name in &finalizers {
        validate_finalizer(name, &finalizer_path, &mut errors);
    }
    if finalizers.contains(&FINALIZER_ORPHAN) && finalizers.contains(&FINALIZER_FOREGROUND) {
        errors.push(Error::invalid(
            &finalizer_path,
            finalizers.join(","),
            format!("finalizer {FINALIZER_ORPHAN} and {FINALIZER_FOREGROUND} cannot be both set"),
        ));
    }
    errors
}

/// Validates what an update may not change in the metadata.
pub(crate) fn validate_update(object: &Value, old: &Value) -> ErrorList {
    let path = Path::new("metadata");
    let mut errors = ErrorList::new();
    for key in [
        "name",
        "namespace",
        "uid",
        "creationTimestamp",
        "deletionTimestamp",
        "deletionGracePeriodSeconds",
    ] {
        let (new, previous) = (metadata(object).get(key), metadata(old).get(key));
        if new != previous {
            let shown = new.and_then(Value::as_str).unwrap_or_default();
            errors.push(Error::invalid(
                &path.child(key),
                shown,
                "field is immutable",
            ));
        }
    }
    if is_deleting(old) {
        let before = finalizers(old);
        let added: Vec<&str> = finalizers(object)
            .into_iter()
            .filter(|f| !before.contains(f))
            .collect();
        if !added.is_empty() {
            errors.push(Error::forbidden(
                &path.child("finalizers"),
                format!(
                    "no new finalizers can be added if the object is being deleted, found new \
                     finalizers []string{{{}}}",
                    added
                        .iter()
                        .map(|f| format!("{f:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::meta::validation::name_is_dns_subdomain;

    use super::*;

    #[test]
    fn uid_is_a_version_4_uuid() {
        let uid = new_uid();
        assert_eq!(uid.len(), 36);
        assert_eq!(uid.as_bytes()[14], b'4');
        assert!(matches!(uid.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
        assert_ne!(uid, new_uid());
    }

    #[test]
    fn generated_names_keep_the_prefix_and_stay_valid() {
        let name = generate_name("web-");
        assert!(name.starts_with("web-"));
        assert_eq!(name.len(), 9);
        assert!(name[4..].bytes().all(|b| SUFFIX_ALPHABET.contains(&b)));
        assert_eq!(generate_name(&"a".repeat(70)).len(), 63);
    }

    fn messages(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn accepts_ordinary_metadata() {
        let object = json!({"metadata": {
            "name": "a", "namespace": "default",
            "labels": {"app.kubernetes.io/name": "x"},
            "annotations": {"Example.com/Note": "anything goes"},
            "finalizers": ["example.com/hold", "foregroundDeletion"],
            "ownerReferences": [{"apiVersion": "v1", "kind": "Pod", "name": "p", "uid": "u", "controller": true}],
        }});
        assert_eq!(
            messages(&validate(&object, true, name_is_dns_subdomain)),
            [""; 0]
        );
    }

    #[test]
    fn reports_each_metadata_problem() {
        let object = json!({"metadata": {
            "namespace": "Bad",
            "labels": {"a b": "ok", "ok": "not ok"},
            "finalizers": ["hold", "orphan", "foregroundDeletion"],
            "ownerReferences": [{"apiVersion": "v1", "kind": "", "name": "p", "uid": "u"}],
        }});
        let found = messages(&validate(&object, true, name_is_dns_subdomain));
        let expect = |needle: &str| {
            assert!(
                found.iter().any(|m| m.contains(needle)),
                "{needle}: {found:#?}"
            );
        };
        expect("metadata.name: Required value: name or generateName is required");
        expect("metadata.namespace: Invalid value: \"Bad\"");
        expect("metadata.labels: Invalid value: \"a b\"");
        expect("metadata.labels: Invalid value: \"not ok\"");
        expect("name is neither a standard finalizer name nor is it fully qualified");
        expect("cannot be both set");
        expect("metadata.ownerReferences[0].kind: Invalid value: \"\": kind must not be empty");

        let cluster = json!({"metadata": {"name": "a", "namespace": "x"}});
        assert_eq!(
            messages(&validate(&cluster, false, name_is_dns_subdomain)),
            ["metadata.namespace: Forbidden: not allowed on this type"]
        );
    }

    #[test]
    fn update_keeps_identity_and_finalizers_of_a_deleting_object() {
        let old = json!({"metadata": {"name": "a", "uid": "1", "deletionTimestamp": "2026-01-01T00:00:00Z", "finalizers": ["a/b"]}});
        let new = json!({"metadata": {"name": "a", "uid": "2", "deletionTimestamp": "2026-01-01T00:00:00Z", "finalizers": ["a/b", "c/d"]}});
        assert_eq!(
            messages(&validate_update(&new, &old)),
            [
                "metadata.uid: Invalid value: \"2\": field is immutable",
                "metadata.finalizers: Forbidden: no new finalizers can be added if the object \
                 is being deleted, found new finalizers []string{\"c/d\"}",
            ]
        );
    }
}
