//! Object metadata on the write path: the fields the server owns, and validation.

use std::collections::HashSet;

use v8s_api::meta::object_meta::validate_object_meta;
use v8s_api::meta::validation::ValidateNameFn;
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::{Map, Value};

pub(crate) const FINALIZER_ORPHAN: &str = "orphan";
pub(crate) const FINALIZER_FOREGROUND: &str = "foregroundDeletion";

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

/// A random version 4 UUID in its canonical text form.
///
/// # Errors
/// 500 when the system generator fails: a request ends rather than share an identifier.
pub(crate) fn new_uid() -> Result<String, Status> {
    v8s_crypto::random::uuid().map_err(Status::internal_error)
}

/// A name from a `generateName` prefix: the prefix, cut so the result stays a valid name,
/// and five characters that cannot spell a word.
///
/// # Errors
/// As [`new_uid`].
pub(crate) fn generate_name(base: &str) -> Result<String, Status> {
    let suffix: [u8; SUFFIX_LENGTH] =
        v8s_crypto::random::bytes().map_err(Status::internal_error)?;
    let mut cut = base.len().min(GENERATED_NAME_MAX_BASE);
    while !base.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut name = String::with_capacity(cut + SUFFIX_LENGTH);
    name.push_str(&base[..cut]);
    for byte in suffix {
        // 27 does not divide 256; the bias is irrelevant for collision avoidance.
        name.push(char::from(
            SUFFIX_ALPHABET[usize::from(byte) % SUFFIX_ALPHABET.len()],
        ));
    }
    Ok(name)
}

/// Validates the metadata of an object that is about to be stored.
pub(crate) fn validate(object: &Value, namespaced: bool, name_fn: ValidateNameFn) -> ErrorList {
    validate_object_meta(
        metadata(object),
        namespaced,
        name_fn,
        &Path::new("metadata"),
    )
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
        let before: HashSet<&str> = finalizers(old).into_iter().collect();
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
    fn an_object_being_deleted_takes_no_new_finalizers_however_many_it_has() {
        let object = |finalizers: Vec<String>| {
            let deleted = "2001-01-01T00:00:00Z";
            json!({"metadata": {"deletionTimestamp": deleted, "finalizers": finalizers}})
        };
        let many = || (0..100_000).map(|i| format!("a/{i}"));
        let old = object(many().collect());
        assert!(validate_update(&old, &old).is_empty());
        assert!(validate_update(&object(many().skip(1).collect()), &old).is_empty());
        let added = object(many().chain(["b/1".to_owned()]).collect());
        assert_eq!(validate_update(&added, &old).len(), 1);
    }

    #[test]
    fn uid_is_a_version_4_uuid() {
        let uid = new_uid().unwrap();
        assert_eq!(uid.len(), 36);
        assert_eq!(uid.as_bytes()[14], b'4');
        assert!(matches!(uid.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
        assert_ne!(uid, new_uid().unwrap());
    }

    #[test]
    fn generated_names_keep_the_prefix_and_stay_valid() {
        let name = generate_name("web-").unwrap();
        assert!(name.starts_with("web-"));
        assert_eq!(name.len(), 9);
        assert!(name[4..].bytes().all(|b| SUFFIX_ALPHABET.contains(&b)));
        assert_eq!(generate_name(&"a".repeat(70)).unwrap().len(), 63);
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
            "finalizers": ["not/a/name", "orphan", "foregroundDeletion"],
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
        expect("metadata.finalizers: Invalid value: \"not/a/name\"");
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
