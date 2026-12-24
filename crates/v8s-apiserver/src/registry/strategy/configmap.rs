use v8s_api::meta::validation::DNS1123_SUBDOMAIN_MAX_LENGTH;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::{Map, Value};

use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub(super) const MAX_TOTAL_SIZE: usize = 1024 * 1024;

pub struct ConfigMap;

static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);

pub(super) fn map<'a>(object: &'a Value, field: &str) -> &'a Map<String, Value> {
    object
        .get(field)
        .and_then(Value::as_object)
        .unwrap_or(&EMPTY)
}

/// Why `key` cannot be a key of a ConfigMap or Secret; empty if it can.
pub(super) fn key_errors(key: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if key.len() > DNS1123_SUBDOMAIN_MAX_LENGTH {
        errors.push(format!(
            "must be no more than {DNS1123_SUBDOMAIN_MAX_LENGTH} characters"
        ));
    }
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    if key.is_empty() || !key.bytes().all(allowed) {
        errors.push(
            "a valid config key must consist of alphanumeric characters, '-', '_' or '.' (e.g. \
             'key.name',  or 'KEY_NAME',  or 'key-name', regex used for validation is \
             '[-._a-zA-Z0-9]+')"
                .to_owned(),
        );
    }
    if key == "." || key == ".." {
        errors.push(format!("must not be '{key}'"));
    } else if key.starts_with("..") {
        errors.push("must not start with '..'".to_owned());
    }
    errors
}

/// The rule both ConfigMaps and Secrets follow once `immutable` is true.
pub(super) fn immutable_errors(object: &Value, old: &Value, fields: &[&str]) -> ErrorList {
    let mut errors = ErrorList::new();
    if old.get("immutable").and_then(Value::as_bool) != Some(true) {
        return errors;
    }
    if object.get("immutable").and_then(Value::as_bool) != Some(true) {
        errors.push(Error::forbidden(
            &Path::new("immutable"),
            "field is immutable when `immutable` is set",
        ));
    }
    for field in fields {
        if map(object, field) != map(old, field) {
            errors.push(Error::forbidden(
                &Path::new(field),
                "field is immutable when `immutable` is set",
            ));
        }
    }
    errors
}

impl Strategy for ConfigMap {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "Data",
                "string",
                "Data contains the configuration data. Each key must consist of alphanumeric \
                 characters, '-', '_' or '.'. Values with non-UTF-8 byte sequences must use the \
                 BinaryData field. The keys stored in Data must not overlap with the keys in the \
                 BinaryData field, this is enforced during validation process.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![(map(object, "data").len() + map(object, "binaryData").len()).into()]
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        let mut size = 0;
        let (data, binary) = (map(object, "data"), map(object, "binaryData"));
        for (field, entries) in [("data", data), ("binaryData", binary)] {
            let path = Path::new(field);
            for (key, value) in entries {
                for message in key_errors(key) {
                    errors.push(Error::invalid(&path.key(key), key.as_str(), message));
                }
                size += value.as_str().map_or(0, str::len);
            }
        }
        for key in binary.keys().filter(|key| data.contains_key(*key)) {
            errors.push(Error::invalid(
                &Path::new("binaryData").key(key),
                key.as_str(),
                "duplicate of key present in data",
            ));
        }
        if size > MAX_TOTAL_SIZE {
            errors.push(Error::too_long(&Path::new(""), MAX_TOTAL_SIZE));
        }
        errors
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = immutable_errors(object, old, &["data", "binaryData"]);
        errors.append(self.validate(ctx, object));
        errors
    }
}
