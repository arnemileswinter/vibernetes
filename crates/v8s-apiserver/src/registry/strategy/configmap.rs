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

/// The number of bytes a base64 value stands for.
pub(super) fn decoded_len(value: &Value) -> usize {
    let text = value.as_str().unwrap_or_default().trim_end_matches('=');
    text.len() * 3 / 4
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
        let path = Path::new("data");
        for (key, value) in data {
            for message in key_errors(key) {
                errors.push(Error::invalid(&path.key(key), key.as_str(), message));
            }
            if binary.contains_key(key) {
                errors.push(Error::invalid(
                    &path.key(key),
                    key.as_str(),
                    "duplicate of key present in binaryData",
                ));
            }
            size += value.as_str().map_or(0, str::len);
        }
        let path = Path::new("binaryData");
        for (key, value) in binary {
            for message in key_errors(key) {
                errors.push(Error::invalid(&path.key(key), key.as_str(), message));
            }
            size += decoded_len(value);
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

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::super::fixture::{Fixture, causes};

    const KEY: &str = "a valid config key must consist of alphanumeric characters, '-', '_' or \
        '.' (e.g. 'key.name',  or 'KEY_NAME',  or 'key-name', regex used for validation is \
        '[-._a-zA-Z0-9]+')";

    fn configmap(data: Value, binary: Value) -> Value {
        let mut object = json!({"metadata": {"name": "validname"}});
        object["data"] = data;
        object["binaryData"] = binary;
        object
    }

    #[tokio::test]
    async fn keys_and_size() {
        let f = Fixture::new("", "configmaps").await;
        let valid = [
            configmap(json!({"key": "value"}), json!({})),
            configmap(json!({}), json!({})),
            configmap(json!({".dotfile": "v", "a..b": "v"}), json!({})),
            configmap(json!({"key": "value"}), json!({"bin": "AQID"})),
            configmap(json!({"k": "a".repeat(1024 * 1024)}), json!({})),
        ];
        for (i, mut object) in valid.into_iter().enumerate() {
            object["metadata"]["name"] = format!("valid-{i}").into();
            f.create(object).await.unwrap();
        }
        let invalid = [
            (
                configmap(json!({"a*b": "value"}), json!({})),
                vec![format!("data[a*b]: Invalid value: \"a*b\": {KEY}")],
            ),
            (
                configmap(json!({"": "value"}), json!({})),
                vec![format!("data[]: Invalid value: \"\": {KEY}")],
            ),
            (
                configmap(json!({"..": "value"}), json!({})),
                vec!["data[..]: Invalid value: \"..\": must not be '..'".to_owned()],
            ),
            (
                configmap(json!({".": "value"}), json!({})),
                vec!["data[.]: Invalid value: \".\": must not be '.'".to_owned()],
            ),
            (
                configmap(json!({"..badDotfile": "value"}), json!({})),
                vec![
                    "data[..badDotfile]: Invalid value: \"..badDotfile\": must not start with \
                     '..'"
                        .to_owned(),
                ],
            ),
            (
                configmap(json!({}), json!({"a/b": "AQID"})),
                vec![format!("binaryData[a/b]: Invalid value: \"a/b\": {KEY}")],
            ),
            (
                configmap(json!({"abc": "v"}), json!({"abc": "AQID"})),
                vec![
                    "data[abc]: Invalid value: \"abc\": duplicate of key present in binaryData"
                        .to_owned(),
                ],
            ),
            (
                configmap(json!({"k": "a".repeat(1024 * 1024 + 1)}), json!({})),
                vec![": Too long: may not be more than 1048576 bytes".to_owned()],
            ),
            (
                configmap(
                    json!({"k": "a".repeat(1024 * 1024 - 2)}),
                    json!({"bin": "AQID"}),
                ),
                vec![": Too long: may not be more than 1048576 bytes".to_owned()],
            ),
        ];
        for (object, expected) in invalid {
            let refused = f.create(object.clone()).await.unwrap_err();
            assert_eq!(causes(&refused), expected, "{}", object["data"]);
        }
        let key = "k".repeat(254);
        let refused = f
            .create(configmap(json!({key.as_str(): "v"}), json!({})))
            .await
            .unwrap_err();
        assert!(causes(&refused)[0].ends_with("must be no more than 253 characters"));
    }

    #[tokio::test]
    async fn immutable_content_stays() {
        let f = Fixture::new("", "configmaps").await;
        let mut plain = configmap(json!({"data": "value"}), json!({}));
        plain["metadata"]["name"] = "plain".into();
        let plain = f.create(plain).await.unwrap();
        let mut frozen = plain.clone();
        frozen["immutable"] = true.into();
        frozen["data"]["more"] = "x".into();
        let frozen = f.update(None, &frozen).await.unwrap();

        let attempts = [
            (
                json!(false),
                frozen["data"].clone(),
                json!(null),
                vec!["immutable"],
            ),
            (
                json!(null),
                frozen["data"].clone(),
                json!(null),
                vec!["immutable"],
            ),
            (
                json!(true),
                json!({"data": "other"}),
                json!(null),
                vec!["data"],
            ),
            (
                json!(true),
                frozen["data"].clone(),
                json!({"bin": "AQID"}),
                vec!["binaryData"],
            ),
            (
                json!(false),
                json!({}),
                json!({"bin": "AQID"}),
                vec!["immutable", "data", "binaryData"],
            ),
        ];
        for (immutable, data, binary, fields) in attempts {
            let mut changed = frozen.clone();
            changed["immutable"] = immutable;
            changed["data"] = data;
            changed["binaryData"] = binary;
            let refused = f.update(None, &changed).await.unwrap_err();
            let expected: Vec<String> = fields
                .iter()
                .map(|f| format!("{f}: Forbidden: field is immutable when `immutable` is set"))
                .collect();
            assert_eq!(causes(&refused), expected);
        }
        let mut relabelled = frozen.clone();
        relabelled["metadata"]["labels"] = json!({"a": "b"});
        f.update(None, &relabelled).await.unwrap();
    }
}
