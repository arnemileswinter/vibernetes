use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::configmap::{MAX_TOTAL_SIZE, decoded_len, immutable_errors, key_errors, map};
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};
use crate::registry::resource::StorageClass;

const SERVICE_ACCOUNT_NAME: &str = "kubernetes.io/service-account.name";

pub struct Secret;

/// Folds `stringData` into `data` and names the default type.
fn normalize(object: &mut Value) {
    let Some(top) = object.as_object_mut() else {
        return;
    };
    if let Some(Value::Object(strings)) = top.remove("stringData") {
        let data = top
            .entry("data")
            .or_insert_with(|| Value::Object(Default::default()));
        if let Some(data) = data.as_object_mut() {
            for (key, value) in strings {
                let text = value.as_str().unwrap_or_default();
                data.insert(key, STANDARD.encode(text).into());
            }
        }
    }
    if top
        .get("type")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        top.insert("type".to_owned(), "Opaque".into());
    }
}

/// Why the value is not a JSON object, in the words of Go's decoder; `None` if it is one.
fn json_object_error(encoded: &Value) -> Option<String> {
    let bytes = STANDARD
        .decode(encoded.as_str().unwrap_or_default())
        .unwrap_or_default();
    let kind = match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Object(_) | Value::Null) => return None,
        Ok(Value::Array(_)) => "array",
        Ok(Value::String(_)) => "string",
        Ok(Value::Number(_)) => "number",
        Ok(Value::Bool(_)) => "bool",
        Err(_) if bytes.iter().all(u8::is_ascii_whitespace) => {
            return Some("unexpected end of JSON input".to_owned());
        }
        Err(e) if e.is_eof() => return Some("unexpected end of JSON input".to_owned()),
        Err(_) => {
            let first = bytes
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .map_or(' ', |b| char::from(*b));
            return Some(format!(
                "invalid character {first:?} looking for beginning of value"
            ));
        }
    };
    Some(format!(
        "json: cannot unmarshal {kind} into Go value of type map[string]interface {{}}"
    ))
}

impl Strategy for Secret {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn storage_class(&self) -> StorageClass {
        StorageClass::Sealed
    }

    fn selectable_fields(&self) -> &'static [&'static str] {
        &["type"]
    }

    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 4] = [
            NAME_COLUMN,
            Column::new(
                "Type",
                "string",
                "Used to facilitate programmatic handling of secret data. More info: \
                 https://kubernetes.io/docs/concepts/configuration/secret/#secret-types",
            ),
            Column::new(
                "Data",
                "string",
                "Data contains the secret data. Each key must consist of alphanumeric characters, \
                 '-', '_' or '.'. The serialized form of the secret data is a base64 encoded \
                 string, representing the arbitrary (possibly non-string) data value here. \
                 Described in https://tools.ietf.org/html/rfc4648#section-4",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![
            object.get("type").cloned().unwrap_or_default(),
            map(object, "data").len().into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        normalize(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        normalize(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        let data = map(object, "data");
        let path = Path::new("data");
        let mut size = 0;
        for (key, value) in data {
            for message in key_errors(key) {
                errors.push(Error::invalid(&path.key(key), key.as_str(), message));
            }
            size += decoded_len(value);
        }
        if size > MAX_TOTAL_SIZE {
            errors.push(Error::too_long(&path, MAX_TOTAL_SIZE));
        }
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let required = |errors: &mut ErrorList, key: &str| {
            errors.push(Error::required(&path.key(key), ""));
        };
        match kind {
            "kubernetes.io/service-account-token" => {
                let named = object
                    .pointer("/metadata/annotations")
                    .and_then(|a| a.get(SERVICE_ACCOUNT_NAME))
                    .and_then(Value::as_str)
                    .is_some_and(|name| !name.is_empty());
                if !named {
                    errors.push(Error::required(
                        &Path::new("metadata")
                            .child("annotations")
                            .key(SERVICE_ACCOUNT_NAME),
                        "",
                    ));
                }
            }
            "kubernetes.io/dockercfg" | "kubernetes.io/dockerconfigjson" => {
                let key = if kind == "kubernetes.io/dockercfg" {
                    ".dockercfg"
                } else {
                    ".dockerconfigjson"
                };
                match data.get(key) {
                    None => required(&mut errors, key),
                    Some(value) => {
                        if let Some(message) = json_object_error(value) {
                            errors.push(Error::invalid(
                                &path.key(key),
                                "<secret contents redacted>",
                                message,
                            ));
                        }
                    }
                }
            }
            "kubernetes.io/basic-auth"
                if !data.contains_key("username") && !data.contains_key("password") =>
            {
                required(&mut errors, "username");
                required(&mut errors, "password");
            }
            "kubernetes.io/ssh-auth"
                if data
                    .get("ssh-privatekey")
                    .is_none_or(|v| decoded_len(v) == 0) =>
            {
                required(&mut errors, "ssh-privatekey");
            }
            "kubernetes.io/tls" => {
                for key in ["tls.crt", "tls.key"] {
                    if !data.contains_key(key) {
                        required(&mut errors, key);
                    }
                }
            }
            _ => {}
        }
        errors
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        if object.get("type") != old.get("type") {
            errors.push(Error::invalid(
                &Path::new("type"),
                BadValue::Json(Value::Null),
                "field is immutable",
            ));
        }
        errors.append(immutable_errors(object, old, &["data"]));
        errors.append(self.validate(ctx, object));
        errors
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::{Value, json};

    use super::super::fixture::{Fixture, causes};

    fn b64(text: &str) -> String {
        STANDARD.encode(text)
    }

    fn secret(kind: &str, data: Value) -> Value {
        let mut object = json!({"metadata": {"name": "foo"}, "type": kind});
        object["data"] = data;
        object
    }

    #[tokio::test]
    async fn types_require_their_keys() {
        let f = Fixture::new("", "secrets").await;
        let token = "kubernetes.io/service-account-token";
        let mut with_account = secret(token, json!({}));
        with_account["metadata"]["annotations"] =
            json!({"kubernetes.io/service-account.name": "foo"});
        let valid = [
            secret("", json!({"data-1": b64("bar")})),
            secret("Opaque", json!({})),
            secret("example.com/custom", json!({".dotfile": b64("x")})),
            with_account,
            secret("kubernetes.io/dockercfg", json!({".dockercfg": b64("{}")})),
            secret(
                "kubernetes.io/dockerconfigjson",
                json!({".dockerconfigjson": b64(r#"{"auths": {}}"#)}),
            ),
            secret("kubernetes.io/basic-auth", json!({"username": b64("")})),
            secret("kubernetes.io/basic-auth", json!({"password": b64("p")})),
            secret(
                "kubernetes.io/ssh-auth",
                json!({"ssh-privatekey": b64("foo-bar-baz")}),
            ),
            secret(
                "kubernetes.io/tls",
                json!({"tls.crt": b64("public key"), "tls.key": b64("private key")}),
            ),
            secret("kubernetes.io/tls", json!({"tls.crt": "", "tls.key": ""})),
        ];
        for (i, mut object) in valid.into_iter().enumerate() {
            object["metadata"]["name"] = format!("valid-{i}").into();
            let created = f.create(object).await.unwrap();
            assert!(!created["type"].as_str().unwrap().is_empty());
        }

        let invalid = [
            (
                secret(token, json!({})),
                vec!["metadata.annotations[kubernetes.io/service-account.name]: Required value"],
            ),
            (
                secret("kubernetes.io/dockercfg", json!({})),
                vec!["data[.dockercfg]: Required value"],
            ),
            (
                secret("kubernetes.io/dockercfg", json!({".dockercfg": b64("bar")})),
                vec![
                    "data[.dockercfg]: Invalid value: \"<secret contents redacted>\": invalid \
                     character 'b' looking for beginning of value",
                ],
            ),
            (
                secret("kubernetes.io/dockercfg", json!({".dockercfg": ""})),
                vec![
                    "data[.dockercfg]: Invalid value: \"<secret contents redacted>\": unexpected \
                     end of JSON input",
                ],
            ),
            (
                secret("kubernetes.io/dockerconfigjson", json!({})),
                vec!["data[.dockerconfigjson]: Required value"],
            ),
            (
                secret(
                    "kubernetes.io/dockerconfigjson",
                    json!({".dockerconfigjson": b64("[]")}),
                ),
                vec![
                    "data[.dockerconfigjson]: Invalid value: \"<secret contents redacted>\": \
                     json: cannot unmarshal array into Go value of type map[string]interface {}",
                ],
            ),
            (
                secret("kubernetes.io/basic-auth", json!({})),
                vec![
                    "data[username]: Required value",
                    "data[password]: Required value",
                ],
            ),
            (
                secret("kubernetes.io/ssh-auth", json!({})),
                vec!["data[ssh-privatekey]: Required value"],
            ),
            (
                secret("kubernetes.io/ssh-auth", json!({"ssh-privatekey": ""})),
                vec!["data[ssh-privatekey]: Required value"],
            ),
            (
                secret("kubernetes.io/tls", json!({"tls.key": b64("k")})),
                vec!["data[tls.crt]: Required value"],
            ),
            (
                secret("kubernetes.io/tls", json!({"tls.crt": b64("c")})),
                vec!["data[tls.key]: Required value"],
            ),
            (
                secret("Opaque", json!({"..": b64("x")})),
                vec!["data[..]: Invalid value: \"..\": must not be '..'"],
            ),
            (
                secret("Opaque", json!({"k": b64(&"a".repeat(1024 * 1024 + 1))})),
                vec!["data: Too long: may not be more than 1048576 bytes"],
            ),
        ];
        for (object, expected) in invalid {
            let refused = f.create(object.clone()).await.unwrap_err();
            assert_eq!(causes(&refused), expected, "{}", object["type"]);
        }
        f.create(secret(
            "Opaque",
            json!({"k": b64(&"a".repeat(1024 * 1024))}),
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn type_and_immutable_content_stay() {
        let f = Fixture::new("", "secrets").await;
        let created = f
            .create(json!({"metadata": {"name": "foo"}, "stringData": {"a": "b"}}))
            .await
            .unwrap();
        assert_eq!(created["type"], "Opaque");
        assert_eq!(created["data"], json!({"a": b64("b")}));
        assert_eq!(created.get("stringData"), None);

        let mut retyped = created.clone();
        retyped["type"] = "kubernetes.io/basic-auth".into();
        retyped["data"]["username"] = b64("u").into();
        let refused = f.update(None, &retyped).await.unwrap_err();
        assert_eq!(
            causes(&refused),
            ["type: Invalid value: null: field is immutable"]
        );

        let mut frozen = created.clone();
        frozen["immutable"] = true.into();
        let frozen = f.update(None, &frozen).await.unwrap();
        let mut changed = frozen.clone();
        changed["immutable"] = false.into();
        changed["stringData"] = json!({"a": "c"});
        let refused = f.update(None, &changed).await.unwrap_err();
        assert_eq!(
            causes(&refused),
            [
                "immutable: Forbidden: field is immutable when `immutable` is set",
                "data: Forbidden: field is immutable when `immutable` is set",
            ]
        );
    }
}
