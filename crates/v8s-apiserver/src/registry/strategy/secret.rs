use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::configmap::{MAX_TOTAL_SIZE, immutable_errors, key_errors, map};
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

fn required_keys(kind: &str) -> &'static [&'static str] {
    match kind {
        "kubernetes.io/dockercfg" => &[".dockercfg"],
        "kubernetes.io/dockerconfigjson" => &[".dockerconfigjson"],
        "kubernetes.io/ssh-auth" => &["ssh-privatekey"],
        "kubernetes.io/tls" => &["tls.crt", "tls.key"],
        _ => &[],
    }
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
            size += value.as_str().map_or(0, |v| v.len() / 4 * 3);
        }
        if size > MAX_TOTAL_SIZE {
            errors.push(Error::too_long(&path, MAX_TOTAL_SIZE));
        }
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        for key in required_keys(kind) {
            if !data.contains_key(*key) {
                errors.push(Error::required(&path.key(key), ""));
            }
        }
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
            "kubernetes.io/basic-auth"
                if !data.contains_key("username") && !data.contains_key("password") =>
            {
                errors.push(Error::required(&path.key("username"), ""));
                errors.push(Error::required(&path.key("password"), ""));
            }
            _ => {}
        }
        errors
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        if object.get("type") != old.get("type") {
            let kind = object
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default();
            errors.push(Error::invalid(
                &Path::new("type"),
                kind,
                "field is immutable",
            ));
        }
        errors.append(immutable_errors(object, old, &["data"]));
        errors.append(self.validate(ctx, object));
        errors
    }
}
