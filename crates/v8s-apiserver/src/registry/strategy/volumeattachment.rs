use v8s_api::meta::validation::is_dns1123_subdomain;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, field, int, opt_string, remove, string, string_map};
use super::apimachinery::{immutable, inclusive_range_error};
use super::csinode::driver_name;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

const MAX_METADATA_SIZE: usize = 256 * 1024;
const MAX_ERROR_MESSAGE_SIZE: usize = 1024;

pub struct VolumeAttachment;

fn part<'a>(object: &'a Value, key: &str) -> &'a Value {
    field(object, key).unwrap_or(&Value::Null)
}

fn validate(object: &Value) -> ErrorList {
    let spec = part(object, "spec");
    let path = Path::new("spec");
    let mut errors = driver_name(string(spec, "attacher"), &path.child("attacher"));
    let source = part(spec, "source");
    let source_path = path.child("source");
    let volume = opt_string(source, "persistentVolumeName");
    let inline = field(source, "inlineVolumeSpec").filter(|v| !v.is_null());
    const ONE: &str = "must specify exactly one of inlineVolumeSpec and persistentVolumeName";
    match (inline, volume) {
        (None, None) => errors.push(Error::required(&source_path, ONE)),
        (Some(_), Some(_)) => errors.push(Error::forbidden(&source_path, ONE)),
        (None, Some("")) => errors.push(Error::required(
            &source_path.child("persistentVolumeName"),
            "must specify non empty persistentVolumeName",
        )),
        _ => {}
    }
    let node = string(spec, "nodeName");
    for message in is_dns1123_subdomain(node) {
        errors.push(Error::invalid(&path.child("nodeName"), node, message));
    }
    let status = part(object, "status");
    let status_path = Path::new("status");
    let size: usize = string_map(status, "attachmentMetadata")
        .map(|(key, value)| key.len() + value.len())
        .sum();
    if size > MAX_METADATA_SIZE {
        errors.push(Error::too_long(
            &status_path.child("attachmentMetadata"),
            MAX_METADATA_SIZE,
        ));
    }
    for key in ["attachError", "detachError"] {
        let Some(error) = field(status, key).filter(|v| !v.is_null()) else {
            continue;
        };
        let at = status_path.child(key);
        if string(error, "message").len() > MAX_ERROR_MESSAGE_SIZE {
            errors.push(Error::too_long(
                &at.child("message"),
                MAX_ERROR_MESSAGE_SIZE,
            ));
        }
        if let Some(code) = int(error, "errorCode")
            && code < 0
        {
            errors.push(Error::invalid(
                &at.child("errorCode"),
                code,
                inclusive_range_error(0, i64::from(i32::MAX)),
            ));
        }
    }
    if let Some(name) = volume {
        for message in is_dns1123_subdomain(name) {
            errors.push(Error::invalid(
                &Path::new("spec.source.persistentVolumeName"),
                name,
                message,
            ));
        }
    }
    errors
}

impl Strategy for VolumeAttachment {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 6] = [
            NAME_COLUMN,
            Column {
                format: "name",
                ..Column::new(
                    "Attacher",
                    "string",
                    "attacher indicates the name of the volume driver that MUST handle this \
                     request. This is the name returned by GetPluginName().",
                )
            },
            Column::new(
                "PV",
                "string",
                "persistentVolumeName represents the name of the persistent volume to attach.",
            ),
            Column::new(
                "Node",
                "string",
                "nodeName represents the node that the volume should be attached to.",
            ),
            Column::new(
                "Attached",
                "boolean",
                "attached indicates the volume is successfully attached. This field must only be \
                 set by the entity completing the attach operation, i.e. the external-attacher.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let text = |path| at(object, path).and_then(Value::as_str).unwrap_or_default();
        vec![
            text("spec/attacher").into(),
            text("spec/source/persistentVolumeName").into(),
            text("spec/nodeName").into(),
            (at(object, "status/attached") == Some(&Value::Bool(true))).into(),
        ]
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = validate(object);
        errors.append(immutable(
            field(object, "spec"),
            field(old, "spec"),
            &Path::new("spec"),
        ));
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn attachment(source: Value) -> Value {
        let mut object = json!({"spec": {"attacher": "myattacher", "nodeName": "mynode"}});
        object["spec"]["source"] = source;
        object
    }

    fn texts(object: &Value) -> Vec<String> {
        validate(object).iter().map(ToString::to_string).collect()
    }

    #[test]
    fn spec_as_upstream() {
        assert_eq!(
            texts(&attachment(json!({"persistentVolumeName": "foo"}))),
            [""; 0]
        );
        assert_eq!(
            texts(&attachment(json!({}))),
            [
                "spec.source: Required value: must specify exactly one of inlineVolumeSpec and \
              persistentVolumeName"
            ]
        );
        assert_eq!(
            texts(&attachment(json!({"persistentVolumeName": ""}))).len(),
            2
        );
        let mut attacher = attachment(json!({"persistentVolumeName": "foo"}));
        attacher["spec"]["attacher"] = "".into();
        assert_eq!(texts(&attacher), ["spec.attacher: Required value"]);
    }

    #[test]
    fn status_as_upstream() {
        let mut object = attachment(json!({"persistentVolumeName": "foo"}));
        object["status"] = json!({
            "attached": true,
            "attachError": {"message": "x".repeat(1025), "errorCode": -1},
        });
        assert_eq!(texts(&object).len(), 2);
    }
}
