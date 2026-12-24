//! From request bytes to the dynamic value the write path works on.

use v8s_api::schema::{StrictError, prune, prune_nulls, strict_errors, validate};
use v8s_api::status::Status;
use v8s_api::status::field::{ErrorType, Path};
use v8s_api::value::Value;

use super::FieldValidation;
use super::resource::ResourceInfo;

pub(crate) struct Decoded {
    pub object: Value,
    pub warnings: Vec<String>,
}

/// Decodes a request body as an object of the resource: type and version are checked or
/// filled in, unknown fields are reported as the request asked and dropped, and values of
/// the wrong JSON type are refused.
pub(crate) fn decode(
    info: &ResourceInfo,
    body: &[u8],
    validation: FieldValidation,
) -> Result<Decoded, Status> {
    let kind = &info.gvk.kind;
    let api_version = info.gvk.api_version();
    let mut object: Value = serde_json::from_slice(body).map_err(|e| {
        Status::bad_request(format!(
            "the object provided is unrecognized (must be of type {kind}): couldn't get \
             version/kind; json parse error: {e}"
        ))
    })?;
    let Some(top) = object.as_object_mut() else {
        return Err(Status::bad_request(format!(
            "the object provided is unrecognized (must be of type {kind}): couldn't get \
             version/kind; json parse error: json: cannot unmarshal into Go value of type \
             struct"
        )));
    };

    let given = |key: &str| top.get(key).and_then(Value::as_str).unwrap_or_default();
    let (given_version, given_kind) = (given("apiVersion"), given("kind"));
    if !given_kind.is_empty() && given_kind != kind.as_str() {
        return Err(Status::bad_request(format!(
            "{given_kind} in version {given_version:?} cannot be handled as a {kind}: \
             converting (v1.{given_kind}) to (v1.{kind}): unknown conversion"
        )));
    }
    if !given_version.is_empty() && given_version != api_version {
        return Err(Status::bad_request(format!(
            "the API version in the data ({given_version}) does not match the expected API \
             version ({api_version})"
        )));
    }
    top.insert("apiVersion".to_owned(), api_version.clone().into());
    top.insert("kind".to_owned(), kind.as_str().into());
    if top
        .get("metadata")
        .is_some_and(|m| !m.is_object() && !m.is_null())
    {
        return Err(Status::bad_request(format!(
            "{kind} in version {:?} cannot be handled as a {kind}: metadata is not an object",
            info.gvk.version.as_str()
        )));
    }
    if top.get("metadata").is_none_or(Value::is_null) {
        top.insert("metadata".to_owned(), Value::Object(Default::default()));
    }

    let mut warnings = Vec::new();
    if validation != FieldValidation::Ignore {
        let found = strict_errors(info.schema, body)
            .map_err(|e| Status::bad_request(format!("json parse error: {e}")))?;
        if !found.is_empty() {
            let texts: Vec<String> = found.iter().map(StrictError::to_string).collect();
            if validation == FieldValidation::Strict {
                return Err(Status::bad_request(format!(
                    "{kind} in version {:?} cannot be handled as a {kind}: strict decoding \
                     error: {}",
                    info.gvk.version.as_str(),
                    texts.join(", ")
                )));
            }
            warnings = texts;
        }
    }

    if let Some(schema) = info.schema {
        prune_nulls(&mut object, Some(schema));
        prune(&mut object, schema, false);
        let wrong: Vec<String> = validate(&object, schema, &Path::new(""), false)
            .iter()
            .filter(|e| e.error_type == ErrorType::TypeInvalid)
            .map(ToString::to_string)
            .collect();
        if !wrong.is_empty() {
            return Err(Status::bad_request(format!(
                "{kind} in version {:?} cannot be handled as a {kind}: {}",
                info.gvk.version.as_str(),
                wrong.join(", ")
            )));
        }
    }
    Ok(Decoded { object, warnings })
}
