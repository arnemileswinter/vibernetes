//! From request bytes to the dynamic value the write path works on.

use v8s_api::ident::GroupVersionKind;
use v8s_api::schema::{
    StrictError, prune, prune_metadata, prune_nulls, strict_errors, validate, validate_resources,
};
use v8s_api::status::Status;
use v8s_api::status::field::{ErrorType, Path};
use v8s_api::value::{MAX_PATH_BYTES, Map, Value, paths_fit};

use super::FieldValidation;
use super::resource::{Form, ResourceInfo};

pub(crate) struct Decoded {
    pub object: Value,
    pub warnings: Vec<String>,
}

/// Refuses an object that says it is of another type or version than `kind`.
pub(super) fn check_type(
    object: &Map<String, Value>,
    kind: &GroupVersionKind,
) -> Result<(), Status> {
    let api_version = kind.api_version();
    let kind = &kind.kind;
    let given = |key: &str| object.get(key).and_then(Value::as_str).unwrap_or_default();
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
    Ok(())
}

pub(crate) fn decode(
    info: &ResourceInfo,
    body: &[u8],
    validation: FieldValidation,
) -> Result<Decoded, Status> {
    decode_form(&info.form(None), body, validation)
}

/// Decodes a request body as an object of `form`: type and version are checked or
/// filled in, unknown fields are reported as the request asked and dropped, and values of
/// the wrong JSON type are refused: all of a built-in resource, the metadata of a custom
/// one.
pub(super) fn decode_form(
    form: &Form<'_>,
    body: &[u8],
    validation: FieldValidation,
) -> Result<Decoded, Status> {
    let kind = &form.kind.kind;
    let version = form.kind.version.as_str();
    let mut object: Value = serde_json::from_slice(body).map_err(|e| {
        Status::bad_request(format!(
            "the object provided is unrecognized (must be of type {kind}): couldn't get \
             version/kind; json parse error: {e}"
        ))
    })?;
    if !paths_fit(&object, MAX_PATH_BYTES) {
        return Err(Status::bad_request(format!(
            "{kind} cannot be handled: too many fields are below long keys"
        )));
    }
    let Some(top) = object.as_object_mut() else {
        return Err(Status::bad_request(format!(
            "the object provided is unrecognized (must be of type {kind}): couldn't get \
             version/kind; json parse error: json: cannot unmarshal into Go value of type \
             struct"
        )));
    };

    check_type(top, form.kind)?;
    top.insert("apiVersion".to_owned(), form.kind.api_version().into());
    top.insert("kind".to_owned(), kind.as_str().into());
    if top
        .get("metadata")
        .is_some_and(|m| !m.is_object() && !m.is_null())
    {
        return Err(Status::bad_request(format!(
            "{kind} in version {version:?} cannot be handled as a {kind}: metadata is not an \
             object"
        )));
    }
    if top.get("metadata").is_none_or(Value::is_null) {
        top.insert("metadata".to_owned(), Value::Object(Default::default()));
    }

    let custom = form.custom;
    let mut found = Vec::new();
    if validation != FieldValidation::Ignore {
        // What a custom resource does not declare is what pruning removes from it.
        let schema = form.schema.filter(|_| !custom);
        found = strict_errors(schema, body)
            .map_err(|e| Status::bad_request(format!("json parse error: {e}")))?;
    }
    if let Some(schema) = form.schema {
        prune_nulls(&mut object, Some(schema));
        let mut unknown = prune(&mut object, schema, custom);
        if custom {
            unknown.extend(prune_metadata(&mut object, schema, true));
            unknown.sort();
            found.extend(unknown.into_iter().map(StrictError::Unknown));
        }
    }
    let mut warnings = Vec::new();
    if validation != FieldValidation::Ignore && !found.is_empty() {
        let texts: Vec<String> = found.iter().map(StrictError::to_string).collect();
        if validation == FieldValidation::Strict {
            return Err(Status::bad_request(format!(
                "{kind} in version {version:?} cannot be handled as a {kind}: strict decoding \
                 error: {}",
                texts.join(", ")
            )));
        }
        warnings = texts;
    }

    if let Some(schema) = form.schema {
        // What a custom resource declares is validated with the object: an update may keep
        // a value of the wrong type that is already stored.
        let top = Path::new("");
        let errors = if custom {
            validate_resources(&object, schema, &top, true)
        } else {
            validate(&object, schema, &top, false)
        };
        // Errors that a full list leaves out may be about types.
        let any = errors.is_full();
        let wrong: Vec<String> = errors
            .iter()
            .filter(|e| any || e.error_type == ErrorType::TypeInvalid)
            .map(ToString::to_string)
            .collect();
        if !wrong.is_empty() {
            return Err(Status::bad_request(format!(
                "{kind} in version {version:?} cannot be handled as a {kind}: {}",
                wrong.join(", ")
            )));
        }
    }
    Ok(Decoded { object, warnings })
}
