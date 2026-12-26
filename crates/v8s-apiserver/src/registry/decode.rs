//! From request bytes to the dynamic value the write path works on.

use v8s_api::ident::GroupVersionKind;
use v8s_api::schema::{
    Floats, Schema, StrictError, find_untyped, fit_metadata_numbers, fit_numbers, prune,
    prune_metadata, prune_nulls, strict_errors, validate, validate_resources,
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

/// The refusal of a body with fields that are unknown or repeated, for a request that wants
/// them refused.
pub(crate) fn strict_error(kind: &str, version: &str, cause: &str) -> Status {
    Status::bad_request(format!(
        "{kind} in version {version:?} cannot be handled as a {kind}: strict decoding error: \
         {cause}"
    ))
}

/// The fields that a JSON body of `kind` repeats, for a body that is not decoded as it came:
/// an error or something to warn about, as the request asked.
pub(super) fn repeated_fields(
    kind: &GroupVersionKind,
    body: &[u8],
    validation: FieldValidation,
) -> Result<Vec<String>, Status> {
    if validation == FieldValidation::Ignore {
        return Ok(Vec::new());
    }
    let texts: Vec<String> = strict_errors(None, body)
        .map_err(|e| Status::bad_request(format!("json parse error: {e}")))?
        .iter()
        .map(StrictError::to_string)
        .collect();
    if validation == FieldValidation::Strict && !texts.is_empty() {
        let version = kind.version.as_str();
        return Err(strict_error(&kind.kind, version, &texts.join(", ")));
    }
    Ok(texts)
}

/// Settles what every number is and returns the values that are not of the JSON type
/// declared for them: all of a built-in resource, the metadata of a custom one.
fn misfits(object: &mut Value, schema: Schema<'_>, custom: bool, floats: Floats) -> Vec<String> {
    let top = Path::new("");
    // What a custom resource declares is validated with the object: an update may keep a
    // value of the wrong type that is already stored.
    let (numbers, errors) = if custom {
        drop(fit_numbers(object, schema, &top, Floats::Converted));
        let numbers = object.get_mut("metadata").map(|metadata| {
            fit_metadata_numbers(metadata, &Path::new("metadata"), Floats::Converted)
        });
        let errors = validate_resources(object, schema, &top, true);
        (numbers.unwrap_or_default(), errors)
    } else {
        let numbers = fit_numbers(object, schema, &top, floats);
        (numbers, validate(object, schema, &top, false))
    };
    // Errors that a full list leaves out may be about types.
    let any = errors.is_full();
    let wrong: Vec<String> = errors
        .iter()
        .filter(|e| any || e.error_type == ErrorType::TypeInvalid)
        .map(ToString::to_string)
        .collect();
    if wrong.is_empty() {
        numbers.iter().map(ToString::to_string).collect()
    } else {
        wrong
    }
}

/// Brings an object that did not come through [`decode_form`] as a whole, because a webhook
/// or a policy changed it since, into the shape it would have if it did: what the
/// form does not declare is dropped.
///
/// # Errors
/// What is not of the JSON type the form declares.
pub(crate) fn reshape(form: &Form<'_>, object: &mut Value, floats: Floats) -> Result<(), String> {
    let Some(schema) = form.schema else {
        return Ok(());
    };
    prune_nulls(object, Some(schema));
    drop(prune(object, schema, form.custom));
    if form.custom {
        drop(prune_metadata(object, schema, true));
    }
    let wrong = misfits(object, schema, form.custom, floats);
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(wrong.join(", "))
    }
}

/// Refuses an object of a built-in type that holds a value of another JSON type than its
/// field has. Everything that judges an object by its fields takes such a value for one
/// that is not set. No request gets here with one: this is the second lock.
///
/// # Errors
/// 500, naming the field.
pub(super) fn check_typed(form: &Form<'_>, object: &Value) -> Result<(), Status> {
    let schema = form.schema.filter(|_| !form.custom);
    match schema.and_then(|schema| find_untyped(object, schema)) {
        Some(path) => Err(Status::internal_error(format!(
            "{} cannot be judged: {path} is not of its type",
            form.kind.kind
        ))),
        None => Ok(()),
    }
}

pub(crate) fn decode(
    info: &ResourceInfo,
    body: &[u8],
    validation: FieldValidation,
) -> Result<Decoded, Status> {
    decode_form(&info.form(None), body, validation)
}

/// Decodes a request body as an object of `form`: type and version are checked or
/// filled in, unknown fields are reported as the request asked and dropped, numbers become
/// what their fields hold, and values of the wrong JSON type are refused: all of a built-in
/// resource, the metadata of a custom one.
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
            return Err(strict_error(kind, version, &texts.join(", ")));
        }
        warnings = texts;
    }

    if let Some(schema) = form.schema {
        let wrong = misfits(&mut object, schema, custom, Floats::Refused);
        if !wrong.is_empty() {
            return Err(Status::bad_request(format!(
                "{kind} in version {version:?} cannot be handled as a {kind}: {}",
                wrong.join(", ")
            )));
        }
    }
    Ok(Decoded { object, warnings })
}
