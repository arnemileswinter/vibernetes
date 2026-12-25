//! The patch request as the registry sees it: one function per content
//! type, from the stored object and the request body to the object to
//! store, with every failure as the status the client gets.

use serde_json::{Map, Value};

use super::json::{self, JsonPatchError};
use super::strategic::{self, StrategicPatchError};
use super::{merge, yaml};
use crate::apply::FieldManager;
use crate::gofmt::type_name;
use crate::ident::{GroupKind, GroupResource};
use crate::schema::Schema;
use crate::status::field::{self, ErrorList, Path};
use crate::status::{Reason, Status, StatusCause, StatusDetails};
use crate::time::Time;
use crate::value::{MAX_DEPTH, MAX_PATH_BYTES, height, paths_fit};

pub const JSON_PATCH: &str = "application/json-patch+json";
pub const MERGE_PATCH: &str = "application/merge-patch+json";
pub const STRATEGIC_MERGE_PATCH: &str = "application/strategic-merge-patch+json";
pub const APPLY_PATCH_YAML: &str = "application/apply-patch+yaml";

const FIELD_MANAGER_MAX_BYTES: usize = 128;

/// What the request says beyond its body.
pub struct PatchOptions<'o, 'a> {
    pub resource: &'o GroupResource,
    pub name: &'o str,
    /// Applies the body of an apply patch.
    pub fields: &'o FieldManager<'a>,
    /// The `fieldManager` parameter, empty if not given.
    pub field_manager: &'o str,
    /// The `force` parameter.
    pub force: Option<bool>,
    pub now: Time,
    /// How many bytes the copy operations of one JSON patch may add.
    pub max_copy_bytes: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PatchOutcome {
    /// The object to default, validate and store. After an apply patch its
    /// `managedFields` are up to date; after the others
    /// [`FieldManager::update`] brings them up to date.
    pub object: Value,
    /// The object did not exist.
    pub created: bool,
}

/// Turns the stored object, if any, and a request body into the patched
/// object. The schema is that of the object's kind, if it has one.
pub type Patcher = for<'v, 'o, 'a> fn(
    Option<&'v Value>,
    &'v [u8],
    Option<Schema<'v>>,
    &'v PatchOptions<'o, 'a>,
) -> Result<PatchOutcome, Status>;

/// The patcher for a content type, parameters stripped. `strategic` says
/// whether the kind has patch strategies: built-in kinds do, custom
/// resources do not.
///
/// # Errors
///
/// 415 naming the content types the kind accepts.
pub fn patcher(content_type: &str, strategic: bool) -> Result<Patcher, Status> {
    match content_type {
        JSON_PATCH => Ok(json_patch),
        MERGE_PATCH => Ok(merge_patch),
        STRATEGIC_MERGE_PATCH if strategic => Ok(strategic_merge_patch),
        APPLY_PATCH_YAML => Ok(apply_patch),
        _ => Err(unsupported(strategic)),
    }
}

fn unsupported(strategic: bool) -> Status {
    if strategic {
        Status::unsupported_media_type(&[
            JSON_PATCH,
            MERGE_PATCH,
            STRATEGIC_MERGE_PATCH,
            APPLY_PATCH_YAML,
        ])
    } else {
        Status::unsupported_media_type(&[JSON_PATCH, MERGE_PATCH, APPLY_PATCH_YAML])
    }
}

/// A request the server understood and cannot carry out on this object.
fn unprocessable(cause: String) -> Status {
    Status {
        code: 422,
        reason: Reason::Invalid,
        message: "the server rejected our request due to an error in our request".to_owned(),
        details: Some(Box::new(StatusDetails {
            causes: vec![StatusCause {
                cause_type: "UnexpectedServerResponse".to_owned(),
                message: cause,
                field: String::new(),
            }],
            ..StatusDetails::default()
        })),
    }
}

/// Whether Go's `unicode.IsPrint` would hold, without the Unicode tables:
/// control, format, separator and private-use characters are not printable.
fn printable(c: char) -> bool {
    c == ' '
        || !(c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '\u{ad}'
                    | '\u{600}'..='\u{605}'
                    | '\u{61c}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}'
                    | '\u{feff}'
                    | '\u{fff9}'..='\u{fffb}'
                    | '\u{e000}'..='\u{f8ff}'
                    | '\u{e0000}'..='\u{10ffff}'
            ))
}

fn check_options(options: &PatchOptions<'_, '_>, applies: bool) -> Result<(), Status> {
    let mut errors = ErrorList::default();
    let manager = Path::new("fieldManager");
    if applies {
        if options.field_manager.is_empty() {
            errors.push(field::Error::required(
                &manager,
                "is required for apply patch",
            ));
        }
    } else if options.force.is_some() {
        errors.push(field::Error::forbidden(
            &Path::new("force"),
            "may not be specified for non-apply patch",
        ));
    }
    if options.field_manager.len() > FIELD_MANAGER_MAX_BYTES {
        errors.push(field::Error::too_long(&manager, FIELD_MANAGER_MAX_BYTES));
    }
    for (at, c) in options.field_manager.char_indices() {
        if !printable(c) {
            errors.push(field::Error::invalid(
                &manager,
                options.field_manager,
                format!(
                    "invalid character U+{:04X} (at position {at})",
                    u32::from(c)
                ),
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        let kind = GroupKind::from_static("meta.k8s.io", "PatchOptions");
        Err(Status::invalid(&kind, "", &errors))
    }
}

fn existing<'v>(
    current: Option<&'v Value>,
    options: &PatchOptions<'_, '_>,
) -> Result<&'v Value, Status> {
    current.ok_or_else(|| Status::not_found(options.resource, options.name))
}

fn patched(object: Value) -> PatchOutcome {
    PatchOutcome {
        object,
        created: false,
    }
}

/// No patch may leave an object that nests deeper than bodies may. The patches place
/// values no deeper than the object or the body had them, and JSON Patch checks each
/// operation; this holds the line should one of them ever do otherwise.
fn bounded(outcome: PatchOutcome) -> Result<PatchOutcome, Status> {
    if height(&outcome.object, MAX_DEPTH).is_some() {
        Ok(outcome)
    } else {
        Err(unprocessable(format!(
            "the patched object would nest deeper than {MAX_DEPTH} levels"
        )))
    }
}

/// RFC 6902.
///
/// # Errors
///
/// 404 without an object, 400 for a body that is not a JSON patch, 413 for
/// too many operations, 422 for an operation that does not apply.
pub fn json_patch(
    current: Option<&Value>,
    patch: &[u8],
    _: Option<Schema<'_>>,
    options: &PatchOptions<'_, '_>,
) -> Result<PatchOutcome, Status> {
    check_options(options, false)?;
    let current = existing(current, options)?;
    json::apply(current, patch, options.max_copy_bytes)
        .map(patched)
        .map_err(|e| match e {
            JsonPatchError::Decode(reason) => Status::bad_request(reason),
            JsonPatchError::TooManyOperations(_) => {
                Status::request_entity_too_large(&e.to_string())
            }
            JsonPatchError::Apply(reason) => unprocessable(reason),
        })
        .and_then(bounded)
}

/// RFC 7386.
///
/// # Errors
///
/// 404 without an object, 400 for a body that is not a merge patch.
pub fn merge_patch(
    current: Option<&Value>,
    patch: &[u8],
    _: Option<Schema<'_>>,
    options: &PatchOptions<'_, '_>,
) -> Result<PatchOutcome, Status> {
    check_options(options, false)?;
    let current = existing(current, options)?;
    merge::apply(current, patch)
        .map(patched)
        .map_err(|e| Status::bad_request(e.to_string()))
        .and_then(bounded)
}

/// Strategic merge patch, for kinds whose schema has patch strategies.
///
/// # Errors
///
/// 404 without an object, 415 without a schema, 400 for a body that is not
/// a JSON object or misuses a directive, 422 for lists of lists, 500 for
/// any other patch that does not fit the object.
pub fn strategic_merge_patch(
    current: Option<&Value>,
    patch: &[u8],
    schema: Option<Schema<'_>>,
    options: &PatchOptions<'_, '_>,
) -> Result<PatchOutcome, Status> {
    check_options(options, false)?;
    let schema = schema.ok_or_else(|| unsupported(false))?;
    let current = existing(current, options)?;
    let patch: Map<String, Value> =
        serde_json::from_slice(patch).map_err(|e| Status::bad_request(e.to_string()))?;
    let empty = Map::new();
    let original = current.as_object().unwrap_or(&empty);
    strategic::apply(original, patch, schema)
        .map(|object| patched(Value::Object(object)))
        .map_err(|e| match e {
            StrategicPatchError::BadPrimitiveList
            | StrategicPatchError::BadRetainKeys
            | StrategicPatchError::BadSetElementOrder => Status::bad_request(e.to_string()),
            StrategicPatchError::TooManyElements => {
                Status::request_entity_too_large(&e.to_string())
            }
            StrategicPatchError::NoListOfLists => unprocessable(e.to_string()),
            StrategicPatchError::Other(reason) => crate::apply::unclassified(reason),
        })
        .and_then(bounded)
}

/// Server-side apply with a YAML (or JSON) body. Creates the object if
/// there is none.
///
/// # Errors
///
/// 400 for a body that is not a YAML map, is of another kind or carries
/// `managedFields`; 409 for conflicts with other field managers; 500 for a
/// body that does not fit the schema.
pub fn apply_patch(
    current: Option<&Value>,
    patch: &[u8],
    _: Option<Schema<'_>>,
    options: &PatchOptions<'_, '_>,
) -> Result<PatchOutcome, Status> {
    check_options(options, true)?;
    let undecodable =
        |reason: String| Status::bad_request(format!("error decoding patch: {reason}"));
    let patch = match yaml::to_value(patch) {
        Ok(Value::Null) => Value::Object(Map::new()),
        Ok(patch @ Value::Object(_)) => patch,
        Ok(other) => {
            let found = match &other {
                Value::Array(_) => "array",
                Value::String(_) => "string",
                Value::Bool(_) => "bool",
                _ => "number",
            };
            return Err(undecodable(format!(
                "error unmarshaling JSON: while decoding JSON: json: cannot unmarshal {found} \
                 into Go value of type {}",
                type_name(&Value::Object(Map::new()))
            )));
        }
        Err(e) => return Err(undecodable(format!("error converting YAML to JSON: {e}"))),
    };
    if !paths_fit(&patch, MAX_PATH_BYTES) {
        return Err(undecodable(
            "too many fields are below long keys".to_owned(),
        ));
    }
    let object = options.fields.apply(
        current,
        &patch,
        options.field_manager,
        options.force.unwrap_or(false),
        options.now,
    )?;
    bounded(PatchOutcome {
        object,
        created: current.is_none(),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::schema::Tables;

    fn run(
        content_type: &str,
        current: Option<&Value>,
        body: &str,
        field_manager: &str,
        force: Option<bool>,
    ) -> Result<PatchOutcome, Status> {
        let schema = Tables::builtin().kind("", "v1", "ConfigMap").unwrap();
        let fields = FieldManager::new(Some(schema), "v1", "ConfigMap");
        let resource = GroupResource::from_static("", "configmaps");
        let options = PatchOptions {
            resource: &resource,
            name: "settings",
            fields: &fields,
            field_manager,
            force,
            now: Time::from_unix(1_767_225_600),
            max_copy_bytes: 1 << 20,
        };
        patcher(content_type, true)?(current, body.as_bytes(), Some(schema), &options)
    }

    fn stored() -> Value {
        json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "settings", "uid": "u1"},
            "data": {"a": "1", "b": "2"},
        })
    }

    #[test]
    fn content_types_select_the_patch() {
        let current = stored();
        let data = |outcome: Result<PatchOutcome, Status>| outcome.unwrap().object["data"].clone();
        let body = r#"[{"op": "remove", "path": "/data/a"}]"#;
        assert_eq!(
            data(run(JSON_PATCH, Some(&current), body, "", None)),
            json!({"b": "2"})
        );
        let body = r#"{"data": {"a": null, "c": "3"}}"#;
        let merged = json!({"b": "2", "c": "3"});
        assert_eq!(
            data(run(MERGE_PATCH, Some(&current), body, "", None)),
            merged
        );
        assert_eq!(
            data(run(STRATEGIC_MERGE_PATCH, Some(&current), body, "", None)),
            merged
        );
    }

    #[test]
    fn kinds_without_strategies_refuse_strategic_patches() {
        assert!(patcher(STRATEGIC_MERGE_PATCH, true).is_ok());
        let refused = patcher(STRATEGIC_MERGE_PATCH, false).err().unwrap();
        assert_eq!(refused.code, 415);
        assert_eq!(
            refused.message,
            "the body of the request was in an unknown format - accepted media types include: \
             application/json-patch+json, application/merge-patch+json, \
             application/apply-patch+yaml"
        );
        assert_eq!(patcher("application/json", true).err().unwrap().code, 415);
    }

    #[test]
    fn failures_carry_the_reference_status() {
        let current = stored();
        let failure = |content_type, current, body, manager, force| {
            let status: Status = run(content_type, current, body, manager, force).unwrap_err();
            (status.code, status.message)
        };
        assert_eq!(
            failure(MERGE_PATCH, None, "{}", "", None),
            (404, "configmaps \"settings\" not found".to_owned())
        );
        assert_eq!(
            failure(MERGE_PATCH, Some(&current), "3", "", None),
            (400, "Invalid JSON Patch".to_owned())
        );
        assert_eq!(
            failure(
                JSON_PATCH,
                Some(&current),
                r#"[{"op": "remove", "path": "/x"}]"#,
                "",
                None
            ),
            (
                422,
                "the server rejected our request due to an error in our request".to_owned()
            )
        );
        assert_eq!(
            failure(
                STRATEGIC_MERGE_PATCH,
                Some(&current),
                r#"{"data": {"$patch": 1}}"#,
                "",
                None
            )
            .0,
            500
        );
        let many = format!(
            "[{}]",
            vec![r#"{"op":"test","path":"/data/a","value":"1"}"#; 10_001].join(",")
        );
        assert_eq!(
            failure(JSON_PATCH, Some(&current), &many, "", None),
            (
                413,
                "Request entity too large: The allowed maximum operations in a JSON patch is \
                 10000, got 10001"
                    .to_owned()
            )
        );
        assert_eq!(
            failure(MERGE_PATCH, Some(&current), "{}", "", Some(true)),
            (
                422,
                "PatchOptions.meta.k8s.io \"\" is invalid: force: Forbidden: may not be specified \
                 for non-apply patch"
                    .to_owned()
            )
        );
        assert_eq!(
            failure(APPLY_PATCH_YAML, Some(&current), "{}", "", None),
            (
                422,
                "PatchOptions.meta.k8s.io \"\" is invalid: fieldManager: Required value: is \
                 required for apply patch"
                    .to_owned()
            )
        );
        assert_eq!(
            failure(APPLY_PATCH_YAML, Some(&current), "{}", "a\u{7}", None).0,
            422
        );
        assert_eq!(
            failure(APPLY_PATCH_YAML, Some(&current), "- a", "m", None),
            (
                400,
                "error decoding patch: error unmarshaling JSON: while decoding JSON: json: cannot \
                 unmarshal array into Go value of type map[string]interface {}"
                    .to_owned()
            )
        );
        assert_eq!(
            failure(APPLY_PATCH_YAML, Some(&current), "", "m", None),
            (400, "invalid object type: /, Kind=".to_owned())
        );
    }

    #[test]
    fn apply_creates_owns_and_conflicts() {
        let body =
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\ndata:\n  a: \"1\"\n";
        let created = run(APPLY_PATCH_YAML, None, body, "first", None).unwrap();
        assert!(created.created);
        assert_eq!(
            created.object,
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "settings",
                    "managedFields": [{
                        "manager": "first",
                        "operation": "Apply",
                        "apiVersion": "v1",
                        "time": "2026-01-01T00:00:00Z",
                        "fieldsType": "FieldsV1",
                        "fieldsV1": {"f:data": {"f:a": {}}},
                    }],
                },
                "data": {"a": "1"},
            })
        );

        let other = body.replace("\"1\"", "\"2\"");
        let conflict = run(
            APPLY_PATCH_YAML,
            Some(&created.object),
            &other,
            "second",
            None,
        )
        .unwrap_err();
        assert_eq!(conflict.code, 409);
        assert_eq!(
            conflict.message,
            "Apply failed with 1 conflict: conflict with \"first\": .data.a"
        );

        let forced = run(
            APPLY_PATCH_YAML,
            Some(&created.object),
            &other,
            "second",
            Some(true),
        )
        .unwrap();
        assert!(!forced.created);
        assert_eq!(forced.object["data"], json!({"a": "2"}));
        assert_eq!(
            forced.object["metadata"]["managedFields"][0]["manager"],
            "second"
        );
    }
}
