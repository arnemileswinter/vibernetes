use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{int, list, string};
use super::apimachinery::{immutable, nonnegative};
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};

pub struct ControllerRevision;

const COLUMNS: [Column; 4] = [
    NAME_COLUMN,
    Column::new("Controller", "string", "Controller of the object"),
    Column::new(
        "Revision",
        "string",
        "revision indicates the revision of the state represented by Data.",
    ),
    AGE_COLUMN,
];

fn validate_revision(object: &Value) -> ErrorList {
    nonnegative(int(object, "revision").unwrap_or(0), &Path::new("revision"))
}

fn validate_create(object: &Value) -> ErrorList {
    let mut errors = validate_revision(object);
    let path = Path::new("data");
    match object.get("data") {
        None | Some(Value::Null) => errors.push(Error::required(&path, "data is mandatory")),
        Some(Value::Object(_)) => {}
        Some(_) => errors.push(Error::required(&path, "data must be a valid JSON object")),
    }
    errors
}

/// The controlling owner as `kind.group/name`.
fn controller(object: &Value) -> String {
    let metadata = object.get("metadata").unwrap_or(&Value::Null);
    let Some(owner) = list(metadata, "ownerReferences")
        .iter()
        .find(|owner| owner.get("controller").and_then(Value::as_bool) == Some(true))
    else {
        return "<none>".to_owned();
    };
    let kind = string(owner, "kind").to_lowercase();
    let name = string(owner, "name");
    match string(owner, "apiVersion").split_once('/') {
        Some((group, _)) => format!("{kind}.{group}/{name}"),
        None => format!("{kind}/{name}"),
    }
}

impl Strategy for ControllerRevision {
    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![
            controller(object).into(),
            int(object, "revision").unwrap_or(0).into(),
        ]
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate_create(object)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = validate_revision(object);
        errors.append(immutable(
            object.get("data"),
            old.get("data"),
            &Path::new("data"),
        ));
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn messages(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    fn create(object: &Value) -> Vec<String> {
        messages(&validate_create(object))
    }

    #[test]
    fn create_needs_an_object_as_data_and_a_revision() {
        assert!(create(&json!({"data": {"foo": "bar"}, "revision": 1})).is_empty());
        assert!(create(&json!({"data": {}, "revision": 0})).is_empty());
        assert_eq!(
            create(&json!({"revision": 1})),
            ["data: Required value: data is mandatory"]
        );
        assert_eq!(
            create(&json!({"data": "x", "revision": 1})),
            ["data: Required value: data must be a valid JSON object"]
        );
        assert_eq!(
            create(&json!({"data": {}, "revision": -1})),
            ["revision: Invalid value: -1: must be greater than or equal to 0"]
        );
    }

    #[test]
    fn controller_cell() {
        let revision = json!({
            "metadata": {"ownerReferences": [
                {"apiVersion": "v1", "kind": "Pod", "name": "p"},
                {"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "web", "controller": true},
            ]},
            "revision": 3,
        });
        assert_eq!(
            ControllerRevision.cells(&revision),
            [json!("statefulset.apps/web"), json!(3)]
        );
        assert_eq!(ControllerRevision.cells(&json!({}))[0], "<none>");
    }
}
