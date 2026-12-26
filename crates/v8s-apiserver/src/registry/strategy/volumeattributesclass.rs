use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{field, string};
use super::apimachinery::qualified_name;
use super::storageclass::validate_parameters;
use super::{AGE_COLUMN, Column, Context, Generation, NAME_COLUMN, Strategy};

pub struct VolumeAttributesClass;

fn validate(object: &Value) -> ErrorList {
    let mut errors = ErrorList::new();
    let path = Path::new("driverName");
    let driver = string(object, "driverName");
    if driver.is_empty() {
        errors.push(Error::required(&path, ""));
    } else {
        errors.append(qualified_name(&driver.to_lowercase(), &path));
    }
    errors.append(validate_parameters(object, false));
    errors
}

impl Strategy for VolumeAttributesClass {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 3] = [
            NAME_COLUMN,
            Column::new(
                "DriverName",
                "string",
                "driverName is the name of the CSI driver This field is immutable.",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![string(object, "driverName").into()]
    }

    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = ErrorList::new();
        for (key, detail) in [
            ("driverName", "updates to driverName are forbidden."),
            ("parameters", "updates to parameters are forbidden."),
        ] {
            if field(object, key) != field(old, key) {
                errors.push(Error::forbidden(&Path::new(key), detail));
            }
        }
        errors.append(validate(object));
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn texts(object: &Value) -> Vec<String> {
        validate(object).iter().map(ToString::to_string).collect()
    }

    #[test]
    fn a_class_names_its_driver_and_parameters() {
        let valid = json!({"driverName": "kubernetes.io/foo", "parameters": {"foo": "bar"}});
        assert_eq!(texts(&valid), [""; 0]);
        assert_eq!(
            texts(&json!({"parameters": {"foo": "bar"}})),
            ["driverName: Required value"]
        );
        assert_eq!(
            texts(&json!({"driverName": "kubernetes.io/foo"})),
            ["parameters: Required value: must contain at least one key/value pair"]
        );
        assert_eq!(
            texts(&json!({"driverName": "kubernetes.io/foo", "parameters": {"": "bar"}})),
            ["parameters: Invalid value: \"\": field can not be empty."]
        );
    }
}
