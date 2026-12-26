use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{field, string};
use super::apimachinery::{dns1123_subdomain, immutable, label_selector};
use super::resources::quantity;
use super::{CREATED_AT_COLUMNS, Column, Context, Generation, Strategy, created_at};

pub struct CsiStorageCapacity;

fn validate(object: &Value, allow_invalid_label_values: bool) -> ErrorList {
    let mut errors = label_selector(
        field(object, "nodeTopology"),
        &Path::new("nodeTopology"),
        allow_invalid_label_values,
    );
    let class = string(object, "storageClassName");
    let path = Path::new("storageClassName");
    if class.is_empty() {
        errors.push(Error::required(&path, ""));
    } else {
        errors.append(dns1123_subdomain(class, &path));
    }
    if let Some(capacity) = field(object, "capacity").and_then(quantity)
        && capacity.sign() < 0
    {
        errors.push(Error::invalid(
            &Path::new("capacity"),
            capacity.to_string(),
            "must be greater than or equal to 0",
        ));
    }
    errors
}

impl Strategy for CsiStorageCapacity {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn columns(&self) -> &'static [Column] {
        &CREATED_AT_COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        vec![created_at(object)]
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object, false)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let mut errors = validate(object, !validate(old, false).is_empty());
        for key in ["nodeTopology", "storageClassName"] {
            errors.append(immutable(
                field(object, key),
                field(old, key),
                &Path::new(key),
            ));
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn texts(object: &Value) -> Vec<String> {
        validate(object, false)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn capacity_names_a_class_and_is_not_negative() {
        let valid = json!({"storageClassName": "bar", "capacity": "1Gi"});
        assert_eq!(texts(&valid), [""; 0]);
        assert_eq!(texts(&json!({})), ["storageClassName: Required value"]);
        assert_eq!(
            texts(&json!({"storageClassName": "bar", "capacity": "-1"})),
            ["capacity: Invalid value: \"-1\": must be greater than or equal to 0"]
        );
    }
}
