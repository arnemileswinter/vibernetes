use v8s_api::meta::validation::is_qualified_name;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{field, list, opt_string};
use super::deviceclaim::{MAX_CONFIG, selectors};
use super::{Context, Strategy};

pub struct DeviceClass;

/// A resource name with a domain that is not a native one and can carry the quota
/// prefix `requests.`.
fn is_extended_resource_name(name: &str) -> bool {
    let native = !name.contains('/') || name.contains("kubernetes.io/");
    !native
        && !name.starts_with("requests.")
        && is_qualified_name(&format!("requests.{name}")).is_empty()
}

fn validate(object: &Value) -> ErrorList {
    let spec = field(object, "spec").unwrap_or(&Value::Null);
    let path = Path::new("spec");
    let mut errors = selectors(list(spec, "selectors"), &path.child("selectors"));
    let config = list(spec, "config");
    if config.len() > MAX_CONFIG {
        errors.push(Error::too_many(
            &path.child("config"),
            config.len(),
            MAX_CONFIG,
        ));
    }
    if let Some(name) = opt_string(spec, "extendedResourceName")
        && !is_extended_resource_name(name)
    {
        let detail = "must be a valid extended resource name";
        errors.push(Error::invalid(
            &path.child("extendedResourceName"),
            name,
            detail,
        ));
    }
    errors
}

impl Strategy for DeviceClass {
    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_selector_needs_an_expression() {
        let valid = json!({"spec": {"selectors": [{"cel": {"expression": "false"}}]}});
        assert!(validate(&valid).is_empty());
        let empty = json!({"spec": {"selectors": [{}]}});
        assert_eq!(validate(&empty).len(), 1);
    }

    #[test]
    fn an_extended_resource_name_has_a_foreign_domain() {
        assert!(is_extended_resource_name("example.com/gpu"));
        assert!(!is_extended_resource_name("gpu"));
        assert!(!is_extended_resource_name("kubernetes.io/gpu"));
        assert!(!is_extended_resource_name("requests.example.com/gpu"));
    }
}
