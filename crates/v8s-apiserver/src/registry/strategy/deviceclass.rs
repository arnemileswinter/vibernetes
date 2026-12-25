use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{existing_mut, field, list, opt_string, remove, semantic_eq};
use super::deviceclaim::{MAX_CONFIG, configuration, selectors};
use super::resources::is_extended;
use super::{Context, Strategy};

pub struct DeviceClass;

/// What did not change since `old` was valid when it was stored.
fn validate(object: &Value, old: Option<&Value>) -> ErrorList {
    let spec = field(object, "spec").unwrap_or(&Value::Null);
    let path = Path::new("spec");
    let stored = |key: &str| {
        let old = old.map(|old| field(old, "spec").unwrap_or(&Value::Null));
        old.is_some_and(|old| semantic_eq(spec.get(key), old.get(key)))
    };
    let mut errors = selectors(
        list(spec, "selectors"),
        stored("selectors"),
        &path.child("selectors"),
    );
    let config = list(spec, "config");
    if config.len() > MAX_CONFIG {
        errors.push(Error::too_many(
            &path.child("config"),
            config.len(),
            MAX_CONFIG,
        ));
    } else {
        for (i, config) in config.iter().enumerate() {
            let config_path = path.child("config").index(i);
            errors.append(configuration(config, stored("config"), &config_path));
        }
    }
    if let Some(name) = opt_string(spec, "extendedResourceName")
        && !is_extended(name)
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

/// Drops the field of a feature that is off, unless the stored class has it.
fn drop_disabled_fields(object: &mut Value, old: Option<&Value>) {
    let field_of = |class: &Value| {
        field(class, "spec")?
            .get("extendedResourceRequest")
            .cloned()
    };
    if old
        .and_then(field_of)
        .is_none_or(|request| request.is_null())
        && let Some(spec) = existing_mut(object, "spec")
    {
        remove(spec, "extendedResourceRequest");
    }
}

impl Strategy for DeviceClass {
    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        drop_disabled_fields(object, None);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, old: &Value) {
        drop_disabled_fields(object, Some(old));
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object, None)
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        validate(object, Some(old))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_selector_needs_an_expression() {
        let valid = json!({"spec": {"selectors": [{"cel": {"expression": "false"}}]}});
        assert!(validate(&valid, None).is_empty());
        let empty = json!({"spec": {"selectors": [{}]}});
        assert_eq!(validate(&empty, None).len(), 1);
    }

    #[test]
    fn a_selector_must_compile_unless_it_is_stored() {
        let class = json!({"spec": {"selectors": [{"cel": {"expression": "device.model"}}]}});
        assert_eq!(validate(&class, None).len(), 1);
        assert!(validate(&class, Some(&class)).is_empty());
    }

    #[test]
    fn a_configuration_names_its_driver_and_holds_an_object() {
        let class = |opaque: Value| json!({"spec": {"config": [{"opaque": opaque}]}});
        let valid = class(json!({"driver": "gpu.example.com", "parameters": {"a": 1}}));
        assert!(validate(&valid, None).is_empty());
        let wrong = class(json!({"parameters": [1]}));
        assert_eq!(validate(&wrong, None).len(), 2);
    }

    #[test]
    fn the_request_behind_an_extended_resource_is_a_feature_that_is_off() {
        let class = json!({"spec": {"extendedResourceRequest": {"capacity": {}}}});
        let mut new = class.clone();
        drop_disabled_fields(&mut new, None);
        assert_eq!(new, json!({"spec": {}}));
        let mut kept = class.clone();
        drop_disabled_fields(&mut kept, Some(&class));
        assert_eq!(kept, class);
    }

    #[test]
    fn an_extended_resource_name_has_a_foreign_domain() {
        assert!(is_extended("example.com/gpu"));
        assert!(!is_extended("gpu"));
        assert!(!is_extended("kubernetes.io/gpu"));
        assert!(!is_extended("requests.example.com/gpu"));
    }
}
