use v8s_api::status::field::{ErrorList, Path};
use v8s_api::value::Value;

use super::access::{at, existing_mut, field, semantic_eq, string_map};
use super::apimachinery::{annotations, immutable, labels};
use super::deviceclaim::{
    admin_request, authorize_admin_access, default_spec, drop_disabled_fields, validate_spec,
};
use super::{Context, Generation, Strategy};

pub struct ResourceClaimTemplate;

fn claim_spec_mut(object: &mut Value) -> Option<&mut Value> {
    existing_mut(existing_mut(object, "spec")?, "spec")
}

fn validate(object: &Value) -> ErrorList {
    let template = field(object, "spec").unwrap_or(&Value::Null);
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    if let Some(metadata) = field(template, "metadata") {
        let metadata_path = path.child("metadata");
        errors.append(labels(
            string_map(metadata, "labels"),
            &metadata_path.child("labels"),
        ));
        errors.append(annotations(
            string_map(metadata, "annotations"),
            &metadata_path.child("annotations"),
        ));
    }
    let spec = field(template, "spec").unwrap_or(&Value::Null);
    errors.append(validate_spec(spec, &path.child("spec")));
    errors
}

impl Strategy for ResourceClaimTemplate {
    fn generation(&self) -> Generation {
        Generation::Untracked
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        if let Some(spec) = claim_spec_mut(object) {
            drop_disabled_fields(spec, None);
            default_spec(spec);
        }
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, old: &Value) {
        if let Some(spec) = claim_spec_mut(object) {
            drop_disabled_fields(spec, at(old, "spec/spec"));
            default_spec(spec);
        }
    }

    fn validate(&self, ctx: &Context<'_>, object: &Value) -> ErrorList {
        let claim_spec = at(object, "spec/spec").unwrap_or(&Value::Null);
        let mut errors = match admin_request(claim_spec) {
            Some(path) => {
                let namespace = at(object, "metadata/namespace").and_then(Value::as_str);
                authorize_admin_access(ctx.registry, namespace.unwrap_or_default(), &path)
            }
            None => ErrorList::new(),
        };
        errors.append(validate(object));
        errors
    }

    fn validate_update(&self, _ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let (spec, old_spec) = (field(object, "spec"), field(old, "spec"));
        if semantic_eq(spec, old_spec) {
            return ErrorList::new();
        }
        let mut errors = validate(object);
        errors.append(immutable(spec, old_spec, &Path::new("spec")));
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_claim_spec_is_validated_below_the_template() {
        let template = json!({"spec": {"spec": {"devices": {"requests": [{"name": "a"}]}}}});
        let errors = validate(&template);
        let shown: Vec<String> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(shown.len(), 1);
        assert!(shown[0].starts_with("spec.spec.devices.requests[0]: Required value"));
    }
}
