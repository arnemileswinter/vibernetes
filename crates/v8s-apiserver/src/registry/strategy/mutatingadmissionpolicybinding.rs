use v8s_api::ident::GroupVersionResource;
use v8s_api::status::field::{ErrorList, Path};
use v8s_api::value::Value;

use super::access::field;
use super::admission_params::authorize_param_ref;
use super::admissionregistration::{
    GROUP, validate_match_resources, validate_mutating_operations, validate_param_ref,
    validate_policy_name,
};
use super::validatingadmissionpolicybinding::{COLUMNS, cells, set_defaults};
use super::{Column, Context, Strategy};

pub struct MutatingAdmissionPolicyBinding;

fn validate(object: &Value) -> ErrorList {
    let path = Path::new("spec");
    let spec = object.get("spec").unwrap_or(&Value::Null);
    let mut errors = validate_policy_name(spec, &path, true);
    if let Some(reference) = field(spec, "paramRef") {
        errors.append(validate_param_ref(reference, &path.child("paramRef")));
    }
    if let Some(resources) = field(spec, "matchResources") {
        let path = path.child("matchResources");
        errors.append(validate_match_resources(resources, &path));
        errors.append(validate_mutating_operations(resources, &path));
    }
    errors
}

static POLICIES: GroupVersionResource =
    GroupVersionResource::from_static(GROUP, "v1", "mutatingadmissionpolicies");

impl Strategy for MutatingAdmissionPolicyBinding {
    fn columns(&self) -> &'static [Column] {
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        cells(object)
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        set_defaults(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
    }

    fn validate(&self, ctx: &Context<'_>, object: &Value) -> ErrorList {
        let errors = validate(object);
        if errors.is_empty() {
            return authorize_param_ref(ctx, object, None, &POLICIES);
        }
        errors
    }

    fn validate_api_name(&self, name: &str) -> ErrorList {
        super::admissionregistration::validate_api_name(name)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let errors = validate(object);
        if errors.is_empty() {
            return authorize_param_ref(ctx, object, Some(old), &POLICIES);
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::super::admissionregistration::GROUP;
    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    fn binding(change: impl FnOnce(&mut Value)) -> Value {
        let mut object = json!({
            "metadata": {"name": "binding"},
            "spec": {
                "policyName": "sidecar-policy.example.com",
                "paramRef": {"name": "xyz", "parameterNotFoundAction": "Deny"},
            },
        });
        change(&mut object["spec"]);
        object
    }

    fn texts(object: &Value) -> Vec<String> {
        validate(object).iter().map(ToString::to_string).collect()
    }

    fn resources(operations: &[&str]) -> Value {
        json!({
            "matchPolicy": "Exact", "namespaceSelector": {}, "objectSelector": {},
            "resourceRules": [{
                "operations": operations, "apiGroups": ["a"], "apiVersions": ["a"],
                "resources": ["a"],
            }],
        })
    }

    #[test]
    fn spec_table() {
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            ("minimal binding", binding(|_| {}), vec![]),
            (
                "no policy name",
                binding(|spec| spec["policyName"] = json!("")),
                vec!["spec.policyName: Required value".into()],
            ),
            (
                "parameter reference without name, selector and action",
                binding(|spec| spec["paramRef"] = json!({})),
                vec![
                    "spec.paramRef: Required value: one of name or selector must be specified"
                        .into(),
                    "spec.paramRef.parameterNotFoundAction: Required value".into(),
                ],
            ),
            (
                "match resources",
                binding(|spec| spec["matchResources"] = resources(&["CREATE", "UPDATE"])),
                vec![],
            ),
            (
                "matching deletions",
                binding(|spec| spec["matchResources"] = resources(&["DELETE"])),
                vec![
                    "spec.matchResources.resourceRules.operations: Unsupported value: \
                     \"DELETE\": supported values: \"*\", \"CONNECT\", \"CREATE\", \"UPDATE\""
                        .into(),
                ],
            ),
            (
                "unknown operation",
                binding(|spec| spec["matchResources"] = resources(&["PATCH"])),
                vec![
                    "spec.matchResources.resourceRules[0].operations[0]: Unsupported value: \
                     \"PATCH\": supported values: \"*\", \"CONNECT\", \"CREATE\", \"DELETE\", \
                     \"UPDATE\""
                        .into(),
                    "spec.matchResources.resourceRules.operations: Unsupported value: \
                     \"PATCH\": supported values: \"*\", \"CONNECT\", \"CREATE\", \"UPDATE\""
                        .into(),
                ],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(texts(&object), expected, "{name}");
        }
    }

    #[tokio::test]
    async fn match_resources_are_defaulted() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            GROUP,
            "v1",
            "mutatingadmissionpolicybindings",
        ));
        let body = binding(|spec| {
            let mut resources = resources(&["CREATE"]);
            resources.as_object_mut().unwrap().remove("objectSelector");
            spec["matchResources"] = resources;
        });
        let created = registry
            .create(
                &system_user("test"),
                &scope,
                body.to_string().as_bytes(),
                &WriteOptions::default(),
            )
            .await
            .unwrap();
        let object: Value = serde_json::from_slice(&created.object).unwrap();
        assert_eq!(
            object["spec"]["matchResources"]["objectSelector"],
            json!({})
        );
        assert_eq!(
            object["spec"]["matchResources"]["resourceRules"][0]["scope"],
            "*"
        );
        assert_eq!(
            MutatingAdmissionPolicyBinding.cells(&object),
            [json!("sidecar-policy.example.com"), json!("*/xyz")]
        );
    }
}
