use std::collections::BTreeSet;

use v8s_api::ident::GroupVersionResource;
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{existing_mut, field, list, string, strings};
use super::admission_params::authorize_param_ref;
use super::admissionregistration::{
    GROUP, default_match_resources, param_ref_cell, validate_match_resources, validate_param_ref,
    validate_policy_name,
};
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};

const ACTIONS: [&str; 3] = ["Audit", "Deny", "Warn"];

pub struct ValidatingAdmissionPolicyBinding;

pub(super) const COLUMNS: [Column; 4] = [
    NAME_COLUMN,
    Column::new(
        "PolicyName",
        "string",
        "PolicyName indicates the policy definition which the policy binding binded to",
    ),
    Column::new(
        "ParamRef",
        "string",
        "ParamRef indicates the param resource which sets the configration param",
    ),
    AGE_COLUMN,
];

pub(super) fn cells(object: &Value) -> Vec<Value> {
    let spec = object.get("spec").unwrap_or(&Value::Null);
    vec![
        string(spec, "policyName").into(),
        param_ref_cell(spec).into(),
    ]
}

pub(super) fn set_defaults(object: &mut Value) {
    if let Some(spec) = existing_mut(object, "spec") {
        default_match_resources(spec, "matchResources");
    }
}

fn validate_actions(spec: &Value, path: &Path) -> ErrorList {
    let actions: Vec<&str> = strings(spec, "validationActions").collect();
    if actions.is_empty() {
        return Error::required(path, "").into();
    }
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, action) in actions.iter().enumerate() {
        if !ACTIONS.contains(action) {
            errors.push(Error::not_supported(&path.index(i), *action, &ACTIONS));
        }
        if !seen.insert(*action) {
            errors.push(Error::duplicate(&path.index(i), *action));
        }
    }
    if seen.contains("Deny") && seen.contains("Warn") {
        let shown = BadValue::Json(Value::Array(list(spec, "validationActions").to_vec()));
        let detail = "must not contain both Deny and Warn (repeating the same validation \
                      failure information in the API response and headers serves no purpose)";
        errors.push(Error::invalid(path, shown, detail));
    }
    errors
}

fn validate(object: &Value) -> ErrorList {
    let path = Path::new("spec");
    let spec = object.get("spec").unwrap_or(&Value::Null);
    let mut errors = validate_policy_name(spec, &path, true);
    if let Some(reference) = field(spec, "paramRef") {
        errors.append(validate_param_ref(reference, &path.child("paramRef")));
    }
    if let Some(resources) = field(spec, "matchResources") {
        errors.append(validate_match_resources(
            resources,
            &path.child("matchResources"),
        ));
    }
    errors.append(validate_actions(spec, &path.child("validationActions")));
    errors
}

static POLICIES: GroupVersionResource =
    GroupVersionResource::from_static(GROUP, "v1", "validatingadmissionpolicies");

impl Strategy for ValidatingAdmissionPolicyBinding {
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
                "policyName": "replicalimit-policy.example.com",
                "paramRef": {"name": "xyz", "parameterNotFoundAction": "Deny"},
                "validationActions": ["Deny"],
            },
        });
        change(&mut object["spec"]);
        object
    }

    fn texts(object: &Value) -> Vec<String> {
        validate(object).iter().map(ToString::to_string).collect()
    }

    #[test]
    fn spec_table() {
        let subdomain = v8s_api::meta::validation::name_is_dns_subdomain(
            "replicalimit-policy.example.com/",
            false,
        )
        .remove(0);
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            ("minimal binding", binding(|_| {}), vec![]),
            (
                "no policy name",
                binding(|spec| spec["policyName"] = json!("")),
                vec!["spec.policyName: Required value".into()],
            ),
            (
                "policy name that is no subdomain",
                binding(|spec| spec["policyName"] = json!("replicalimit-policy.example.com/")),
                vec![format!(
                    "spec.policyName: Invalid value: \"replicalimit-policy.example.com/\": \
                     {subdomain}"
                )],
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
                "parameter reference with name and selector",
                binding(|spec| spec["paramRef"]["selector"] = json!({})),
                vec![
                    "spec.paramRef.name: Forbidden: name and selector are mutually exclusive"
                        .into(),
                    "spec.paramRef.selector: Forbidden: name and selector are mutually exclusive"
                        .into(),
                ],
            ),
            (
                "parameter name that is no path segment",
                binding(|spec| spec["paramRef"]["name"] = json!("a/b")),
                vec!["spec.paramRef.name: Invalid value: \"a/b\": may not contain '/'".into()],
            ),
            (
                "unknown parameter-not-found action",
                binding(|spec| spec["paramRef"]["parameterNotFoundAction"] = json!("other")),
                vec![
                    "spec.paramRef.parameterNotFoundAction: Unsupported value: \"other\": \
                     supported values: \"Deny\", \"Allow\""
                        .into(),
                ],
            ),
            (
                "no validation actions",
                binding(|spec| spec["validationActions"] = json!([])),
                vec!["spec.validationActions: Required value".into()],
            ),
            (
                "unknown and repeated validation actions",
                binding(|spec| spec["validationActions"] = json!(["illegal", "Audit", "Audit"])),
                vec![
                    "spec.validationActions[0]: Unsupported value: \"illegal\": supported \
                     values: \"Audit\", \"Deny\", \"Warn\""
                        .into(),
                    "spec.validationActions[2]: Duplicate value: \"Audit\"".into(),
                ],
            ),
            (
                "deny and warn together",
                binding(|spec| spec["validationActions"] = json!(["Deny", "Warn"])),
                vec![
                    "spec.validationActions: Invalid value: [\"Deny\",\"Warn\"]: must not \
                     contain both Deny and Warn (repeating the same validation failure \
                     information in the API response and headers serves no purpose)"
                        .into(),
                ],
            ),
            (
                "match resources without policy and selectors",
                binding(|spec| spec["matchResources"] = json!({})),
                vec![
                    "spec.matchResources.matchPolicy: Required value".into(),
                    "spec.matchResources.namespaceSelector: Required value".into(),
                    "spec.matchResources.objectSelector: Required value".into(),
                ],
            ),
            (
                "match resources with a rule lacking resources",
                binding(|spec| {
                    spec["matchResources"] = json!({
                        "matchPolicy": "Exact", "namespaceSelector": {}, "objectSelector": {},
                        "resourceRules": [{
                            "operations": ["CREATE"], "apiGroups": ["a"], "apiVersions": ["a"],
                        }],
                    });
                }),
                vec!["spec.matchResources.resourceRules[0].resources: Required value".into()],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(texts(&object), expected, "{name}");
        }
    }

    #[test]
    fn cells_show_policy_and_parameters() {
        let shown = |change: fn(&mut Value)| cells(&binding(change))[1].clone();
        assert_eq!(shown(|_| {}), "*/xyz");
        assert_eq!(
            shown(|spec| spec["paramRef"]["namespace"] = json!("ns")),
            "ns/xyz"
        );
        assert_eq!(shown(remove_param), "<unset>");
        assert_eq!(
            shown(|spec| spec["paramRef"] = json!({"selector": {"matchLabels": {"a": "b"}}})),
            "{\"matchLabels\":{\"a\":\"b\"}}"
        );
    }

    fn remove_param(spec: &mut Value) {
        spec.as_object_mut().unwrap().remove("paramRef");
    }

    #[tokio::test]
    async fn match_resources_are_defaulted() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            GROUP,
            "v1",
            "validatingadmissionpolicybindings",
        ));
        let body = binding(|spec| spec["matchResources"] = json!({}));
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
            object["spec"]["matchResources"],
            json!({"matchPolicy": "Equivalent", "namespaceSelector": {}, "objectSelector": {}})
        );
    }
}
