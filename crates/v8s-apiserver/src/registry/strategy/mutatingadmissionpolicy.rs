use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;
use v8s_cel::ResultType;

use super::access::{default_to, existing_mut, field, list, string};
use super::admission_params::authorize_param_kind;
use super::admissionregistration::{
    ExpressionUse, Options, REINVOCATION_POLICIES, default_match_resources,
    installed_expression_check, param_kind_cell, policy_update_options, validate_policy_matching,
    validate_variables,
};
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};

const PATCH_TYPES: [&str; 2] = ["ApplyConfiguration", "JSONPatch"];

pub struct MutatingAdmissionPolicy;

fn validate_mutation(
    mutation: &Value,
    options: &Options<'_>,
    variables: &[(&str, ResultType)],
    path: &Path,
) -> ErrorList {
    const MEMBERS: [(&str, &str, ExpressionUse); 2] = [
        ("JSONPatch", "jsonPatch", ExpressionUse::JsonPatch),
        (
            "ApplyConfiguration",
            "applyConfiguration",
            ExpressionUse::ApplyConfiguration,
        ),
    ];
    let patch_type = string(mutation, "patchType");
    if patch_type.is_empty() {
        return Error::required(&path.child("patchType"), "").into();
    }
    if !PATCH_TYPES.contains(&patch_type) {
        return Error::not_supported(&path.child("patchType"), patch_type, &PATCH_TYPES).into();
    }
    let mut errors = ErrorList::new();
    for (kind, member, usage) in MEMBERS {
        let member_path = path.child(member);
        match field(mutation, member) {
            Some(_) if kind != patch_type => {
                let detail = format!("must not be specified when patchType is {patch_type}");
                errors.push(Error::invalid(
                    &member_path,
                    format!("{{{member}}}"),
                    detail,
                ));
            }
            Some(patch) => {
                let expression = string(patch, "expression").trim();
                let path = member_path.child("expression");
                if expression.is_empty() {
                    errors.push(Error::required(&path, ""));
                } else {
                    errors.append(options.compile(usage, variables, expression, &path));
                }
            }
            None if kind == patch_type => {
                let detail = format!("must be specified when patchType is {patch_type}");
                errors.push(Error::required(&member_path, detail));
            }
            None => {}
        }
    }
    errors
}

fn validate(object: &Value, options: &Options<'_>) -> ErrorList {
    let path = Path::new("spec");
    let spec = object.get("spec").unwrap_or(&Value::Null);
    let mut errors = ErrorList::new();
    let options = validate_policy_matching(spec, options, &path, true, &mut errors);
    let variables = validate_variables(spec, &options, &path, &mut errors);
    let mutations = list(spec, "mutations");
    if mutations.is_empty() {
        let detail = "mutations must contain at least one item";
        errors.push(Error::required(&path.child("mutations"), detail));
    }
    for (i, mutation) in mutations.iter().enumerate() {
        let path = path.child("mutations").index(i);
        errors.append(validate_mutation(mutation, &options, &variables, &path));
    }
    let policy_path = path.child("reinvocationPolicy");
    match string(spec, "reinvocationPolicy") {
        "" => errors.push(Error::required(&policy_path, "")),
        policy if !REINVOCATION_POLICIES.contains(&policy) => {
            errors.push(Error::not_supported(
                &policy_path,
                policy,
                &REINVOCATION_POLICIES,
            ));
        }
        _ => {}
    }
    errors
}

fn set_defaults(object: &mut Value) {
    if let Some(spec) = existing_mut(object, "spec") {
        default_to(spec, "failurePolicy", "Fail");
        default_match_resources(spec, "matchConstraints");
    }
}

impl Strategy for MutatingAdmissionPolicy {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 4] = [
            NAME_COLUMN,
            Column::new(
                "Mutations",
                "integer",
                "Mutation indicates the number of mutations rules defined in this configuration",
            ),
            Column::new(
                "ParamKind",
                "string",
                "ParamKind specifies the kind of resources used to parameterize this policy",
            ),
            AGE_COLUMN,
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let spec = object.get("spec").unwrap_or(&Value::Null);
        vec![
            list(spec, "mutations").len().into(),
            param_kind_cell(spec).into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        set_defaults(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
    }

    fn validate(&self, ctx: &Context<'_>, object: &Value) -> ErrorList {
        let options = Options {
            check: installed_expression_check(),
            ..Options::default()
        };
        let errors = validate(object, &options);
        if errors.is_empty() {
            return authorize_param_kind(ctx, object, None);
        }
        errors
    }

    fn validate_api_name(&self, name: &str) -> ErrorList {
        super::admissionregistration::validate_api_name(name)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, old: &Value) -> ErrorList {
        let errors = validate(object, &policy_update_options(object, old));
        if errors.is_empty() {
            return authorize_param_kind(ctx, object, Some(old));
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::super::admissionregistration::{ExpressionError, ExpressionSite, GROUP};
    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    fn policy(change: impl FnOnce(&mut Value)) -> Value {
        let mut object = json!({
            "metadata": {"name": "config"},
            "spec": {
                "failurePolicy": "Fail",
                "reinvocationPolicy": "Never",
                "matchConstraints": {
                    "matchPolicy": "Exact",
                    "namespaceSelector": {},
                    "objectSelector": {},
                    "resourceRules": [{
                        "operations": ["CREATE"], "apiGroups": ["a"], "apiVersions": ["a"],
                        "resources": ["a"],
                    }],
                },
                "mutations": [{
                    "patchType": "ApplyConfiguration",
                    "applyConfiguration": {"expression": "Object{}"},
                }],
            },
        });
        change(&mut object["spec"]);
        object
    }

    fn texts(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    fn create(object: &Value) -> Vec<String> {
        texts(&validate(object, &Options::default()))
    }

    #[test]
    fn spec_table() {
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            ("minimal policy", policy(|_| {}), vec![]),
            (
                "no failure and reinvocation policy",
                policy(|spec| {
                    let spec = spec.as_object_mut().unwrap();
                    spec.remove("failurePolicy");
                    spec.remove("reinvocationPolicy");
                }),
                vec![
                    "spec.failurePolicy: Required value".into(),
                    "spec.reinvocationPolicy: Required value".into(),
                ],
            ),
            (
                "unknown reinvocation policy",
                policy(|spec| spec["reinvocationPolicy"] = json!("other")),
                vec![
                    "spec.reinvocationPolicy: Unsupported value: \"other\": supported values: \
                     \"IfNeeded\", \"Never\""
                        .into(),
                ],
            ),
            (
                "no match constraints",
                policy(|spec| {
                    spec.as_object_mut().unwrap().remove("matchConstraints");
                }),
                vec!["spec.matchConstraints: Required value".into()],
            ),
            (
                "matching deletions",
                policy(|spec| {
                    spec["matchConstraints"]["resourceRules"][0]["operations"] =
                        json!(["CREATE", "DELETE"]);
                }),
                vec![
                    "spec.matchConstraints.resourceRules.operations: Unsupported value: \
                     \"DELETE\": supported values: \"*\", \"CONNECT\", \"CREATE\", \"UPDATE\""
                        .into(),
                ],
            ),
            (
                "no mutations",
                policy(|spec| spec["mutations"] = json!([])),
                vec![
                    "spec.mutations: Required value: mutations must contain at least one item"
                        .into(),
                ],
            ),
            (
                "mutation without patch type",
                policy(|spec| spec["mutations"] = json!([{}])),
                vec!["spec.mutations[0].patchType: Required value".into()],
            ),
            (
                "unknown patch type",
                policy(|spec| spec["mutations"][0]["patchType"] = json!("other")),
                vec![
                    "spec.mutations[0].patchType: Unsupported value: \"other\": supported \
                     values: \"ApplyConfiguration\", \"JSONPatch\""
                        .into(),
                ],
            ),
            (
                "apply configuration without its member",
                policy(|spec| spec["mutations"] = json!([{"patchType": "ApplyConfiguration"}])),
                vec![
                    "spec.mutations[0].applyConfiguration: Required value: must be specified \
                     when patchType is ApplyConfiguration"
                        .into(),
                ],
            ),
            (
                "apply configuration with a JSON patch",
                policy(|spec| spec["mutations"][0]["jsonPatch"] = json!({"expression": "[]"})),
                vec![
                    "spec.mutations[0].jsonPatch: Invalid value: \"{jsonPatch}\": must not be \
                     specified when patchType is ApplyConfiguration"
                        .into(),
                ],
            ),
            (
                "JSON patch with an apply configuration and without its member",
                policy(|spec| spec["mutations"][0]["patchType"] = json!("JSONPatch")),
                vec![
                    "spec.mutations[0].jsonPatch: Required value: must be specified when \
                     patchType is JSONPatch"
                        .into(),
                    "spec.mutations[0].applyConfiguration: Invalid value: \
                     \"{applyConfiguration}\": must not be specified when patchType is JSONPatch"
                        .into(),
                ],
            ),
            (
                "blank expressions",
                policy(|spec| {
                    spec["mutations"] = json!([
                        {"patchType": "ApplyConfiguration", "applyConfiguration": {"expression": " "}},
                        {"patchType": "JSONPatch", "jsonPatch": {}},
                    ]);
                }),
                vec![
                    "spec.mutations[0].applyConfiguration.expression: Required value".into(),
                    "spec.mutations[1].jsonPatch.expression: Required value".into(),
                ],
            ),
            (
                "variable with a name that is no identifier",
                policy(|spec| spec["variables"] = json!([{"name": "4ever", "expression": "1"}])),
                vec![
                    "spec.variables[0].name: Invalid value: \"4ever\": must be a valid CEL \
                     identifier"
                        .into(),
                ],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(create(&object), expected, "{name}");
        }
    }

    fn record(site: &ExpressionSite<'_>, _expression: &str) -> Result<ResultType, ExpressionError> {
        let variables: Vec<&str> = site.variables.iter().map(|(name, _)| *name).collect();
        Err(ExpressionError::Invalid(format!(
            "{:?} params={} variables={:?} stored={}",
            site.usage, site.has_params, variables, site.stored
        )))
    }

    #[test]
    fn expressions_go_through_the_check_with_their_site() {
        let object = policy(|spec| {
            spec["variables"] = json!([{"name": "v", "expression": "1"}]);
            spec["mutations"] = json!([
                {"patchType": "ApplyConfiguration", "applyConfiguration": {"expression": " a "}},
                {"patchType": "JSONPatch", "jsonPatch": {"expression": "j"}},
            ]);
        });
        let mut options = policy_update_options(&object, &object);
        options.check = Some(record);
        assert_eq!(
            texts(&validate(&object, &options)),
            [
                "spec.variables[0].expression: Invalid value: \"1\": Variable params=false \
                 variables=[] stored=false",
                "spec.mutations[0].applyConfiguration.expression: Invalid value: \"a\": \
                 ApplyConfiguration params=false variables=[\"v\"] stored=false",
                "spec.mutations[1].jsonPatch.expression: Invalid value: \"j\": JsonPatch \
                 params=false variables=[\"v\"] stored=false",
            ]
        );
    }

    #[tokio::test]
    async fn defaults_are_applied() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            GROUP,
            "v1",
            "mutatingadmissionpolicies",
        ));
        let body = policy(|spec| {
            spec.as_object_mut().unwrap().remove("failurePolicy");
            spec["matchConstraints"]
                .as_object_mut()
                .unwrap()
                .remove("matchPolicy");
            spec["paramKind"] = json!({"apiVersion": "v1", "kind": "ConfigMap"});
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
        assert_eq!(object["spec"]["failurePolicy"], "Fail");
        assert_eq!(
            object["spec"]["matchConstraints"]["matchPolicy"],
            "Equivalent"
        );
        assert_eq!(
            object["spec"]["matchConstraints"]["resourceRules"][0]["scope"],
            "*"
        );
        assert_eq!(
            MutatingAdmissionPolicy.cells(&object),
            [json!(1), json!("v1/ConfigMap")]
        );
    }
}
