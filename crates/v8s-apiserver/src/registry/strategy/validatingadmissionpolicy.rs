use std::collections::BTreeSet;

use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;
use v8s_cel::ResultType;

use super::access::{default_to, existing_mut, field, list, opt_string, remove, string};
use super::admission_params::authorize_param_kind;
use super::admissionregistration::{
    ExpressionUse, Options, default_match_resources, installed_expression_check, param_kind_cell,
    policy_update_options, validate_policy_matching, validate_variables,
};
use super::apimachinery::qualified_name;
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy, conditions};

const REASONS: [&str; 3] = ["Forbidden", "Invalid", "RequestEntityTooLarge"];
const MAX_AUDIT_ANNOTATIONS: usize = 20;
const MAX_VALUE_EXPRESSION_LENGTH: usize = 5 * 1024;

pub struct ValidatingAdmissionPolicy;

fn has_line_breaks(text: &str) -> bool {
    text.contains(['\n', '\r'])
}

fn validate_validation(
    validation: &Value,
    options: &Options<'_>,
    variables: &[(&str, ResultType)],
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let expression = string(validation, "expression");
    let expression_path = path.child("expression");
    if expression.trim().is_empty() {
        errors.push(Error::required(
            &expression_path,
            "expression is not specified",
        ));
    } else {
        let usage = ExpressionUse::Validation;
        errors.append(options.compile(usage, variables, expression, &expression_path));
    }
    let message_expression = string(validation, "messageExpression");
    let message_expression_path = path.child("messageExpression");
    if message_expression.trim().is_empty() {
        if !message_expression.is_empty() {
            let detail = "must be non-empty if specified";
            errors.push(Error::invalid(
                &message_expression_path,
                message_expression,
                detail,
            ));
        }
    } else {
        let usage = ExpressionUse::MessageExpression;
        let path = &message_expression_path;
        errors.append(options.compile(usage, variables, message_expression, path));
    }
    let message = string(validation, "message");
    if !message.is_empty() && message.trim().is_empty() {
        let detail = "must be non-empty if specified";
        errors.push(Error::invalid(&path.child("message"), message, detail));
    } else if has_line_breaks(message.trim()) {
        let detail = "must not contain line breaks";
        errors.push(Error::invalid(&path.child("message"), message, detail));
    }
    if let Some(reason) = opt_string(validation, "reason")
        && !REASONS.contains(&reason)
    {
        errors.push(Error::not_supported(
            &path.child("reason"),
            reason,
            &REASONS,
        ));
    }
    errors
}

fn validate_audit_annotation(
    policy: &str,
    annotation: &Value,
    options: &Options<'_>,
    variables: &[(&str, ResultType)],
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let key = string(annotation, "key");
    if policy.is_empty() {
        let detail = "requires metadata.name be non-empty";
        errors.push(Error::invalid(&path.child("key"), key, detail));
    } else {
        errors.append(qualified_name(
            &format!("{policy}/{key}"),
            &path.child("key"),
        ));
    }
    let expression = string(annotation, "valueExpression");
    let expression_path = path.child("valueExpression");
    if expression.trim().is_empty() {
        errors.push(Error::required(
            &expression_path,
            "valueExpression is not specified",
        ));
    } else if expression.trim().len() > MAX_VALUE_EXPRESSION_LENGTH {
        let detail = format!("must not exceed {MAX_VALUE_EXPRESSION_LENGTH} bytes in length");
        errors.push(Error::required(&expression_path, detail));
    } else {
        let usage = ExpressionUse::AuditAnnotation;
        errors.append(options.compile(usage, variables, expression, &expression_path));
    }
    errors
}

fn validate(object: &Value, options: &Options<'_>) -> ErrorList {
    let path = Path::new("spec");
    let spec = object.get("spec").unwrap_or(&Value::Null);
    let policy = object
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut errors = ErrorList::new();
    let options = validate_policy_matching(spec, options, &path, false, &mut errors);
    let variables = validate_variables(spec, &options, &path, &mut errors);
    let (validations, annotations) = (list(spec, "validations"), list(spec, "auditAnnotations"));
    if validations.is_empty() && annotations.is_empty() {
        let detail = "validations or auditAnnotations must contain at least one item";
        errors.push(Error::required(&path.child("validations"), detail));
        errors.push(Error::required(&path.child("auditAnnotations"), detail));
        return errors;
    }
    for (i, validation) in validations.iter().enumerate() {
        let path = path.child("validations").index(i);
        errors.append(validate_validation(validation, &options, &variables, &path));
    }
    let annotations_path = path.child("auditAnnotations");
    if annotations.len() > MAX_AUDIT_ANNOTATIONS {
        let detail = format!("must not have more than {MAX_AUDIT_ANNOTATIONS} auditAnnotations");
        let shown = BadValue::Json(Value::Array(annotations.to_vec()));
        errors.push(Error::invalid(&annotations_path, shown, detail));
    }
    let mut keys = BTreeSet::new();
    for (i, annotation) in annotations.iter().enumerate() {
        let path = annotations_path.index(i);
        errors.append(validate_audit_annotation(
            policy, annotation, &options, &variables, &path,
        ));
        let key = string(annotation, "key");
        if !keys.insert(key) {
            errors.push(Error::duplicate(&path.child("key"), key));
        }
    }
    errors
}

fn validate_status(object: &Value) -> ErrorList {
    let path = Path::new("status");
    let status = object.get("status").unwrap_or(&Value::Null);
    let mut errors = ErrorList::new();
    if let Some(checking) = field(status, "typeChecking") {
        let path = path.child("typeChecking").child("expressionWarnings");
        for (i, warning) in list(checking, "expressionWarnings").iter().enumerate() {
            let path = path.index(i);
            if string(warning, "warning").is_empty() {
                errors.push(Error::required(&path.child("warning"), ""));
            }
            if string(warning, "fieldRef").trim().is_empty() {
                errors.push(Error::required(&path.child("fieldRef"), ""));
            }
        }
    }
    errors.append(conditions::validate(
        list(status, "conditions"),
        &path.child("conditions"),
    ));
    errors
}

fn set_defaults(object: &mut Value) {
    if let Some(spec) = existing_mut(object, "spec") {
        default_to(spec, "failurePolicy", "Fail");
        default_match_resources(spec, "matchConstraints");
    }
}

impl Strategy for ValidatingAdmissionPolicy {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 4] = [
            NAME_COLUMN,
            Column::new(
                "Validations",
                "integer",
                "Validations indicates the number of validation rules defined in this \
                 configuration",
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
            list(spec, "validations").len().into(),
            param_kind_cell(spec).into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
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
        match ctx.subresource {
            Some("status") => validate_status(object),
            _ => {
                let errors = validate(object, &policy_update_options(object, old));
                if errors.is_empty() {
                    return authorize_param_kind(ctx, object, Some(old));
                }
                errors
            }
        }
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

    fn constraints() -> Value {
        json!({
            "matchPolicy": "Exact",
            "namespaceSelector": {},
            "objectSelector": {},
            "resourceRules": [{
                "operations": ["CREATE"], "apiGroups": ["a"], "apiVersions": ["a"],
                "resources": ["a"],
            }],
        })
    }

    fn policy(change: impl FnOnce(&mut Value)) -> Value {
        let mut object = json!({
            "metadata": {"name": "config"},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": constraints(),
                "validations": [{"expression": "object.x < 100"}],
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
        let label = v8s_api::meta::validation::is_dns1035_label("1bad").join(",");
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            ("minimal policy", policy(|_| {}), vec![]),
            (
                "no failure policy",
                policy(|spec| remove(spec, "failurePolicy")),
                vec!["spec.failurePolicy: Required value".into()],
            ),
            (
                "unknown failure policy",
                policy(|spec| spec["failurePolicy"] = json!("other")),
                vec![
                    "spec.failurePolicy: Unsupported value: \"other\": supported values: \
                     \"Fail\", \"Ignore\""
                        .into(),
                ],
            ),
            (
                "no match constraints",
                policy(|spec| remove(spec, "matchConstraints")),
                vec!["spec.matchConstraints: Required value".into()],
            ),
            (
                "match constraints without rules, policy and selectors",
                policy(|spec| spec["matchConstraints"] = json!({})),
                vec![
                    "spec.matchConstraints.matchPolicy: Required value".into(),
                    "spec.matchConstraints.namespaceSelector: Required value".into(),
                    "spec.matchConstraints.objectSelector: Required value".into(),
                    "spec.matchConstraints.resourceRules: Required value".into(),
                ],
            ),
            (
                "unknown match policy",
                policy(|spec| spec["matchConstraints"]["matchPolicy"] = json!("other")),
                vec![
                    "spec.matchConstraints.matchPolicy: Unsupported value: \"other\": supported \
                     values: \"Equivalent\", \"Exact\""
                        .into(),
                ],
            ),
            (
                "resource names that repeat or are no path segment",
                policy(|spec| {
                    spec["matchConstraints"]["resourceRules"][0]["resourceNames"] =
                        json!(["a", "a", "b/c"]);
                }),
                vec![
                    "spec.matchConstraints.resourceRules[0].resourceNames[1]: Duplicate value: \
                     \"a\""
                        .into(),
                    "spec.matchConstraints.resourceRules[0].resourceNames[2]: Invalid value: \
                     \"b/c\": may not contain '/'"
                        .into(),
                ],
            ),
            (
                "exclude rule without operations",
                policy(|spec| {
                    let mut rule = constraints()["resourceRules"][0].clone();
                    rule["operations"] = json!([]);
                    spec["matchConstraints"]["excludeResourceRules"] = json!([rule]);
                }),
                vec![
                    "spec.matchConstraints.excludeResourceRules[0].operations: Required value"
                        .into(),
                ],
            ),
            (
                "neither validations nor audit annotations",
                policy(|spec| remove(spec, "validations")),
                vec![
                    "spec.validations: Required value: validations or auditAnnotations must \
                     contain at least one item"
                        .into(),
                    "spec.auditAnnotations: Required value: validations or auditAnnotations \
                     must contain at least one item"
                        .into(),
                ],
            ),
            (
                "audit annotations alone",
                policy(|spec| {
                    remove(spec, "validations");
                    spec["auditAnnotations"] = json!([{"key": "k", "valueExpression": "'v'"}]);
                }),
                vec![],
            ),
            (
                "validation without expression",
                policy(|spec| spec["validations"] = json!([{"expression": " "}])),
                vec![
                    "spec.validations[0].expression: Required value: expression is not specified"
                        .into(),
                ],
            ),
            (
                "blank message and message expression",
                policy(|spec| {
                    spec["validations"][0]["message"] = json!(" ");
                    spec["validations"][0]["messageExpression"] = json!(" ");
                }),
                vec![
                    "spec.validations[0].messageExpression: Invalid value: \" \": must be \
                     non-empty if specified"
                        .into(),
                    "spec.validations[0].message: Invalid value: \" \": must be non-empty if \
                     specified"
                        .into(),
                ],
            ),
            (
                "message with a line break",
                policy(|spec| spec["validations"][0]["message"] = json!("first\nsecond")),
                vec![
                    "spec.validations[0].message: Invalid value: \"first\\nsecond\": must not \
                     contain line breaks"
                        .into(),
                ],
            ),
            (
                "unknown reason",
                policy(|spec| spec["validations"][0]["reason"] = json!("other")),
                vec![
                    "spec.validations[0].reason: Unsupported value: \"other\": supported \
                     values: \"Forbidden\", \"Invalid\", \"RequestEntityTooLarge\""
                        .into(),
                ],
            ),
            (
                "a reason the plugin knows and validation does not",
                policy(|spec| spec["validations"][0]["reason"] = json!("Unauthorized")),
                vec![
                    "spec.validations[0].reason: Unsupported value: \"Unauthorized\": \
                     supported values: \"Forbidden\", \"Invalid\", \"RequestEntityTooLarge\""
                        .into(),
                ],
            ),
            (
                "parameter kind without version and kind",
                policy(|spec| spec["paramKind"] = json!({})),
                vec![
                    "spec.paramKind.apiVersion: Required value".into(),
                    "spec.paramKind.kind: Required value".into(),
                ],
            ),
            (
                "parameter kind with a malformed version and kind",
                policy(|spec| spec["paramKind"] = json!({"apiVersion": "a/b/c", "kind": "1bad"})),
                vec![
                    "spec.paramKind.apiVersion: Invalid value: \"a/b/c\": unexpected \
                     GroupVersion string: a/b/c"
                        .into(),
                    format!(
                        "spec.paramKind.kind: Invalid value: \"1bad\": may have mixed case, but \
                         should otherwise match: {label}"
                    ),
                ],
            ),
            (
                "parameter kind with a group and no version",
                policy(|spec| {
                    spec["paramKind"] = json!({"apiVersion": "rules/", "kind": "Params"});
                }),
                vec![
                    "spec.paramKind.apiVersion: Invalid value: \"rules/\": version must be \
                     specified"
                        .into(),
                ],
            ),
            (
                "parameter kind",
                policy(|spec| {
                    spec["paramKind"] =
                        json!({"apiVersion": "rules.example.com/v1", "kind": "Params"});
                }),
                vec![],
            ),
            (
                "variables without name or expression, and with a reserved name",
                policy(|spec| {
                    spec["variables"] = json!([{}, {"name": "namespace", "expression": "1"}]);
                }),
                vec![
                    "spec.variables[0].name: Required value: name is not specified".into(),
                    "spec.variables[0].expression: Required value: expression is not specified"
                        .into(),
                    "spec.variables[1].name: Invalid value: \"namespace\": must be a valid CEL \
                     identifier"
                        .into(),
                ],
            ),
            (
                "audit annotation without value, with a repeated key",
                policy(|spec| {
                    spec["auditAnnotations"] = json!([
                        {"key": "k", "valueExpression": "'v'"},
                        {"key": "k", "valueExpression": " "},
                    ]);
                }),
                vec![
                    "spec.auditAnnotations[1].valueExpression: Required value: valueExpression \
                     is not specified"
                        .into(),
                    "spec.auditAnnotations[1].key: Duplicate value: \"k\"".into(),
                ],
            ),
            (
                "audit annotation value that is too long",
                policy(|spec| {
                    let value = "x".repeat(MAX_VALUE_EXPRESSION_LENGTH + 1);
                    spec["auditAnnotations"] = json!([{"key": "k", "valueExpression": value}]);
                }),
                vec![
                    "spec.auditAnnotations[0].valueExpression: Required value: must not exceed \
                     5120 bytes in length"
                        .into(),
                ],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(create(&object), expected, "{name}");
        }
    }

    #[test]
    fn audit_annotation_keys_and_count() {
        let annotations = |count: usize| {
            policy(|spec| {
                spec["auditAnnotations"] = (0..count)
                    .map(|i| json!({"key": format!("k{i}"), "valueExpression": "'v'"}))
                    .collect();
            })
        };
        assert_eq!(create(&annotations(20)), [""; 0]);
        let found = create(&annotations(21));
        assert_eq!(found.len(), 1);
        assert!(found[0].ends_with(": must not have more than 20 auditAnnotations"));

        let bad_key = policy(|spec| {
            spec["auditAnnotations"] = json!([{"key": "a/b", "valueExpression": "'v'"}]);
        });
        let found = create(&bad_key);
        assert_eq!(found.len(), 1);
        assert!(
            found[0].starts_with("spec.auditAnnotations[0].key: Invalid value: \"config/a/b\"")
        );

        let mut unnamed = annotations(1);
        unnamed["metadata"] = json!({});
        assert_eq!(
            create(&unnamed),
            [
                "spec.auditAnnotations[0].key: Invalid value: \"k0\": requires metadata.name be \
              non-empty"
            ]
        );
    }

    fn record(site: &ExpressionSite<'_>, expression: &str) -> Result<ResultType, ExpressionError> {
        let variables: Vec<&str> = site.variables.iter().map(|(name, _)| *name).collect();
        let seen = format!(
            "{:?} params={} variables={:?} stored={}",
            site.usage, site.has_params, variables, site.stored
        );
        match expression {
            "required" => Err(ExpressionError::Required(seen)),
            "ok" => Ok(ResultType::default()),
            _ => Err(ExpressionError::Invalid(seen)),
        }
    }

    #[test]
    fn expressions_go_through_the_check_with_their_site() {
        let object = policy(|spec| {
            spec["paramKind"] = json!({"apiVersion": "v1", "kind": "ConfigMap"});
            spec["matchConditions"] = json!([{"name": "m", "expression": "c"}]);
            spec["variables"] = json!([
                {"name": "first", "expression": "v1"},
                {"name": "second", "expression": "v2"},
            ]);
            spec["validations"] = json!([{"expression": "required", "messageExpression": "m"}]);
            spec["auditAnnotations"] = json!([{"key": "k", "valueExpression": "a"}]);
        });
        let options = Options {
            check: Some(record),
            ..Options::default()
        };
        assert_eq!(
            texts(&validate(&object, &options)),
            [
                "spec.matchConditions[0].expression: Invalid value: \"c\": MatchCondition \
                 params=true variables=[] stored=false",
                "spec.variables[0].expression: Invalid value: \"v1\": Variable params=true \
                 variables=[] stored=false",
                "spec.variables[1].expression: Invalid value: \"v2\": Variable params=true \
                 variables=[\"first\"] stored=false",
                "spec.validations[0].expression: Required value: Validation params=true \
                 variables=[\"first\", \"second\"] stored=false",
                "spec.validations[0].messageExpression: Invalid value: \"m\": \
                 MessageExpression params=true variables=[\"first\", \"second\"] stored=false",
                "spec.auditAnnotations[0].valueExpression: Invalid value: \"a\": \
                 AuditAnnotation params=true variables=[\"first\", \"second\"] stored=false",
            ]
        );

        let mut changed = object.clone();
        changed["spec"]["validations"][0]["expression"] = "other".into();
        let mut options = policy_update_options(&changed, &object);
        options.check = Some(record);
        assert!(options.ignore_match_conditions);
        let found = texts(&validate(&changed, &options));
        assert_eq!(found.len(), 5);
        assert!(
            found[2]
                .ends_with("Validation params=true variables=[\"first\", \"second\"] stored=false")
        );
        assert!(found[3].ends_with("stored=true"));
        assert!(found[4].ends_with("stored=true"));
    }

    #[test]
    fn status_table() {
        let status = |status: Value| {
            let mut object = policy(|_| {});
            object["status"] = status;
            texts(&validate_status(&object))
        };
        assert_eq!(status(json!({})), [""; 0]);
        assert_eq!(
            status(json!({"typeChecking": {"expressionWarnings": [
                {"fieldRef": "spec.validations[0].expression", "warning": "w"},
                {"fieldRef": " ", "warning": ""},
            ]}})),
            [
                "status.typeChecking.expressionWarnings[1].warning: Required value",
                "status.typeChecking.expressionWarnings[1].fieldRef: Required value",
            ]
        );
        assert_eq!(
            status(json!({"conditions": [{"type": "a"}]})).len(),
            3,
            "status, lastTransitionTime and reason are required"
        );
    }

    #[tokio::test]
    async fn defaults_are_applied_and_status_has_its_own_path() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            GROUP,
            "v1",
            "validatingadmissionpolicies",
        ));
        let user = system_user("test");
        let options = WriteOptions::default();
        let body = policy(|spec| {
            remove(spec, "failurePolicy");
            spec["matchConstraints"] = json!({"resourceRules": constraints()["resourceRules"]});
        });
        let created = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let mut object: Value = serde_json::from_slice(&created.object).unwrap();
        assert_eq!(object["spec"]["failurePolicy"], "Fail");
        let mut defaulted = constraints();
        defaulted["matchPolicy"] = "Equivalent".into();
        defaulted["resourceRules"][0]["scope"] = "*".into();
        assert_eq!(object["spec"]["matchConstraints"], defaulted);
        assert_eq!(
            ValidatingAdmissionPolicy.cells(&object),
            [json!(1), json!("<unset>")]
        );

        object["status"] = json!({"typeChecking": {"expressionWarnings": [{"warning": "w"}]}});
        let target = scope.object("config").subresource("status");
        let refused = registry
            .update(&user, &target, object.to_string().as_bytes(), &options)
            .await
            .unwrap_err();
        assert!(
            refused
                .message
                .contains("expressionWarnings[0].fieldRef: Required value")
        );
        object["status"]["typeChecking"]["expressionWarnings"][0]["fieldRef"] =
            "spec.validations[0].expression".into();
        registry
            .update(&user, &target, object.to_string().as_bytes(), &options)
            .await
            .unwrap();
    }
}
