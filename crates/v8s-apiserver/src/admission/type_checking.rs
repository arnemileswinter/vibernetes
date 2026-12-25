//! Type checking of the expressions of a ValidatingAdmissionPolicy against the schemas
//! of the kinds its rules name. What it finds are warnings for the policy's status:
//! the policy is enforced either way.

use std::sync::Arc;

use v8s_api::ident::{GroupVersionKind, GroupVersionResource, parse_api_version};
use v8s_api::value::Value;
use v8s_cel::Type;

use super::policy::environment;
use crate::registry::{Catalog, ResourceInfo};

/// How many kinds the resources of one rule are checked against.
const MAX_TYPES_TO_CHECK: usize = 10;

/// An expression that does not fit a kind the policy applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpressionWarning {
    /// The path of the expression in the policy, as `spec.validations[0].expression`.
    pub field_ref: String,
    pub warning: String,
}

fn strings<'a>(holder: &'a Value, field: &str) -> impl Iterator<Item = &'a str> {
    holder
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

/// The entries of a rule that name one thing each, sorted. None when one of them is a
/// wildcard: the rule then names no kinds that could be listed.
fn exact<'a>(rule: &'a Value, field: &str) -> Option<Vec<&'a str>> {
    let mut entries: Vec<&str> = strings(rule, field).collect();
    if entries.iter().any(|entry| entry.contains('*')) {
        return None;
    }
    entries.sort_unstable();
    Some(entries)
}

/// The served resources the policy's rules name without wildcards, by kind.
fn kinds(catalog: &Catalog, policy: &Value) -> Vec<Arc<ResourceInfo>> {
    let rules = policy
        .pointer("/spec/matchConstraints/resourceRules")
        .and_then(Value::as_array);
    let mut found: Vec<Arc<ResourceInfo>> = Vec::new();
    'rules: for rule in rules.into_iter().flatten() {
        let (Some(groups), Some(versions)) = (exact(rule, "apiGroups"), exact(rule, "apiVersions"))
        else {
            continue;
        };
        let mut resources: Vec<&str> = strings(rule, "resources")
            .filter(|resource| !resource.contains(['*', '/']))
            .collect();
        resources.sort_unstable();
        let mut count = 0;
        for group in &groups {
            for version in &versions {
                for resource in &resources {
                    let gvr = GroupVersionResource::new(*group, *version, *resource);
                    let Some(info) = catalog.get(&gvr) else {
                        continue;
                    };
                    if !found.iter().any(|known| known.gvk == info.gvk) {
                        found.push(info);
                    }
                    count += 1;
                    if count == MAX_TYPES_TO_CHECK {
                        break 'rules;
                    }
                }
            }
        }
    }
    found.sort_by(|a, b| a.gvk.cmp(&b.gvk));
    found
}

/// The served resource of the policy's `paramKind`, if it has one that is served.
fn param_kind(catalog: &Catalog, policy: &Value) -> Option<Arc<ResourceInfo>> {
    let kind = policy.pointer("/spec/paramKind")?;
    let (group, version) = parse_api_version(kind.get("apiVersion")?.as_str()?).ok()?;
    let gvk = GroupVersionKind::new(group, version, kind.get("kind")?.as_str()?);
    catalog.iter().find(|info| info.gvk == gvk)
}

/// The warnings for `status.typeChecking.expressionWarnings` of a policy: one for
/// every validation expression and message expression that does not compile against
/// the schema of a kind the policy's rules name.
#[must_use]
pub fn check_types(catalog: &Catalog, policy: &Value) -> Vec<ExpressionWarning> {
    let kinds = kinds(catalog, policy);
    let params = param_kind(catalog, policy);
    let variables: Vec<String> = policy
        .pointer("/spec/variables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|variable| Some(variable.get("name")?.as_str()?.to_owned()))
        .collect();
    let issues = |expression: &str| {
        let mut issues = Vec::new();
        for info in &kinds {
            let Some(schema) = info.schema() else {
                continue;
            };
            let mut env = environment(&variables, true, false)
                .escaped_names(true)
                .variable("object", Type::Schema(schema))
                .variable("oldObject", Type::Schema(schema));
            if let Some(schema) = params.as_ref().and_then(|params| params.schema()) {
                env = env.variable("params", Type::Schema(schema));
            }
            if let Err(error) = env.compile(expression) {
                issues.push(format!(
                    "{}/{}, Kind={}: compilation failed: {}\n",
                    info.gvk.group, info.gvk.version, info.gvk.kind, error.message
                ));
            }
        }
        issues.join("\n")
    };
    let validations = policy
        .pointer("/spec/validations")
        .and_then(Value::as_array);
    let mut warnings = Vec::new();
    for (index, validation) in validations.into_iter().flatten().enumerate() {
        for field in ["expression", "messageExpression"] {
            let expression = validation.get(field).and_then(Value::as_str).unwrap_or("");
            if expression.is_empty() {
                continue;
            }
            let warning = issues(expression);
            if !warning.is_empty() {
                warnings.push(ExpressionWarning {
                    field_ref: format!("spec.validations[{index}].{field}"),
                    warning,
                });
            }
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::admission::tests::Fixture;

    #[allow(
        clippy::needless_pass_by_value,
        reason = "the JSON built here borrows it"
    )]
    fn policy(spec: Value) -> Value {
        json!({"metadata": {"name": "p"}, "spec": spec})
    }

    #[allow(
        clippy::needless_pass_by_value,
        reason = "the JSON built here borrows it"
    )]
    fn of(resources: Value, validations: Value) -> Value {
        policy(json!({
            "matchConstraints": {"resourceRules": [{
                "operations": ["CREATE"],
                "apiGroups": ["apps"],
                "apiVersions": ["v1"],
                "resources": resources,
            }]},
            "validations": validations,
        }))
    }

    #[tokio::test]
    async fn an_expression_that_fits_the_kind_has_no_warning() {
        let f = Fixture::new(Vec::new()).await;
        let policy = of(
            json!(["deployments"]),
            json!([{"expression": "object.spec.replicas <= 5"}]),
        );
        assert_eq!(check_types(f.registry.catalog(), &policy), []);
    }

    #[tokio::test]
    async fn an_unknown_field_is_a_warning_naming_kind_and_expression() {
        let f = Fixture::new(Vec::new()).await;
        let policy = of(
            json!(["deployments", "statefulsets"]),
            json!([
                {"expression": "object.spec.replicas <= 5"},
                {
                    "expression": "object.spec.strategy.type != 'Recreate'",
                    "messageExpression": "object.spec.nonsense",
                },
            ]),
        );
        let warnings = check_types(f.registry.catalog(), &policy);
        let refs: Vec<&str> = warnings.iter().map(|w| w.field_ref.as_str()).collect();
        assert_eq!(
            refs,
            [
                "spec.validations[1].expression",
                "spec.validations[1].messageExpression"
            ]
        );
        // Deployments have a strategy, StatefulSets do not.
        assert!(
            warnings[0]
                .warning
                .starts_with("apps/v1, Kind=StatefulSet: compilation failed: ERROR: <input>:1:"),
            "{}",
            warnings[0].warning
        );
        assert!(
            warnings[0].warning.contains("undefined field 'strategy'"),
            "{}",
            warnings[0].warning
        );
        assert!(!warnings[0].warning.contains("Kind=Deployment"));
        assert!(warnings[1].warning.contains("Kind=Deployment"));
        assert!(warnings[1].warning.contains("Kind=StatefulSet"));
    }

    #[tokio::test]
    async fn a_field_is_known_by_its_escaped_name() {
        let f = Fixture::new(Vec::new()).await;
        let schema = "object.spec.versions[0].schema.openAPIV3Schema";
        let policy = policy(json!({
            "matchConstraints": {"resourceRules": [{
                "operations": ["CREATE"],
                "apiGroups": ["apiextensions.k8s.io"],
                "apiVersions": ["v1"],
                "resources": ["customresourcedefinitions"],
            }]},
            "validations": [
                {
                    "expression": format!("!has({schema}.x__dash__kubernetes__dash__validations)"),
                    "messageExpression": format!("{schema}.x__dash__kubernetes__dash__list__dash__type"),
                },
                {"expression": "object.metadata.__namespace__ == '' || object.metadata.namespace == ''"},
                {
                    "expression": "has(object.spec.group)",
                    "messageExpression": format!("{schema}.x__dash__kubernetes__dash__nonsense"),
                },
            ],
        }));
        let warnings = check_types(f.registry.catalog(), &policy);
        let refs: Vec<&str> = warnings.iter().map(|w| w.field_ref.as_str()).collect();
        assert_eq!(refs, ["spec.validations[2].messageExpression"]);
    }

    #[tokio::test]
    async fn wildcards_and_subresources_name_no_kind_to_check() {
        let f = Fixture::new(Vec::new()).await;
        let validations = json!([{"expression": "object.spec.nonsense"}]);
        for resources in [json!(["*"]), json!(["deployments/status"])] {
            let policy = of(resources, validations.clone());
            assert_eq!(check_types(f.registry.catalog(), &policy), []);
        }
        let mut policy = of(json!(["deployments"]), validations);
        policy["spec"]["matchConstraints"]["resourceRules"][0]["apiVersions"] = json!(["*"]);
        assert_eq!(check_types(f.registry.catalog(), &policy), []);
    }
}
