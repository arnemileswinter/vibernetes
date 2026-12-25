//! What the admission webhook and admission policy kinds share, and the seam through
//! which their CEL expressions are compiled when they are written.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use v8s_api::meta::validation::{
    is_dns1035_label, is_dns1123_subdomain, is_path_segment_name, name_is_dns_subdomain,
};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::{Map, Value};
use v8s_cel::ResultType;

use super::access::{default_to, existing_mut, field, list, list_mut, string, strings};
use super::apimachinery::{label_selector, qualified_name};

pub(super) const GROUP: &str = "admissionregistration.k8s.io";
pub(super) const FAILURE_POLICIES: [&str; 2] = ["Fail", "Ignore"];
pub(super) const MATCH_POLICIES: [&str; 2] = ["Equivalent", "Exact"];
pub(super) const REINVOCATION_POLICIES: [&str; 2] = ["IfNeeded", "Never"];
const OPERATIONS: [&str; 5] = ["*", "CONNECT", "CREATE", "DELETE", "UPDATE"];
const MUTATING_OPERATIONS: [&str; 4] = ["*", "CONNECT", "CREATE", "UPDATE"];
const SCOPES: [&str; 3] = ["*", "Cluster", "Namespaced"];
const MAX_MATCH_CONDITIONS: usize = 64;
/// Names with this ending are those of objects in the operator's files.
pub(crate) const MANIFEST_SUFFIX: &str = ".static.k8s.io";

/// Refuses a name that only the operator's files may give.
pub(super) fn validate_api_name(name: &str) -> ErrorList {
    if !name.ends_with(MANIFEST_SUFFIX) {
        return ErrorList::new();
    }
    let detail = format!(
        "names ending with {MANIFEST_SUFFIX:?} are reserved for static manifest-based \
         configurations and cannot be managed via the API"
    );
    Error::invalid(&Path::new("metadata").child("name"), name, detail).into()
}

/// What an expression in a webhook or policy is used as. This decides what the
/// expression may refer to and what it has to evaluate to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpressionUse {
    MatchCondition,
    Validation,
    MessageExpression,
    AuditAnnotation,
    Variable,
    ApplyConfiguration,
    JsonPatch,
}

/// Where an expression stands.
#[derive(Debug, Clone, Copy)]
pub struct ExpressionSite<'a> {
    pub usage: ExpressionUse,
    /// The policy declares a parameter kind, so `params` is in scope.
    pub has_params: bool,
    /// The policy's variables declared before this expression, in order, and what they
    /// evaluate to.
    pub variables: &'a [(&'a str, ResultType)],
    /// The stored object already holds this expression: what it was once accepted with
    /// stays acceptable.
    pub stored: bool,
    /// The stored object holds it in the same kind of place, but that is no reason for
    /// upstream to accept it unseen: what it names is checked, its types are not.
    pub kept: bool,
}

/// Why an expression was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpressionError {
    Required(String),
    Invalid(String),
    Internal(String),
}

/// Compiles one expression for the place it stands in and tells what it evaluates to.
pub type ExpressionCheck = fn(&ExpressionSite<'_>, &str) -> Result<ResultType, ExpressionError>;

static EXPRESSION_CHECK: OnceLock<ExpressionCheck> = OnceLock::new();

/// Installs the compile check for the expressions of webhooks and policies. Until one
/// is installed only their shape is validated. Returns whether this call installed it.
pub fn set_expression_check(check: ExpressionCheck) -> bool {
    EXPRESSION_CHECK.set(check).is_ok()
}

pub(super) fn installed_expression_check() -> Option<ExpressionCheck> {
    EXPRESSION_CHECK.get().copied()
}

/// What validation is told besides the object.
#[derive(Clone, Default)]
pub(super) struct Options<'a> {
    pub check: Option<ExpressionCheck>,
    pub ignore_match_conditions: bool,
    pub has_params: bool,
    /// The stored object, whose expressions count as stored ones.
    pub old: Option<&'a Value>,
}

/// Every expression `old` holds under one of `keys`, at any depth.
fn collect_expressions<'a>(old: &'a Value, keys: &[&str], found: &mut BTreeSet<&'a str>) {
    match old {
        Value::Object(fields) => {
            for (key, value) in fields {
                match value {
                    Value::String(text) if keys.contains(&key.as_str()) => {
                        found.insert(text);
                    }
                    _ => collect_expressions(value, keys, found),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_expressions(item, keys, found);
            }
        }
        _ => {}
    }
}

impl Options<'_> {
    /// Whether the stored object's expressions of the kind are accepted unseen and hold
    /// `expression`, and whether it holds `expression` in such a place at all.
    fn holds(&self, usage: ExpressionUse, expression: &str) -> (bool, bool) {
        let Some(old) = self.old else {
            return (false, false);
        };
        let mut held = BTreeSet::new();
        let mut collect = |pointer: &str, key: &str| {
            if let Some(old) = old.pointer(pointer) {
                collect_expressions(old, &[key], &mut held);
            }
        };
        match usage {
            ExpressionUse::MatchCondition => collect_match_conditions(old, &mut held),
            ExpressionUse::Validation | ExpressionUse::Variable => {
                collect("/spec/validations", "expression");
            }
            ExpressionUse::MessageExpression => collect("/spec/validations", "messageExpression"),
            ExpressionUse::AuditAnnotation => collect("/spec/auditAnnotations", "valueExpression"),
            ExpressionUse::ApplyConfiguration | ExpressionUse::JsonPatch => {
                collect("/spec/mutations", "expression");
            }
        }
        let stored = usage != ExpressionUse::JsonPatch && held.contains(expression);
        if usage == ExpressionUse::Variable
            && let Some(variables) = old.pointer("/spec/variables")
        {
            collect_expressions(variables, &["expression"], &mut held);
        }
        let kept = held.iter().any(|held| held.trim() == expression.trim());
        (stored, kept)
    }

    /// Compiles `expression`, if a check is installed, and reports at `path`.
    pub(super) fn compile(
        &self,
        usage: ExpressionUse,
        variables: &[(&str, ResultType)],
        expression: &str,
        path: &Path,
    ) -> ErrorList {
        let result = self.result_type(usage, variables, expression, path);
        result.err().into_iter().collect()
    }

    /// As [`Self::compile`]; the type is `dyn` where it is not known.
    fn result_type(
        &self,
        usage: ExpressionUse,
        variables: &[(&str, ResultType)],
        expression: &str,
        path: &Path,
    ) -> Result<ResultType, Error> {
        let Some(check) = self.check else {
            return Ok(ResultType::default());
        };
        let (stored, kept) = self.holds(usage, expression);
        let site = ExpressionSite {
            usage,
            has_params: self.has_params,
            variables,
            stored,
            kept,
        };
        check(&site, expression).map_err(|error| match error {
            ExpressionError::Required(detail) => Error::required(path, detail),
            ExpressionError::Invalid(detail) => Error::invalid(path, expression, detail),
            ExpressionError::Internal(detail) => Error::internal(path, detail),
        })
    }
}

/// The match condition expressions of a webhook configuration or a policy.
fn collect_match_conditions<'a>(object: &'a Value, found: &mut BTreeSet<&'a str>) {
    let spec = object.get("spec").unwrap_or(&Value::Null);
    let holders = list(object, "webhooks").iter().chain(std::iter::once(spec));
    for holder in holders {
        found.extend(
            list(holder, "matchConditions")
                .iter()
                .map(|condition| string(condition, "expression")),
        );
    }
}

fn shown(holder: &Value, key: &str) -> BadValue {
    BadValue::Json(Value::Array(list(holder, key).to_vec()))
}

fn has_wildcard(holder: &Value, key: &str) -> bool {
    strings(holder, key).any(|value| value == "*")
}

fn validate_resources(rule: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let resources: Vec<&str> = strings(rule, "resources").collect();
    if resources.is_empty() {
        errors.push(Error::required(path, ""));
    }
    let mut wildcard_subresources = BTreeSet::new();
    let mut wildcard_resources = BTreeSet::new();
    let mut plain_resource = false;
    for (i, entry) in resources.iter().enumerate() {
        if entry.is_empty() {
            errors.push(Error::required(&path.index(i), ""));
            continue;
        }
        let Some((resource, subresource)) = entry.split_once('/') else {
            plain_resource = *entry != "*";
            continue;
        };
        if wildcard_subresources.contains(resource) {
            let detail = format!("if '{resource}/*' is present, must not specify {entry}");
            errors.push(Error::invalid(&path.index(i), *entry, detail));
        }
        if wildcard_resources.contains(subresource) {
            let detail = format!("if '*/{subresource}' is present, must not specify {entry}");
            errors.push(Error::invalid(&path.index(i), *entry, detail));
        }
        if subresource == "*" {
            wildcard_subresources.insert(resource);
        }
        if resource == "*" {
            wildcard_resources.insert(subresource);
        }
    }
    if resources.len() > 1 && resources.contains(&"*/*") {
        let detail = "if '*/*' is present, must not specify other resources";
        errors.push(Error::invalid(path, shown(rule, "resources"), detail));
    }
    if resources.contains(&"*") && plain_resource {
        let detail = "if '*' is present, must not specify other resources without subresources";
        errors.push(Error::invalid(path, shown(rule, "resources"), detail));
    }
    errors
}

/// Operations, groups, versions, resources and scope of one rule.
pub(super) fn validate_rule_with_operations(rule: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let operations_path = path.child("operations");
    let operations = list(rule, "operations");
    if operations.is_empty() {
        errors.push(Error::required(&operations_path, ""));
    }
    if operations.len() > 1 && has_wildcard(rule, "operations") {
        let detail = "if '*' is present, must not specify other operations";
        errors.push(Error::invalid(
            &operations_path,
            shown(rule, "operations"),
            detail,
        ));
    }
    for (i, operation) in strings(rule, "operations").enumerate() {
        if !OPERATIONS.contains(&operation) {
            let path = operations_path.index(i);
            errors.push(Error::not_supported(&path, operation, &OPERATIONS));
        }
    }
    for (key, what) in [("apiGroups", "API groups"), ("apiVersions", "API versions")] {
        let count = list(rule, key).len();
        if count == 0 {
            errors.push(Error::required(&path.child(key), ""));
        }
        if count > 1 && has_wildcard(rule, key) {
            let detail = format!("if '*' is present, must not specify other {what}");
            errors.push(Error::invalid(&path.child(key), shown(rule, key), detail));
        }
    }
    for (i, version) in strings(rule, "apiVersions").enumerate() {
        if version.is_empty() {
            errors.push(Error::required(&path.child("apiVersions").index(i), ""));
        }
    }
    errors.append(validate_resources(rule, &path.child("resources")));
    if let Some(scope) = field(rule, "scope").and_then(Value::as_str)
        && !SCOPES.contains(&scope)
    {
        errors.push(Error::not_supported(&path.child("scope"), scope, &SCOPES));
    }
    errors
}

fn validate_named_rule(rule: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, name) in strings(rule, "resourceNames").enumerate() {
        let path = path.child("resourceNames").index(i);
        for message in is_path_segment_name(name) {
            errors.push(Error::invalid(&path, name, message));
        }
        if !seen.insert(name) {
            errors.push(Error::duplicate(&path, name));
        }
    }
    errors.append(validate_rule_with_operations(rule, path));
    errors
}

/// The match constraints of a policy or the match resources of a binding.
pub(super) fn validate_match_resources(resources: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let policy_path = path.child("matchPolicy");
    match field(resources, "matchPolicy").and_then(Value::as_str) {
        None => errors.push(Error::required(&policy_path, "")),
        Some(policy) if !MATCH_POLICIES.contains(&policy) => {
            errors.push(Error::not_supported(&policy_path, policy, &MATCH_POLICIES));
        }
        Some(_) => {}
    }
    for key in ["namespaceSelector", "objectSelector"] {
        match field(resources, key) {
            Some(selector) => {
                errors.append(label_selector(Some(selector), &path.child(key), false));
            }
            None => errors.push(Error::required(&path.child(key), "")),
        }
    }
    for key in ["resourceRules", "excludeResourceRules"] {
        for (i, rule) in list(resources, key).iter().enumerate() {
            errors.append(validate_named_rule(rule, &path.child(key).index(i)));
        }
    }
    errors
}

/// Mutating policies and their bindings cannot match deletions.
pub(super) fn validate_mutating_operations(resources: &Value, path: &Path) -> ErrorList {
    let path = path.child("resourceRules").child("operations");
    list(resources, "resourceRules")
        .iter()
        .flat_map(|rule| strings(rule, "operations"))
        .filter(|operation| !MUTATING_OPERATIONS.contains(operation))
        .map(|operation| Error::not_supported(&path, operation, &MUTATING_OPERATIONS))
        .collect()
}

pub(super) fn validate_match_conditions(
    holder: &Value,
    options: &Options<'_>,
    path: &Path,
) -> ErrorList {
    let mut errors = ErrorList::new();
    let conditions = list(holder, "matchConditions");
    if conditions.len() > MAX_MATCH_CONDITIONS {
        errors.push(Error::too_many(
            path,
            conditions.len(),
            MAX_MATCH_CONDITIONS,
        ));
    }
    let mut seen = BTreeSet::new();
    for (i, condition) in conditions.iter().enumerate() {
        let path = path.index(i);
        let expression = string(condition, "expression").trim();
        let expression_path = path.child("expression");
        if expression.is_empty() {
            errors.push(Error::required(&expression_path, ""));
        } else {
            let usage = ExpressionUse::MatchCondition;
            errors.append(options.compile(usage, &[], expression, &expression_path));
        }
        let name = string(condition, "name");
        if name.is_empty() {
            errors.push(Error::required(&path.child("name"), ""));
            continue;
        }
        errors.append(qualified_name(name, &path.child("name")));
        if !seen.insert(name) {
            errors.push(Error::duplicate(&path.child("name"), name));
        }
    }
    errors
}

pub(super) fn validate_failure_policy(spec: &Value, path: &Path) -> ErrorList {
    let path = path.child("failurePolicy");
    match field(spec, "failurePolicy").and_then(Value::as_str) {
        None => Error::required(&path, "").into(),
        Some(policy) if !FAILURE_POLICIES.contains(&policy) => {
            Error::not_supported(&path, policy, &FAILURE_POLICIES).into()
        }
        Some(_) => ErrorList::new(),
    }
}

pub(super) fn validate_param_kind(kind: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let version_path = path.child("apiVersion");
    let api_version = string(kind, "apiVersion");
    let parts: Vec<&str> = api_version.split('/').collect();
    let group_version = match parts.as_slice() {
        _ if api_version == "/" => Some(("", "")),
        [version] => Some(("", *version)),
        [group, version] => Some((*group, *version)),
        _ => None,
    };
    match group_version {
        _ if api_version.is_empty() => errors.push(Error::required(&version_path, "")),
        None => {
            let detail = format!("unexpected GroupVersion string: {api_version}");
            errors.push(Error::invalid(&version_path, api_version, detail));
        }
        Some((group, version)) => {
            let messages = is_dns1123_subdomain(group);
            if !group.is_empty() && !messages.is_empty() {
                errors.push(Error::invalid(&version_path, group, messages.join(",")));
            }
            let messages = is_dns1035_label(version);
            if version.is_empty() {
                let detail = "version must be specified";
                errors.push(Error::invalid(&version_path, api_version, detail));
            } else if !messages.is_empty() {
                errors.push(Error::invalid(&version_path, version, messages.join(",")));
            }
        }
    }
    let name = string(kind, "kind");
    let messages = is_dns1035_label(&name.to_lowercase());
    if name.is_empty() {
        errors.push(Error::required(&path.child("kind"), ""));
    } else if !messages.is_empty() {
        let detail = format!(
            "may have mixed case, but should otherwise match: {}",
            messages.join(",")
        );
        errors.push(Error::invalid(&path.child("kind"), name, detail));
    }
    errors
}

pub(super) fn validate_param_ref(reference: &Value, path: &Path) -> ErrorList {
    const EXCLUSIVE: &str = "name and selector are mutually exclusive";
    let mut errors = ErrorList::new();
    let name = string(reference, "name");
    let selector = field(reference, "selector");
    if !name.is_empty() {
        for message in is_path_segment_name(name) {
            errors.push(Error::invalid(&path.child("name"), name, message));
        }
        if selector.is_some() {
            errors.push(Error::forbidden(&path.child("name"), EXCLUSIVE));
        }
    }
    if let Some(selector) = selector {
        errors.append(label_selector(
            Some(selector),
            &path.child("selector"),
            false,
        ));
        if !name.is_empty() {
            errors.push(Error::forbidden(&path.child("selector"), EXCLUSIVE));
        }
    }
    if name.is_empty() && selector.is_none() {
        errors.push(Error::required(
            path,
            "one of name or selector must be specified",
        ));
    }
    let action_path = path.child("parameterNotFoundAction");
    match string(reference, "parameterNotFoundAction") {
        "" => errors.push(Error::required(&action_path, "")),
        "Allow" | "Deny" => {}
        other => errors.push(Error::not_supported(
            &action_path,
            other,
            &["Deny", "Allow"],
        )),
    }
    errors
}

/// The policy a binding names; a binding of a validating policy may leave it out.
pub(super) fn validate_policy_name(spec: &Value, path: &Path, required: bool) -> ErrorList {
    let name = string(spec, "policyName");
    let path = path.child("policyName");
    if name.is_empty() {
        return if required {
            Error::required(&path, "").into()
        } else {
            ErrorList::new()
        };
    }
    name_is_dns_subdomain(name, false)
        .into_iter()
        .map(|message| Error::invalid(&path, name, message))
        .collect()
}

fn is_cel_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !v8s_cel::RESERVED.contains(&name)
}

/// Validates a policy's variables and returns those later expressions may use.
pub(super) fn validate_variables<'a>(
    spec: &'a Value,
    options: &Options<'_>,
    path: &Path,
    errors: &mut ErrorList,
) -> Vec<(&'a str, ResultType)> {
    let mut declared = Vec::new();
    for (i, variable) in list(spec, "variables").iter().enumerate() {
        let path = path.child("variables").index(i);
        let name = string(variable, "name");
        if name.trim().is_empty() {
            errors.push(Error::required(
                &path.child("name"),
                "name is not specified",
            ));
        } else if !is_cel_identifier(name) {
            let detail = "must be a valid CEL identifier";
            errors.push(Error::invalid(&path.child("name"), name, detail));
        }
        let expression = string(variable, "expression");
        let expression_path = path.child("expression");
        let mut result = ResultType::default();
        if expression.trim().is_empty() {
            let detail = "expression is not specified";
            errors.push(Error::required(&expression_path, detail));
        } else {
            let usage = ExpressionUse::Variable;
            match options.result_type(usage, &declared, expression, &expression_path) {
                Ok(known) => result = known,
                Err(error) => errors.push(error),
            }
        }
        if is_cel_identifier(name) {
            declared.push((name, result));
        }
    }
    declared
}

/// What both kinds of policy ask of failure policy, parameter kind, match constraints
/// and match conditions. Returns the options the rest of the spec is validated with.
pub(super) fn validate_policy_matching<'a>(
    spec: &Value,
    options: &Options<'a>,
    path: &Path,
    mutating: bool,
    errors: &mut ErrorList,
) -> Options<'a> {
    let mut options = options.clone();
    errors.append(validate_failure_policy(spec, path));
    if let Some(kind) = field(spec, "paramKind") {
        options.has_params = true;
        errors.append(validate_param_kind(kind, &path.child("paramKind")));
    }
    let constraints_path = path.child("matchConstraints");
    match field(spec, "matchConstraints") {
        None => errors.push(Error::required(&constraints_path, "")),
        Some(constraints) => {
            errors.append(validate_match_resources(constraints, &constraints_path));
            if list(constraints, "resourceRules").is_empty() {
                errors.push(Error::required(
                    &constraints_path.child("resourceRules"),
                    "",
                ));
            }
            if mutating {
                errors.append(validate_mutating_operations(constraints, &constraints_path));
            }
        }
    }
    if !options.ignore_match_conditions {
        let path = path.child("matchConditions");
        errors.append(validate_match_conditions(spec, &options, &path));
    }
    options
}

/// Match conditions are not compiled again while they and the parameter kind stay as
/// stored.
pub(super) fn policy_update_options<'a>(object: &Value, old: &'a Value) -> Options<'a> {
    let same = |pointer| object.pointer(pointer) == old.pointer(pointer);
    Options {
        check: installed_expression_check(),
        ignore_match_conditions: same("/spec/paramKind") && same("/spec/matchConditions"),
        has_params: false,
        old: Some(old),
    }
}

/// How a binding's parameter reference shows in a table.
pub(super) fn param_ref_cell(spec: &Value) -> String {
    let Some(reference) = field(spec, "paramRef") else {
        return "<unset>".to_owned();
    };
    let name = string(reference, "name");
    if name.is_empty() {
        return match field(reference, "selector") {
            Some(selector) => selector.to_string(),
            None => "<unset>".to_owned(),
        };
    }
    match string(reference, "namespace") {
        "" => format!("*/{name}"),
        namespace => format!("{namespace}/{name}"),
    }
}

pub(super) fn param_kind_cell(spec: &Value) -> String {
    field(spec, "paramKind").map_or_else(
        || "<unset>".to_owned(),
        |kind| format!("{}/{}", string(kind, "apiVersion"), string(kind, "kind")),
    )
}

fn default_selector(holder: &mut Value, key: &str) {
    default_to(holder, key, Value::Object(Map::new()));
}

fn default_rule_scopes(holder: &mut Value, key: &str) {
    for rule in list_mut(holder, key) {
        default_to(rule, "scope", "*");
    }
}

/// Match policy, selectors and rule scopes of match constraints or match resources.
pub(super) fn default_match_resources(spec: &mut Value, key: &str) {
    let Some(resources) = existing_mut(spec, key) else {
        return;
    };
    default_to(resources, "matchPolicy", "Equivalent");
    default_selector(resources, "namespaceSelector");
    default_selector(resources, "objectSelector");
    default_rule_scopes(resources, "resourceRules");
    default_rule_scopes(resources, "excludeResourceRules");
}

/// What a webhook of either kind defaults to.
pub(super) fn default_webhook(webhook: &mut Value) {
    default_to(webhook, "failurePolicy", "Fail");
    default_to(webhook, "matchPolicy", "Equivalent");
    default_selector(webhook, "namespaceSelector");
    default_selector(webhook, "objectSelector");
    default_to(webhook, "timeoutSeconds", 10);
    default_rule_scopes(webhook, "rules");
    if let Some(service) =
        existing_mut(webhook, "clientConfig").and_then(|config| existing_mut(config, "service"))
    {
        default_to(service, "port", 443);
    }
}
