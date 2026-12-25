//! What ValidatingWebhookConfiguration and MutatingWebhookConfiguration share.

use std::collections::BTreeSet;

use v8s_api::meta::validation::{is_dns1035_label, is_dns1123_subdomain};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{default_to, field, int, list, list_mut, opt_string, string, strings};
use super::admissionregistration::{
    FAILURE_POLICIES, MATCH_POLICIES, Options, REINVOCATION_POLICIES, default_webhook,
    installed_expression_check, validate_match_conditions, validate_rule_with_operations,
};
use super::apimachinery::{is_valid_port_num, label_selector, parse_label_selector};
use super::{AGE_COLUMN, Column, NAME_COLUMN};

/// The version of AdmissionReview that webhooks are sent.
const REVIEW_VERSION: &str = "v1";
const REVIEW_VERSION_REQUIRED: &str = "must include v1, the only version webhooks are called with";
const SIDE_EFFECTS: [&str; 4] = ["None", "NoneOnDryRun", "Some", "Unknown"];
const NO_SIDE_EFFECTS: [&str; 2] = ["None", "NoneOnDryRun"];
const URL_FORM: &str = "; desired format: https://host[/path]";

pub(super) const COLUMNS: [Column; 3] = [
    NAME_COLUMN,
    Column::new(
        "Webhooks",
        "integer",
        "Webhooks indicates the number of webhooks registered in this configuration",
    ),
    AGE_COLUMN,
];

pub(super) fn cells(object: &Value) -> Vec<Value> {
    vec![list(object, "webhooks").len().into()]
}

/// What a write is held to. A stored configuration that breaks a rule introduced after
/// it was written is not held to that rule.
pub(super) struct Rules<'a> {
    pub mutating: bool,
    pub require_no_side_effects: bool,
    pub require_recognized_review_version: bool,
    pub require_unique_names: bool,
    pub allow_invalid_label_values: bool,
    pub options: Options<'a>,
}

fn selectors_are_valid(webhook: &Value) -> bool {
    ["namespaceSelector", "objectSelector"].iter().all(|key| {
        parse_label_selector(field(webhook, key))
            .is_none_or(|selector| selector.validate(&Path::new(key), false).is_empty())
    })
}

fn has_recognized_version(webhook: &Value) -> bool {
    strings(webhook, "admissionReviewVersions").any(|version| version == REVIEW_VERSION)
}

impl<'a> Rules<'a> {
    pub(super) fn for_create(mutating: bool) -> Self {
        Self {
            mutating,
            require_no_side_effects: true,
            require_recognized_review_version: true,
            require_unique_names: true,
            allow_invalid_label_values: false,
            options: Options {
                check: installed_expression_check(),
                ..Options::default()
            },
        }
    }

    pub(super) fn for_update(mutating: bool, object: &Value, old: &'a Value) -> Self {
        let (new_hooks, old_hooks) = (list(object, "webhooks"), list(old, "webhooks"));
        let conditions = |hooks: &[Value]| -> Vec<Option<Value>> {
            hooks
                .iter()
                .map(|hook| hook.get("matchConditions").cloned())
                .collect()
        };
        let mut names = BTreeSet::new();
        Self {
            mutating,
            require_no_side_effects: old_hooks
                .iter()
                .all(|hook| NO_SIDE_EFFECTS.contains(&string(hook, "sideEffects"))),
            require_recognized_review_version: old_hooks.iter().all(|hook| {
                has_recognized_version(hook) || list(hook, "admissionReviewVersions").is_empty()
            }),
            require_unique_names: old_hooks
                .iter()
                .all(|hook| names.insert(string(hook, "name"))),
            allow_invalid_label_values: !old_hooks.iter().all(selectors_are_valid),
            options: Options {
                check: installed_expression_check(),
                ignore_match_conditions: conditions(new_hooks) == conditions(old_hooks),
                has_params: false,
                old: Some(old),
            },
        }
    }
}

fn validate_name(name: &str, path: &Path) -> ErrorList {
    if name.is_empty() {
        return Error::required(path, "").into();
    }
    let messages = is_dns1123_subdomain(name);
    if !messages.is_empty() {
        return Error::invalid(path, name, messages.join(",")).into();
    }
    if name.split('.').count() < 3 {
        let detail = "should be a domain with at least three segments separated by dots";
        return Error::invalid(path, name, detail).into();
    }
    ErrorList::new()
}

/// The parts of an absolute URL the rules look at.
struct Url<'a> {
    scheme: &'a str,
    user: Option<&'a str>,
    host: &'a str,
    query: &'a str,
    fragment: &'a str,
}

fn parse_url(url: &str) -> Url<'_> {
    let (rest, fragment) = url.split_once('#').unwrap_or((url, ""));
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let scheme_end = rest.find(':').filter(|&at| {
        let scheme = &rest[..at];
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    let (scheme, rest) = match scheme_end {
        Some(at) => (&rest[..at], &rest[at + 1..]),
        None => ("", rest),
    };
    let authority = rest
        .strip_prefix("//")
        .map_or("", |rest| rest.split('/').next().unwrap_or_default());
    let (user, host) = match authority.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, authority),
    };
    Url {
        scheme,
        user,
        host,
        query,
        fragment,
    }
}

fn validate_url(url: &str, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let url = parse_url(url);
    if url.scheme != "https" {
        let detail = format!("'https' is the only allowed URL scheme{URL_FORM}");
        errors.push(Error::invalid(path, url.scheme, detail));
    }
    if url.host.is_empty() {
        let detail = format!("host must be specified{URL_FORM}");
        errors.push(Error::invalid(path, url.host, detail));
    }
    if let Some(user) = url.user {
        let detail = "user information is not permitted in the URL";
        errors.push(Error::invalid(path, user, detail));
    }
    if !url.fragment.is_empty() {
        let detail = "fragments are not permitted in the URL";
        errors.push(Error::invalid(path, url.fragment, detail));
    }
    if !url.query.is_empty() {
        let detail = "query parameters are not permitted in the URL";
        errors.push(Error::invalid(path, url.query, detail));
    }
    errors
}

fn validate_service(service: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    for key in ["name", "namespace"] {
        if string(service, key).is_empty() {
            errors.push(Error::required(&path.child(key), ""));
        }
    }
    let port = int(service, "port").unwrap_or_default();
    let messages = is_valid_port_num(port);
    if !messages.is_empty() {
        let detail = format!("port is not valid: {}", messages.join(", "));
        errors.push(Error::invalid(&path.child("port"), port, detail));
    }
    let url_path = string(service, "path");
    let path = path.child("path");
    if url_path.is_empty() || url_path == "/" {
        return errors;
    }
    if url_path == "//" {
        errors.push(Error::invalid(
            &path,
            url_path,
            "segment[0] may not be empty",
        ));
        return errors;
    }
    let Some(steps) = url_path.strip_prefix('/') else {
        errors.push(Error::invalid(&path, url_path, "must start with a '/'"));
        return errors;
    };
    let steps = steps.strip_suffix('/').unwrap_or(steps);
    for (i, step) in steps.split('/').enumerate() {
        if step.is_empty() {
            let detail = format!("segment[{i}] may not be empty");
            errors.push(Error::invalid(&path, url_path, detail));
            continue;
        }
        for failure in is_dns1123_subdomain(step) {
            let detail = format!("segment[{i}]: {failure}");
            errors.push(Error::invalid(&path, url_path, detail));
        }
    }
    errors
}

fn validate_review_versions(webhook: &Value, require_recognized: bool, path: &Path) -> ErrorList {
    let versions: Vec<&str> = strings(webhook, "admissionReviewVersions").collect();
    if versions.is_empty() {
        return Error::required(path, REVIEW_VERSION_REQUIRED).into();
    }
    let mut errors = ErrorList::new();
    let mut seen = BTreeSet::new();
    for (i, version) in versions.iter().enumerate() {
        if !seen.insert(*version) {
            errors.push(Error::invalid(
                &path.index(i),
                *version,
                "duplicate version",
            ));
            continue;
        }
        for message in is_dns1035_label(version) {
            errors.push(Error::invalid(&path.index(i), *version, message));
        }
    }
    if require_recognized && !has_recognized_version(webhook) {
        let shown = BadValue::Json(Value::Array(
            list(webhook, "admissionReviewVersions").to_vec(),
        ));
        errors.push(Error::invalid(path, shown, REVIEW_VERSION_REQUIRED));
    }
    errors
}

fn validate_choice(webhook: &Value, key: &str, valid: &[&str], path: &Path) -> ErrorList {
    match opt_string(webhook, key) {
        Some(value) if !valid.contains(&value) => {
            Error::not_supported(&path.child(key), value, valid).into()
        }
        _ => ErrorList::new(),
    }
}

fn validate_webhook(webhook: &Value, rules: &Rules<'_>, path: &Path) -> ErrorList {
    let mut errors = validate_name(string(webhook, "name"), &path.child("name"));
    for (i, rule) in list(webhook, "rules").iter().enumerate() {
        errors.append(validate_rule_with_operations(
            rule,
            &path.child("rules").index(i),
        ));
    }
    errors.append(validate_choice(
        webhook,
        "failurePolicy",
        &FAILURE_POLICIES,
        path,
    ));
    errors.append(validate_choice(
        webhook,
        "matchPolicy",
        &MATCH_POLICIES,
        path,
    ));
    let side_effects: &[&str] = if rules.require_no_side_effects {
        &NO_SIDE_EFFECTS
    } else {
        &SIDE_EFFECTS
    };
    if opt_string(webhook, "sideEffects").is_none() {
        let detail = format!("must specify one of {}", side_effects.join(", "));
        errors.push(Error::required(&path.child("sideEffects"), detail));
    }
    errors.append(validate_choice(webhook, "sideEffects", side_effects, path));
    if let Some(timeout) = int(webhook, "timeoutSeconds")
        && !(1..=30).contains(&timeout)
    {
        let detail = "the timeout value must be between 1 and 30 seconds";
        errors.push(Error::invalid(
            &path.child("timeoutSeconds"),
            timeout,
            detail,
        ));
    }
    for key in ["namespaceSelector", "objectSelector"] {
        let allow = rules.allow_invalid_label_values;
        errors.append(label_selector(field(webhook, key), &path.child(key), allow));
    }
    if rules.mutating {
        let key = "reinvocationPolicy";
        errors.append(validate_choice(webhook, key, &REINVOCATION_POLICIES, path));
    }
    let config = webhook.get("clientConfig").unwrap_or(&Value::Null);
    let config_path = path.child("clientConfig");
    match (opt_string(config, "url"), field(config, "service")) {
        (Some(url), None) => errors.append(validate_url(url, &config_path.child("url"))),
        (None, Some(service)) => {
            errors.append(validate_service(service, &config_path.child("service")));
        }
        _ => {
            let detail = "exactly one of url or service is required";
            errors.push(Error::required(&config_path, detail));
        }
    }
    if !rules.options.ignore_match_conditions {
        let path = path.child("matchConditions");
        errors.append(validate_match_conditions(webhook, &rules.options, &path));
    }
    errors
}

pub(super) fn validate(object: &Value, rules: &Rules<'_>) -> ErrorList {
    let mut errors = ErrorList::new();
    let mut names = BTreeSet::new();
    for (i, webhook) in list(object, "webhooks").iter().enumerate() {
        let path = Path::new("webhooks").index(i);
        errors.append(validate_webhook(webhook, rules, &path));
        let versions_path = path.child("admissionReviewVersions");
        let recognized = rules.require_recognized_review_version;
        errors.append(validate_review_versions(
            webhook,
            recognized,
            &versions_path,
        ));
        let name = string(webhook, "name");
        if rules.require_unique_names && !name.is_empty() && !names.insert(name) {
            errors.push(Error::duplicate(&path.child("name"), name));
        }
    }
    errors
}

pub(super) fn set_defaults(object: &mut Value, mutating: bool) {
    for webhook in list_mut(object, "webhooks") {
        default_webhook(webhook);
        if mutating {
            default_to(webhook, "reinvocationPolicy", "Never");
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::admissionregistration::{ExpressionError, ExpressionSite, ExpressionUse};
    use super::*;

    const HOOK: &str = "webhooks[0]";

    fn hook() -> Value {
        json!({
            "name": "webhook.k8s.io",
            "clientConfig": {"url": "https://example.com/hook"},
            "sideEffects": "None",
            "admissionReviewVersions": ["v1"],
        })
    }

    fn with(key: &str, value: Value) -> Value {
        let mut hook = hook();
        hook[key] = value;
        configuration(vec![hook])
    }

    fn configuration(hooks: Vec<Value>) -> Value {
        let mut object = json!({"metadata": {"name": "config"}});
        object["webhooks"] = Value::Array(hooks);
        object
    }

    fn rule(change: impl FnOnce(&mut Value)) -> Value {
        let mut rule = json!({
            "operations": ["CREATE"], "apiGroups": ["a"], "apiVersions": ["a"], "resources": ["a"],
        });
        change(&mut rule);
        with("rules", json!([rule]))
    }

    fn texts(errors: &ErrorList) -> Vec<String> {
        errors.iter().map(ToString::to_string).collect()
    }

    fn create(object: &Value) -> Vec<String> {
        let mut rules = Rules::for_create(false);
        rules.options.check = None;
        texts(&validate(object, &rules))
    }

    fn update(object: &Value, old: &Value) -> Vec<String> {
        let mut rules = Rules::for_update(false, object, old);
        rules.options.check = None;
        texts(&validate(object, &rules))
    }

    #[test]
    fn webhook_table() {
        let url = |url: &str| with("clientConfig", json!({"url": url}));
        let service = |path: &str| {
            with(
                "clientConfig",
                json!({"service": {"namespace": "ns", "name": "n", "port": 443, "path": path}}),
            )
        };
        let url_form = "; desired format: https://host[/path]";
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            ("minimal webhook", configuration(vec![hook()]), vec![]),
            (
                "no review versions",
                with("admissionReviewVersions", json!([])),
                vec![format!(
                    "{HOOK}.admissionReviewVersions: Required value: {REVIEW_VERSION_REQUIRED}"
                )],
            ),
            (
                "unrecognized review version",
                with("admissionReviewVersions", json!(["invalid-v1"])),
                vec![format!(
                    "{HOOK}.admissionReviewVersions: Invalid value: [\"invalid-v1\"]: \
                     {REVIEW_VERSION_REQUIRED}"
                )],
            ),
            (
                "only an old review version",
                with("admissionReviewVersions", json!(["v1beta1"])),
                vec![format!(
                    "{HOOK}.admissionReviewVersions: Invalid value: [\"v1beta1\"]: \
                     {REVIEW_VERSION_REQUIRED}"
                )],
            ),
            (
                "an old review version beside v1",
                with("admissionReviewVersions", json!(["v1beta1", "v1"])),
                vec![],
            ),
            (
                "duplicate review version",
                with("admissionReviewVersions", json!(["v1", "v1"])),
                vec![format!(
                    "{HOOK}.admissionReviewVersions[1]: Invalid value: \"v1\": duplicate version"
                )],
            ),
            (
                "no side effects",
                {
                    let mut hook = hook();
                    hook.as_object_mut().unwrap().remove("sideEffects");
                    configuration(vec![hook])
                },
                vec![format!(
                    "{HOOK}.sideEffects: Required value: must specify one of None, NoneOnDryRun"
                )],
            ),
            (
                "side effects a new webhook may not have",
                with("sideEffects", json!("Unknown")),
                vec![format!(
                    "{HOOK}.sideEffects: Unsupported value: \"Unknown\": supported values: \
                     \"None\", \"NoneOnDryRun\""
                )],
            ),
            (
                "name with too few segments",
                with("name", json!("k8s.io")),
                vec![format!(
                    "{HOOK}.name: Invalid value: \"k8s.io\": should be a domain with at least \
                     three segments separated by dots"
                )],
            ),
            (
                "no name",
                with("name", json!("")),
                vec![format!("{HOOK}.name: Required value")],
            ),
            (
                "duplicate names",
                configuration(vec![hook(), hook()]),
                vec!["webhooks[1].name: Duplicate value: \"webhook.k8s.io\"".into()],
            ),
            (
                "no operations",
                rule(|rule| rule["operations"] = json!([])),
                vec![format!("{HOOK}.rules[0].operations: Required value")],
            ),
            (
                "unknown operation",
                rule(|rule| rule["operations"] = json!(["PATCH"])),
                vec![format!(
                    "{HOOK}.rules[0].operations[0]: Unsupported value: \"PATCH\": supported \
                     values: \"*\", \"CONNECT\", \"CREATE\", \"DELETE\", \"UPDATE\""
                )],
            ),
            (
                "wildcard operation with others",
                rule(|rule| rule["operations"] = json!(["*", "CREATE"])),
                vec![format!(
                    "{HOOK}.rules[0].operations: Invalid value: [\"*\",\"CREATE\"]: if '*' is \
                     present, must not specify other operations"
                )],
            ),
            (
                "no groups, versions or resources",
                rule(|rule| {
                    for key in ["apiGroups", "apiVersions", "resources"] {
                        rule[key] = json!([]);
                    }
                }),
                vec![
                    format!("{HOOK}.rules[0].apiGroups: Required value"),
                    format!("{HOOK}.rules[0].apiVersions: Required value"),
                    format!("{HOOK}.rules[0].resources: Required value"),
                ],
            ),
            (
                "wildcard group and version with others",
                rule(|rule| {
                    rule["apiGroups"] = json!(["a", "*"]);
                    rule["apiVersions"] = json!(["a", "*"]);
                }),
                vec![
                    format!(
                        "{HOOK}.rules[0].apiGroups: Invalid value: [\"a\",\"*\"]: if '*' is \
                         present, must not specify other API groups"
                    ),
                    format!(
                        "{HOOK}.rules[0].apiVersions: Invalid value: [\"a\",\"*\"]: if '*' is \
                         present, must not specify other API versions"
                    ),
                ],
            ),
            (
                "empty version and resource",
                rule(|rule| {
                    rule["apiVersions"] = json!(["a", ""]);
                    rule["resources"] = json!(["a", ""]);
                }),
                vec![
                    format!("{HOOK}.rules[0].apiVersions[1]: Required value"),
                    format!("{HOOK}.rules[0].resources[1]: Required value"),
                ],
            ),
            (
                "resource next to its subresource wildcard",
                rule(|rule| rule["resources"] = json!(["a/*", "a/x"])),
                vec![format!(
                    "{HOOK}.rules[0].resources[1]: Invalid value: \"a/x\": if 'a/*' is \
                     present, must not specify a/x"
                )],
            ),
            (
                "subresource next to its resource wildcard",
                rule(|rule| rule["resources"] = json!(["*/a", "x/a"])),
                vec![format!(
                    "{HOOK}.rules[0].resources[1]: Invalid value: \"x/a\": if '*/a' is \
                     present, must not specify x/a"
                )],
            ),
            (
                "double wildcard with others",
                rule(|rule| rule["resources"] = json!(["*/*", "a"])),
                vec![format!(
                    "{HOOK}.rules[0].resources: Invalid value: [\"*/*\",\"a\"]: if '*/*' is \
                     present, must not specify other resources"
                )],
            ),
            (
                "resource and subresources",
                rule(|rule| rule["resources"] = json!(["a", "a/b", "*/c"])),
                vec![],
            ),
            (
                "unknown scope",
                rule(|rule| rule["scope"] = json!("Unknown")),
                vec![format!(
                    "{HOOK}.rules[0].scope: Unsupported value: \"Unknown\": supported values: \
                     \"*\", \"Cluster\", \"Namespaced\""
                )],
            ),
            (
                "unknown failure policy",
                with("failurePolicy", json!("other")),
                vec![format!(
                    "{HOOK}.failurePolicy: Unsupported value: \"other\": supported values: \
                     \"Fail\", \"Ignore\""
                )],
            ),
            (
                "unknown match policy",
                with("matchPolicy", json!("other")),
                vec![format!(
                    "{HOOK}.matchPolicy: Unsupported value: \"other\": supported values: \
                     \"Equivalent\", \"Exact\""
                )],
            ),
            (
                "url and service",
                with(
                    "clientConfig",
                    json!({"url": "https://example.com", "service": {"namespace": "ns", "name": "n"}}),
                ),
                vec![format!(
                    "{HOOK}.clientConfig: Required value: exactly one of url or service is required"
                )],
            ),
            (
                "neither url nor service",
                with("clientConfig", json!({})),
                vec![format!(
                    "{HOOK}.clientConfig: Required value: exactly one of url or service is required"
                )],
            ),
            (
                "url without scheme and host",
                url("example.com/k8s/webhook"),
                vec![
                    format!(
                        "{HOOK}.clientConfig.url: Invalid value: \"\": 'https' is the only \
                         allowed URL scheme{url_form}"
                    ),
                    format!(
                        "{HOOK}.clientConfig.url: Invalid value: \"\": host must be \
                         specified{url_form}"
                    ),
                ],
            ),
            (
                "url with another scheme",
                url("http://example.com"),
                vec![format!(
                    "{HOOK}.clientConfig.url: Invalid value: \"http\": 'https' is the only \
                     allowed URL scheme{url_form}"
                )],
            ),
            (
                "url without host",
                url("https:///fancy/webhook"),
                vec![format!(
                    "{HOOK}.clientConfig.url: Invalid value: \"\": host must be \
                     specified{url_form}"
                )],
            ),
            (
                "url with fragment",
                url("https://example.com/#bookmark"),
                vec![format!(
                    "{HOOK}.clientConfig.url: Invalid value: \"bookmark\": fragments are not \
                     permitted in the URL"
                )],
            ),
            (
                "url with query",
                url("https://example.com?arg=value"),
                vec![format!(
                    "{HOOK}.clientConfig.url: Invalid value: \"arg=value\": query parameters \
                     are not permitted in the URL"
                )],
            ),
            (
                "url with user",
                url("https://harry.potter@example.com/"),
                vec![format!(
                    "{HOOK}.clientConfig.url: Invalid value: \"harry.potter\": user \
                     information is not permitted in the URL"
                )],
            ),
            ("service path", service("/foo/bar/"), vec![]),
            (
                "service path without leading slash",
                service("foo/"),
                vec![format!(
                    "{HOOK}.clientConfig.service.path: Invalid value: \"foo/\": must start \
                     with a '/'"
                )],
            ),
            (
                "service path with empty segments",
                service("/foo//bar/"),
                vec![format!(
                    "{HOOK}.clientConfig.service.path: Invalid value: \"/foo//bar/\": \
                     segment[1] may not be empty"
                )],
            ),
            (
                "service path that is only slashes",
                service("//"),
                vec![format!(
                    "{HOOK}.clientConfig.service.path: Invalid value: \"//\": segment[0] may \
                     not be empty"
                )],
            ),
            (
                "service without name, namespace and with a bad port",
                with("clientConfig", json!({"service": {"port": 65536}})),
                vec![
                    format!("{HOOK}.clientConfig.service.name: Required value"),
                    format!("{HOOK}.clientConfig.service.namespace: Required value"),
                    format!(
                        "{HOOK}.clientConfig.service.port: Invalid value: 65536: port is not \
                         valid: must be between 1 and 65535, inclusive"
                    ),
                ],
            ),
            (
                "timeout too long",
                with("timeoutSeconds", json!(31)),
                vec![format!(
                    "{HOOK}.timeoutSeconds: Invalid value: 31: the timeout value must be \
                     between 1 and 30 seconds"
                )],
            ),
            (
                "timeout too short",
                with("timeoutSeconds", json!(0)),
                vec![format!(
                    "{HOOK}.timeoutSeconds: Invalid value: 0: the timeout value must be \
                     between 1 and 30 seconds"
                )],
            ),
            (
                "timeout at the bounds",
                with("timeoutSeconds", json!(30)),
                vec![],
            ),
            (
                "match condition without name and expression",
                with("matchConditions", json!([{}])),
                vec![
                    format!("{HOOK}.matchConditions[0].expression: Required value"),
                    format!("{HOOK}.matchConditions[0].name: Required value"),
                ],
            ),
            (
                "match conditions sharing a name",
                with(
                    "matchConditions",
                    json!([{"name": "a", "expression": "true"}, {"name": "a", "expression": "true"}]),
                ),
                vec![format!(
                    "{HOOK}.matchConditions[1].name: Duplicate value: \"a\""
                )],
            ),
            (
                "too many match conditions",
                with(
                    "matchConditions",
                    (0..65)
                        .map(|i| json!({"name": format!("n{i}"), "expression": "true"}))
                        .collect(),
                ),
                vec![format!(
                    "{HOOK}.matchConditions: Too many: 65: must have at most 64 items"
                )],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(create(&object), expected, "{name}");
        }
    }

    #[test]
    fn selectors_and_reinvocation_policy() {
        let bad_selector = json!({
            "matchExpressions": [{"key": "foo", "operator": "In", "values": ["-bad-"]}],
        });
        assert_eq!(
            create(&with("namespaceSelector", bad_selector.clone())).len(),
            1
        );
        assert_eq!(
            create(&with("objectSelector", bad_selector.clone())).len(),
            1
        );
        let stored = with("objectSelector", bad_selector);
        assert_eq!(update(&stored, &stored), [""; 0]);

        let object = with("reinvocationPolicy", json!("other"));
        assert_eq!(create(&object), [""; 0]);
        let mut rules = Rules::for_create(true);
        rules.options.check = None;
        assert_eq!(
            texts(&validate(&object, &rules)),
            [format!(
                "{HOOK}.reinvocationPolicy: Unsupported value: \"other\": supported values: \
                 \"IfNeeded\", \"Never\""
            )]
        );
    }

    #[test]
    fn update_keeps_accepting_what_is_stored() {
        let mut legacy = hook();
        legacy["sideEffects"] = "Unknown".into();
        legacy["admissionReviewVersions"] = json!(["invalid-v1"]);
        let stored = configuration(vec![legacy.clone(), legacy]);
        assert_eq!(create(&stored).len(), 5);
        assert_eq!(update(&stored, &stored), [""; 0]);
        let fresh = configuration(vec![hook()]);
        assert_eq!(update(&stored, &fresh).len(), 5);
    }

    fn refuse_all(site: &ExpressionSite<'_>, expression: &str) -> Result<(), ExpressionError> {
        assert_eq!(site.usage, ExpressionUse::MatchCondition);
        assert!(!site.has_params && site.variables.is_empty());
        match (site.stored, expression) {
            (true, _) => Ok(()),
            (false, "internal") => Err(ExpressionError::Internal("broken".to_owned())),
            (false, _) => Err(ExpressionError::Invalid("compilation failed".to_owned())),
        }
    }

    #[test]
    fn match_conditions_go_through_the_expression_check() {
        let condition = |expression: &str| {
            with(
                "matchConditions",
                json!([{"name": "a", "expression": expression}]),
            )
        };
        let mut rules = Rules::for_create(false);
        rules.options.check = Some(refuse_all);
        assert_eq!(
            texts(&validate(&condition(" x "), &rules)),
            [format!(
                "{HOOK}.matchConditions[0].expression: Invalid value: \"x\": compilation failed"
            )]
        );
        assert_eq!(
            texts(&validate(&condition("internal"), &rules)),
            [format!(
                "{HOOK}.matchConditions[0].expression: Internal error: broken"
            )]
        );

        let (old, new) = (condition("x"), condition("x"));
        let mut rules = Rules::for_update(false, &new, &old);
        rules.options.check = Some(refuse_all);
        assert!(rules.options.ignore_match_conditions);
        assert_eq!(texts(&validate(&new, &rules)), [""; 0]);

        let mut grown = condition("x");
        grown["webhooks"][0]["matchConditions"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name": "b", "expression": "y"}));
        let mut rules = Rules::for_update(false, &grown, &old);
        rules.options.check = Some(refuse_all);
        assert_eq!(
            texts(&validate(&grown, &rules)),
            [format!(
                "{HOOK}.matchConditions[1].expression: Invalid value: \"y\": compilation failed"
            )]
        );
    }

    #[test]
    fn defaults() {
        let mut object = configuration(vec![json!({
            "rules": [{}],
            "clientConfig": {"service": {}},
        })]);
        set_defaults(&mut object, true);
        assert_eq!(
            object["webhooks"][0],
            json!({
                "rules": [{"scope": "*"}],
                "clientConfig": {"service": {"port": 443}},
                "failurePolicy": "Fail",
                "matchPolicy": "Equivalent",
                "namespaceSelector": {},
                "objectSelector": {},
                "timeoutSeconds": 10,
                "reinvocationPolicy": "Never",
            })
        );
        let mut object = configuration(vec![json!({"timeoutSeconds": 3})]);
        set_defaults(&mut object, false);
        assert_eq!(object["webhooks"][0]["timeoutSeconds"], 3);
        assert!(object["webhooks"][0].get("reinvocationPolicy").is_none());
        assert_eq!(cells(&object), [json!(1)]);
    }
}
