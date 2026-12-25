use serde_json::json;
use v8s_api::meta::validation::{name_is_dns_label, name_is_dns_subdomain};
use v8s_api::status::field::{BadValue, Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{child_mut, field, int, is_true, list, remove, string, strings};
use super::flowcontrol::{CATCH_ALL, EXEMPT, bootstrap_object, semantic, validate_status};
use super::{AGE_COLUMN, Column, Context, NAME_COLUMN, Strategy};
use crate::pki::ADMIN_GROUP;

const DEFAULT_MATCHING_PRECEDENCE: i64 = 1000;
const MAX_MATCHING_PRECEDENCE: i64 = 10000;
const DISTINGUISHER_METHODS: [&str; 2] = ["ByNamespace", "ByUser"];
const SUBJECT_KINDS: [&str; 3] = ["Group", "ServiceAccount", "User"];
const VERBS: [&str; 9] = [
    "create",
    "delete",
    "deletecollection",
    "get",
    "list",
    "patch",
    "proxy",
    "update",
    "watch",
];
const NAMESPACE_INTRO: &str = "each member of this list must be '*' or a DNS-1123 label; ";

pub struct FlowSchema;

fn spec(object: &Value) -> &Value {
    object.get("spec").unwrap_or(&Value::Null)
}

fn has_wildcard<'a>(mut values: impl Iterator<Item = &'a str>) -> bool {
    values.any(|value| value == "*")
}

fn shown(rule: &Value, key: &str) -> BadValue {
    BadValue::Json(Value::Array(list(rule, key).to_vec()))
}

fn validate_verbs(rule: &Value, path: &Path) -> ErrorList {
    let path = path.child("verbs");
    let verbs: Vec<&str> = strings(rule, "verbs").collect();
    if verbs.is_empty() {
        return Error::required(&path, "verbs must contain at least one value").into();
    }
    if has_wildcard(verbs.iter().copied()) {
        if verbs.len() > 1 {
            let detail = "if '*' is present, must not specify other verbs";
            return Error::invalid(&path, shown(rule, "verbs"), detail).into();
        }
    } else if verbs.iter().any(|verb| !VERBS.contains(verb)) {
        return Error::not_supported(&path, shown(rule, "verbs"), &VERBS).into();
    }
    ErrorList::new()
}

/// A non-resource URL starts with a slash, has no blank and no double slash, and a
/// wildcard only as its last segment.
fn non_resource_url_error(url: &str) -> Option<&'static str> {
    if url.is_empty() {
        return Some("must not be empty");
    }
    if url == "/" {
        return None;
    }
    if !url.starts_with('/') {
        return Some("must start with slash");
    }
    if url.contains(' ') {
        return Some("must not contain white-space");
    }
    if url.contains("//") {
        return Some("must not contain double slash");
    }
    match url.matches('*').count() {
        0 => None,
        1 if url.ends_with("/*") => None,
        _ => Some("wildcard can only do suffix matching"),
    }
}

fn validate_non_resource_rule(rule: &Value, path: &Path) -> ErrorList {
    let mut errors = validate_verbs(rule, path);
    let urls_path = path.child("nonResourceURLs");
    let urls: Vec<&str> = strings(rule, "nonResourceURLs").collect();
    if urls.is_empty() {
        let detail = "nonResourceURLs must contain at least one value";
        errors.push(Error::required(&urls_path, detail));
    } else if has_wildcard(urls.iter().copied()) {
        if urls.len() > 1 {
            let detail = "if '*' is present, must not specify other non-resource URLs";
            let urls = shown(rule, "nonResourceURLs");
            errors.push(Error::invalid(&urls_path, urls, detail));
        }
    } else {
        for (i, url) in urls.iter().enumerate() {
            if let Some(detail) = non_resource_url_error(url) {
                errors.push(Error::invalid(&urls_path.index(i), *url, detail));
            }
        }
    }
    errors
}

fn validate_resource_rule(rule: &Value, path: &Path) -> ErrorList {
    let mut errors = validate_verbs(rule, path);
    for (key, required, what) in [
        (
            "apiGroups",
            "resource rules must supply at least one api group",
            "api groups",
        ),
        (
            "resources",
            "resource rules must supply at least one resource",
            "resources",
        ),
    ] {
        let count = list(rule, key).len();
        if count == 0 {
            errors.push(Error::required(&path.child(key), required));
        } else if count > 1 && has_wildcard(strings(rule, key)) {
            let detail = format!("if '*' is present, must not specify other {what}");
            errors.push(Error::invalid(&path.child(key), shown(rule, key), detail));
        }
    }
    let namespaces_path = path.child("namespaces");
    let namespaces: Vec<&str> = strings(rule, "namespaces").collect();
    if namespaces.is_empty() && !is_true(rule, "clusterScope") {
        let detail =
            "resource rules that are not cluster scoped must supply at least one namespace";
        errors.push(Error::required(&namespaces_path, detail));
    } else if has_wildcard(namespaces.iter().copied()) {
        if namespaces.len() > 1 {
            let detail = "if '*' is present, must not specify other namespaces";
            let namespaces = shown(rule, "namespaces");
            errors.push(Error::invalid(&namespaces_path, namespaces, detail));
        }
    } else {
        for (i, namespace) in namespaces.iter().enumerate() {
            for message in name_is_dns_label(namespace, false) {
                let detail = format!("{NAMESPACE_INTRO}{message}");
                errors.push(Error::invalid(
                    &namespaces_path.index(i),
                    *namespace,
                    detail,
                ));
            }
        }
    }
    errors
}

fn validate_subject(subject: &Value, path: &Path) -> ErrorList {
    const MEMBERS: [(&str, &str); 3] = [
        ("ServiceAccount", "serviceAccount"),
        ("User", "user"),
        ("Group", "group"),
    ];
    let kind = string(subject, "kind");
    if !SUBJECT_KINDS.contains(&kind) {
        return Error::not_supported(&path.child("kind"), kind, &SUBJECT_KINDS).into();
    }
    let mut errors = ErrorList::new();
    for (member_kind, member) in MEMBERS {
        let member_path = path.child(member);
        let value = field(subject, member);
        if member_kind != kind {
            continue;
        }
        let Some(value) = value else {
            let detail = format!("{member} is required when subject kind is '{kind}'");
            errors.push(Error::required(&member_path, detail));
            continue;
        };
        let name = string(value, "name");
        if name.is_empty() {
            errors.push(Error::required(&member_path.child("name"), ""));
        }
        if kind != "ServiceAccount" {
            continue;
        }
        if !name.is_empty() && name != "*" {
            for message in name_is_dns_subdomain(name, false) {
                errors.push(Error::invalid(&member_path.child("name"), name, message));
            }
        }
        let namespace = string(value, "namespace");
        let namespace_path = member_path.child("namespace");
        if namespace.is_empty() {
            let detail = "must specify namespace for service account";
            errors.push(Error::required(&namespace_path, detail));
        }
        for message in name_is_dns_label(namespace, false) {
            if !namespace.is_empty() {
                errors.push(Error::invalid(&namespace_path, namespace, message));
            }
        }
    }
    for (member_kind, member) in MEMBERS {
        if member_kind != kind && field(subject, member).is_some() {
            let detail = format!("{member} is forbidden when subject kind is not '{member_kind}'");
            errors.push(Error::forbidden(&path.child(member), detail));
        }
    }
    errors
}

fn validate_rule(rule: &Value, path: &Path) -> ErrorList {
    let mut errors = ErrorList::new();
    let subjects = list(rule, "subjects");
    if subjects.is_empty() {
        let detail = "subjects must contain at least one value";
        errors.push(Error::required(&path.child("subjects"), detail));
    }
    for (i, subject) in subjects.iter().enumerate() {
        errors.append(validate_subject(subject, &path.child("subjects").index(i)));
    }
    let (resource, non_resource) = (list(rule, "resourceRules"), list(rule, "nonResourceRules"));
    if resource.is_empty() && non_resource.is_empty() {
        let detail = "at least one of resourceRules and nonResourceRules has to be non-empty";
        errors.push(Error::required(path, detail));
    }
    for (i, rule) in resource.iter().enumerate() {
        errors.append(validate_resource_rule(
            rule,
            &path.child("resourceRules").index(i),
        ));
    }
    for (i, rule) in non_resource.iter().enumerate() {
        let path = path.child("nonResourceRules").index(i);
        errors.append(validate_non_resource_rule(rule, &path));
    }
    errors
}

fn validate_spec(name: &str, spec: &Value) -> ErrorList {
    let path = Path::new("spec");
    let mut errors = ErrorList::new();
    let precedence = int(spec, "matchingPrecedence").unwrap_or_default();
    let precedence_path = path.child("matchingPrecedence");
    if precedence <= 0 {
        errors.push(Error::invalid(
            &precedence_path,
            precedence,
            "must be a positive value",
        ));
    }
    if precedence > MAX_MATCHING_PRECEDENCE {
        let detail = format!("must not be greater than {MAX_MATCHING_PRECEDENCE}");
        errors.push(Error::invalid(&precedence_path, precedence, detail));
    }
    if precedence == 1 && name != EXEMPT {
        let detail = "only the schema named 'exempt' may have matchingPrecedence 1";
        errors.push(Error::invalid(&precedence_path, precedence, detail));
    }
    if let Some(method) = field(spec, "distinguisherMethod") {
        let kind = string(method, "type");
        if !DISTINGUISHER_METHODS.contains(&kind) {
            let path = path.child("distinguisherMethod").child("type");
            errors.push(Error::not_supported(&path, kind, &DISTINGUISHER_METHODS));
        }
    }
    let level = spec
        .pointer("/priorityLevelConfiguration/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let level_path = path.child("priorityLevelConfiguration").child("name");
    if level.is_empty() {
        errors.push(Error::required(
            &level_path,
            "must reference a priority level",
        ));
    }
    for message in name_is_dns_subdomain(level, false) {
        if !level.is_empty() {
            errors.push(Error::invalid(&level_path, level, message));
        }
    }
    for (i, rule) in list(spec, "rules").iter().enumerate() {
        errors.append(validate_rule(rule, &path.child("rules").index(i)));
    }
    errors
}

fn validate(object: &Value) -> ErrorList {
    let name = object
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut errors = validate_spec(name, spec(object));
    if let Some(fixed) = mandatory().into_iter().find(|(fixed, _)| *fixed == name)
        && semantic(spec(object)) != semantic(&fixed.1)
    {
        errors.push(Error::invalid(
            &Path::new("spec"),
            BadValue::Json(spec(object).clone()),
            format!("spec of '{name}' must equal the fixed value"),
        ));
    }
    errors.append(validate_status(object));
    errors
}

fn set_defaults(object: &mut Value) {
    if let Some(spec) = child_mut(object, "spec")
        && int(spec, "matchingPrecedence").unwrap_or_default() == 0
    {
        spec["matchingPrecedence"] = DEFAULT_MATCHING_PRECEDENCE.into();
    }
}

fn groups(names: &[&str]) -> Vec<Value> {
    names
        .iter()
        .map(|name| json!({"kind": "Group", "group": {"name": name}}))
        .collect()
}

fn users(names: &[&str]) -> Vec<Value> {
    names
        .iter()
        .map(|name| json!({"kind": "User", "user": {"name": name}}))
        .collect()
}

fn kube_system_service_accounts() -> Vec<Value> {
    vec![json!({
        "kind": "ServiceAccount",
        "serviceAccount": {"name": "*", "namespace": "kube-system"},
    })]
}

fn resource_rule(groups: &[&str], resources: &[&str], verbs: &[&str], cluster: bool) -> Value {
    let mut rule = json!({
        "verbs": verbs,
        "apiGroups": groups,
        "resources": resources,
        "namespaces": ["*"],
    });
    if cluster {
        rule["clusterScope"] = true.into();
    }
    rule
}

/// Subjects that may do everything, through resources and non-resource URLs alike.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the JSON built here borrows it"
)]
fn everything(subjects: Vec<Value>) -> Value {
    json!({
        "subjects": subjects,
        "resourceRules": [resource_rule(&["*"], &["*"], &["*"], true)],
        "nonResourceRules": [{"verbs": ["*"], "nonResourceURLs": ["*"]}],
    })
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "the JSON built here borrows it"
)]
fn schema_spec(level: &str, precedence: i64, distinguisher: &str, rule: Value) -> Value {
    let mut spec = json!({
        "priorityLevelConfiguration": {"name": level},
        "matchingPrecedence": precedence,
        "rules": [rule],
    });
    if !distinguisher.is_empty() {
        spec["distinguisherMethod"] = json!({"type": distinguisher});
    }
    spec
}

const EVERYONE: [&str; 2] = ["system:unauthenticated", "system:authenticated"];

/// The schemas the server cannot work without, by name. Their specs are fixed.
fn mandatory() -> [(&'static str, Value); 2] {
    [
        (
            EXEMPT,
            schema_spec(EXEMPT, 1, "", everything(groups(&["system:masters"]))),
        ),
        (
            CATCH_ALL,
            schema_spec(CATCH_ALL, 10000, "ByUser", everything(groups(&EVERYONE))),
        ),
    ]
}

/// The schemas a new cluster starts with, by name. These may be changed.
fn suggested() -> Vec<(&'static str, Value)> {
    const CONTROLLER_MANAGER: &str = "system:kube-controller-manager";
    const SCHEDULER: &str = "system:kube-scheduler";
    let nodes = || groups(&["system:nodes"]);
    let leases =
        |verbs: &[&str]| resource_rule(&["coordination.k8s.io"], &["leases"], verbs, false);
    let mut electors = users(&[CONTROLLER_MANAGER, SCHEDULER]);
    electors.extend(kube_system_service_accounts());
    vec![
        (
            "system-nodes",
            schema_spec("system", 500, "ByUser", everything(nodes())),
        ),
        (
            "system-node-high",
            schema_spec(
                "node-high",
                400,
                "ByUser",
                json!({
                    "subjects": nodes(),
                    "resourceRules": [
                        resource_rule(&[""], &["nodes", "nodes/status"], &["*"], true),
                        leases(&["*"]),
                    ],
                }),
            ),
        ),
        (
            "probes",
            schema_spec(
                EXEMPT,
                2,
                "",
                json!({
                    "subjects": groups(&EVERYONE),
                    "nonResourceRules": [{
                        "verbs": ["get"],
                        "nonResourceURLs": ["/healthz", "/readyz", "/livez"],
                    }],
                }),
            ),
        ),
        (
            "system-leader-election",
            schema_spec(
                "leader-election",
                100,
                "ByUser",
                json!({
                    "subjects": electors,
                    "resourceRules": [leases(&["get", "create", "update"])],
                }),
            ),
        ),
        (
            "kube-controller-manager",
            schema_spec(
                "workload-high",
                800,
                "ByNamespace",
                everything(users(&[CONTROLLER_MANAGER])),
            ),
        ),
        (
            "kube-scheduler",
            schema_spec(
                "workload-high",
                800,
                "ByNamespace",
                everything(users(&[SCHEDULER])),
            ),
        ),
        (
            "kube-system-service-accounts",
            schema_spec(
                "workload-high",
                900,
                "ByNamespace",
                everything(kube_system_service_accounts()),
            ),
        ),
        (
            "service-accounts",
            schema_spec(
                "workload-low",
                9000,
                "ByUser",
                everything(groups(&["system:serviceaccounts"])),
            ),
        ),
        (
            "global-default",
            schema_spec(
                "global-default",
                9900,
                "ByUser",
                everything(groups(&EVERYONE)),
            ),
        ),
        // The administrator's credential is not in `system:masters`; without this it
        // would queue with everyone else.
        (
            "vibernetes-cluster-admins",
            schema_spec(EXEMPT, 2, "", everything(groups(&[ADMIN_GROUP]))),
        ),
    ]
}

/// The FlowSchemas a new cluster starts with.
pub(super) fn bootstrap_objects() -> Vec<Value> {
    mandatory()
        .into_iter()
        .chain(suggested())
        .map(|(name, spec)| bootstrap_object("FlowSchema", name, spec))
        .collect()
}

impl Strategy for FlowSchema {
    fn columns(&self) -> &'static [Column] {
        const COLUMNS: [Column; 6] = [
            NAME_COLUMN,
            Column::new(
                "PriorityLevel",
                "string",
                "`name` is the name of the priority level configuration being referenced \
                 Required.",
            ),
            Column::new(
                "MatchingPrecedence",
                "string",
                "`matchingPrecedence` is used to choose among the FlowSchemas that match a \
                 given request. The chosen FlowSchema is among those with the numerically \
                 lowest (which we take to be logically highest) MatchingPrecedence.  Each \
                 MatchingPrecedence value must be ranged in [1,10000]. Note that if the \
                 precedence is not specified, it will be set to 1000 as default.",
            ),
            Column::new(
                "DistinguisherMethod",
                "string",
                "`distinguisherMethod` defines how to compute the flow distinguisher for \
                 requests that match this schema. `nil` specifies that the distinguisher is \
                 disabled and thus will always be the empty string.",
            ),
            AGE_COLUMN,
            Column::new(
                "MissingPL",
                "string",
                "references a broken or non-existent PriorityLevelConfiguration",
            ),
        ];
        &COLUMNS
    }

    fn cells(&self, object: &Value) -> Vec<Value> {
        let spec = spec(object);
        let method = field(spec, "distinguisherMethod").map_or("<none>", |m| string(m, "type"));
        let status = object.get("status").unwrap_or(&Value::Null);
        let dangling = list(status, "conditions")
            .iter()
            .find(|condition| string(condition, "type") == "Dangling")
            .map_or("?", |condition| string(condition, "status"));
        vec![
            spec.pointer("/priorityLevelConfiguration/name")
                .cloned()
                .unwrap_or_else(|| "".into()),
            int(spec, "matchingPrecedence").unwrap_or_default().into(),
            method.into(),
            dangling.into(),
        ]
    }

    fn prepare_for_create(&self, _ctx: &Context<'_>, object: &mut Value) {
        remove(object, "status");
        set_defaults(object);
    }

    fn prepare_for_update(&self, _ctx: &Context<'_>, object: &mut Value, _old: &Value) {
        set_defaults(object);
    }

    fn validate(&self, _ctx: &Context<'_>, object: &Value) -> ErrorList {
        validate(object)
    }

    fn validate_update(&self, ctx: &Context<'_>, object: &Value, _old: &Value) -> ErrorList {
        match ctx.subresource {
            Some("status") => validate_status(object),
            _ => validate(object),
        }
    }
}

#[cfg(test)]
mod tests {
    use v8s_api::ident::{GroupVersionResource, ResourceScope};
    use v8s_store::{Config, Memory, Store};

    use super::*;
    use crate::registry::{Registry, WriteOptions, system_user};

    const RULE: &str = "spec.rules[0]";

    fn schema(name: &str, precedence: i64, rule: Value) -> Value {
        json!({
            "metadata": {"name": name},
            "spec": schema_spec("system-bar", precedence, "ByUser", rule),
        })
    }

    fn with_rule(rule: Value) -> Value {
        schema("system-foo", 50, rule)
    }

    #[allow(
        clippy::needless_pass_by_value,
        reason = "the JSON built here borrows it"
    )]
    fn with_subject(subject: Value) -> Value {
        with_rule(json!({
            "subjects": [subject],
            "nonResourceRules": [{"verbs": ["*"], "nonResourceURLs": ["*"]}],
        }))
    }

    #[allow(
        clippy::needless_pass_by_value,
        reason = "the JSON built here borrows it"
    )]
    fn with_resource_rule(rule: Value) -> Value {
        with_rule(json!({"subjects": users(&["noxu"]), "resourceRules": [rule]}))
    }

    fn texts(object: &Value) -> Vec<String> {
        validate(object).iter().map(ToString::to_string).collect()
    }

    fn quoted(values: &[&str]) -> String {
        values
            .iter()
            .map(|v| format!("{v:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    #[test]
    fn validation_table() {
        let everything_for = |subjects| everything(subjects);
        let label = v8s_api::meta::validation::name_is_dns_label("-foo", false).remove(0);
        let subdomain =
            v8s_api::meta::validation::name_is_dns_subdomain("system+++$$", false).remove(0);
        let mut bad_level = with_rule(everything_for(users(&["noxu"])));
        bad_level["spec"]["priorityLevelConfiguration"]["name"] = "system+++$$".into();
        let mut bad_exempt = json!({"metadata": {"name": EXEMPT}, "spec": mandatory()[0].1});
        bad_exempt["spec"]["rules"][0]["subjects"] = groups(&["system:authenticated"]).into();
        let mut bad_catch_all = json!({"metadata": {"name": CATCH_ALL}, "spec": mandatory()[1].1});
        bad_catch_all["spec"]["matchingPrecedence"] = 9999.into();
        let cases: Vec<(&str, Value, Vec<String>)> = vec![
            (
                "neither resource nor non-resource rules",
                with_rule(json!({"subjects": users(&["noxu"])})),
                vec![format!(
                    "{RULE}: Required value: at least one of resourceRules and nonResourceRules \
                     has to be non-empty"
                )],
            ),
            (
                "wildcards everywhere",
                with_rule(everything_for(users(&["noxu"]))),
                vec![],
            ),
            (
                "service account subject carrying the other members",
                with_subject(json!({
                    "kind": "ServiceAccount", "user": {"name": "fred"}, "group": {"name": "fred"},
                })),
                vec![
                    format!(
                        "{RULE}.subjects[0].serviceAccount: Required value: serviceAccount is required when subject kind is 'ServiceAccount'"
                    ),
                    format!(
                        "{RULE}.subjects[0].user: Forbidden: user is forbidden when subject kind is not 'User'"
                    ),
                    format!(
                        "{RULE}.subjects[0].group: Forbidden: group is forbidden when subject kind is not 'Group'"
                    ),
                ],
            ),
            (
                "user subject carrying the other members",
                with_subject(json!({
                    "kind": "User",
                    "group": {"name": "fred"},
                    "serviceAccount": {"namespace": "s", "name": "n"},
                })),
                vec![
                    format!(
                        "{RULE}.subjects[0].user: Required value: user is required when subject kind is 'User'"
                    ),
                    format!(
                        "{RULE}.subjects[0].serviceAccount: Forbidden: serviceAccount is forbidden when subject kind is not 'ServiceAccount'"
                    ),
                    format!(
                        "{RULE}.subjects[0].group: Forbidden: group is forbidden when subject kind is not 'Group'"
                    ),
                ],
            ),
            (
                "group subject carrying the other members",
                with_subject(json!({
                    "kind": "Group",
                    "user": {"name": "fred"},
                    "serviceAccount": {"namespace": "s", "name": "n"},
                })),
                vec![
                    format!(
                        "{RULE}.subjects[0].group: Required value: group is required when subject kind is 'Group'"
                    ),
                    format!(
                        "{RULE}.subjects[0].serviceAccount: Forbidden: serviceAccount is forbidden when subject kind is not 'ServiceAccount'"
                    ),
                    format!(
                        "{RULE}.subjects[0].user: Forbidden: user is forbidden when subject kind is not 'User'"
                    ),
                ],
            ),
            (
                "the exempt schema",
                json!({"metadata": {"name": EXEMPT}, "spec": mandatory()[0].1}),
                vec![],
            ),
            (
                "the exempt schema with another spec",
                bad_exempt.clone(),
                vec![format!(
                    "spec: Invalid value: {}: spec of 'exempt' must equal the fixed value",
                    bad_exempt["spec"]
                )],
            ),
            (
                "the catch-all schema with another spec",
                bad_catch_all.clone(),
                vec![format!(
                    "spec: Invalid value: {}: spec of 'catch-all' must equal the fixed value",
                    bad_catch_all["spec"]
                )],
            ),
            (
                "the catch-all schema",
                json!({"metadata": {"name": CATCH_ALL}, "spec": mandatory()[1].1}),
                vec![],
            ),
            (
                "precedence 1 outside the exempt schema",
                schema("fred", 1, everything_for(groups(&["gorp"]))),
                vec![
                    "spec.matchingPrecedence: Invalid value: 1: only the schema named 'exempt' \
                     may have matchingPrecedence 1"
                        .into(),
                ],
            ),
            (
                "wildcards mixed with particulars",
                with_resource_rule(json!({
                    "verbs": ["*", "create"],
                    "apiGroups": ["*", "tak"],
                    "resources": ["*", "tok"],
                    "namespaces": ["*"],
                })),
                vec![
                    format!(
                        "{RULE}.resourceRules[0].verbs: Invalid value: [\"*\",\"create\"]: if '*' is present, must not specify other verbs"
                    ),
                    format!(
                        "{RULE}.resourceRules[0].apiGroups: Invalid value: [\"*\",\"tak\"]: if '*' is present, must not specify other api groups"
                    ),
                    format!(
                        "{RULE}.resourceRules[0].resources: Invalid value: [\"*\",\"tok\"]: if '*' is present, must not specify other resources"
                    ),
                ],
            ),
            (
                "resource and non-resource rules together",
                with_rule(json!({
                    "subjects": users(&["noxu"]),
                    "resourceRules": [resource_rule(&["apps"], &["deployments"], &["get"], false)],
                    "nonResourceRules": [{"verbs": ["get"], "nonResourceURLs": ["/apis/*"]}],
                })),
                vec![],
            ),
            (
                "wildcard URL mixed with particulars",
                with_rule(json!({
                    "subjects": users(&["noxu"]),
                    "nonResourceRules": [{"verbs": ["*"], "nonResourceURLs": ["*", "tik"]}],
                })),
                vec![format!(
                    "{RULE}.nonResourceRules[0].nonResourceURLs: Invalid value: [\"*\",\"tik\"]: \
                     if '*' is present, must not specify other non-resource URLs"
                )],
            ),
            (
                "unknown subject kind",
                with_subject(json!({"kind": "FooKind"})),
                vec![format!(
                    "{RULE}.subjects[0].kind: Unsupported value: \"FooKind\": supported values: {}",
                    quoted(&SUBJECT_KINDS)
                )],
            ),
            (
                "unknown verb",
                with_resource_rule(resource_rule(&["apps"], &["deployments"], &["feed"], false)),
                vec![format!(
                    "{RULE}.resourceRules[0].verbs: Unsupported value: [\"feed\"]: supported \
                     values: {}",
                    quoted(&VERBS)
                )],
            ),
            (
                "priority level name that is no subdomain",
                bad_level,
                vec![format!(
                    "spec.priorityLevelConfiguration.name: Invalid value: \"system+++$$\": \
                     {subdomain}"
                )],
            ),
            (
                "service account without namespace",
                with_subject(json!({"kind": "ServiceAccount", "serviceAccount": {"name": "noxu"}})),
                vec![format!(
                    "{RULE}.subjects[0].serviceAccount.namespace: Required value: must specify \
                     namespace for service account"
                )],
            ),
            (
                "subject without kind",
                with_subject(json!({"user": {"name": "noxu"}})),
                vec![format!(
                    "{RULE}.subjects[0].kind: Unsupported value: \"\": supported values: {}",
                    quoted(&SUBJECT_KINDS)
                )],
            ),
            (
                "no namespaces and not cluster scoped",
                with_resource_rule(json!({
                    "verbs": ["*"], "apiGroups": ["*"], "resources": ["*"],
                })),
                vec![format!(
                    "{RULE}.resourceRules[0].namespaces: Required value: resource rules that are \
                     not cluster scoped must supply at least one namespace"
                )],
            ),
            (
                "cluster scoped without namespaces",
                with_resource_rule(json!({
                    "verbs": ["*"], "apiGroups": ["*"], "resources": ["*"], "clusterScope": true,
                })),
                vec![],
            ),
            (
                "cluster scoped with every namespace",
                with_resource_rule(resource_rule(&["*"], &["*"], &["*"], true)),
                vec![],
            ),
            (
                "every namespace mixed with particulars",
                with_resource_rule(json!({
                    "verbs": ["*"], "apiGroups": ["*"], "resources": ["*"],
                    "namespaces": ["foo", "*"],
                })),
                vec![format!(
                    "{RULE}.resourceRules[0].namespaces: Invalid value: [\"foo\",\"*\"]: if '*' \
                     is present, must not specify other namespaces"
                )],
            ),
            (
                "namespace that is no label",
                with_resource_rule(json!({
                    "verbs": ["*"], "apiGroups": ["*"], "resources": ["*"], "namespaces": ["-foo"],
                })),
                vec![format!(
                    "{RULE}.resourceRules[0].namespaces[0]: Invalid value: \"-foo\": \
                     {NAMESPACE_INTRO}{label}"
                )],
            ),
            (
                "precedence above the maximum",
                schema("system-foo", 10001, everything_for(users(&["noxu"]))),
                vec![
                    "spec.matchingPrecedence: Invalid value: 10001: must not be greater than \
                     10000"
                        .into(),
                ],
            ),
        ];
        for (name, object, expected) in cases {
            assert_eq!(texts(&object), expected, "{name}");
        }
    }

    #[test]
    fn status_table() {
        let with_conditions = |conditions: Value| {
            let mut object = with_rule(everything(users(&["noxu"])));
            object["status"] = json!({"conditions": conditions});
            object
        };
        assert_eq!(texts(&with_conditions(json!([]))), [""; 0]);
        assert_eq!(
            texts(&with_conditions(json!([{"type": "1"}, {"type": "1"}]))),
            ["status.conditions[1].type: Duplicate value: \"1\""]
        );
        assert_eq!(
            texts(&with_conditions(json!([{"type": ""}]))),
            ["status.conditions[0].type: Required value"]
        );
    }

    #[test]
    fn non_resource_url_table() {
        for (url, expected) in [
            ("", Some("must not be empty")),
            ("foo", Some("must start with slash")),
            ("/", None),
            ("//", Some("must not contain double slash")),
            ("/foo", None),
            ("/////", Some("must not contain double slash")),
            ("/foo/", None),
            ("/apis/*", None),
            ("/*/foo", Some("wildcard can only do suffix matching")),
            ("/foo /bar", Some("must not contain white-space")),
            ("foo*", Some("must start with slash")),
            ("/foo*", Some("wildcard can only do suffix matching")),
            ("/*/*", Some("wildcard can only do suffix matching")),
        ] {
            assert_eq!(non_resource_url_error(url), expected, "{url:?}");
        }
    }

    #[test]
    fn bootstrap_objects_are_valid() {
        let objects = bootstrap_objects();
        assert_eq!(objects.len(), 12);
        for object in &objects {
            assert_eq!(texts(object), [""; 0], "{}", object["metadata"]["name"]);
        }
        assert_eq!(
            FlowSchema.cells(&objects[0]),
            [json!("exempt"), json!(1), json!("<none>"), json!("?")]
        );
    }

    #[tokio::test]
    async fn precedence_is_defaulted_and_status_has_its_own_path() {
        let config = Registry::store_config(Config::default());
        let registry = Registry::new(Store::open(Box::new(Memory::new()), config).unwrap());
        let scope = ResourceScope::all(GroupVersionResource::from_static(
            super::super::flowcontrol::GROUP,
            "v1",
            "flowschemas",
        ));
        let user = system_user("test");
        let options = WriteOptions::default();
        let mut body = with_rule(everything(users(&["noxu"])));
        remove(&mut body["spec"], "matchingPrecedence");
        body["status"] = json!({"conditions": [{"type": "Dangling", "status": "True"}]});
        let created = registry
            .create(&user, &scope, body.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let mut object: Value = serde_json::from_slice(&created.object).unwrap();
        assert_eq!(object["spec"]["matchingPrecedence"], 1000);
        assert!(object.get("status").is_none());

        object["status"] = json!({"conditions": [{"type": "Dangling", "status": "False"}]});
        object["spec"]["matchingPrecedence"] = 7.into();
        let target = scope.object("system-foo").subresource("status");
        let written = registry
            .update(&user, &target, object.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let written: Value = serde_json::from_slice(&written.object).unwrap();
        assert_eq!(written["spec"]["matchingPrecedence"], 1000);
        assert_eq!(FlowSchema.cells(&written)[3], "False");

        // Who writes the status does not write labels, finalizers or owners with it.
        let mut grasping = written.clone();
        grasping["metadata"]["labels"] = json!({"taken": "yes"});
        grasping["metadata"]["annotations"] = json!({"taken": "yes"});
        grasping["metadata"]["finalizers"] = json!(["example.com/held"]);
        grasping["metadata"]["ownerReferences"] = json!([{
            "apiVersion": "v1",
            "kind": "Node",
            "name": "n",
            "uid": "11111111-2222-3333-4444-555555555555",
        }]);
        let kept = registry
            .update(&user, &target, grasping.to_string().as_bytes(), &options)
            .await
            .unwrap();
        let kept: Value = serde_json::from_slice(&kept.object).unwrap();
        for field in ["labels", "annotations", "finalizers", "ownerReferences"] {
            assert_eq!(
                kept["metadata"][field], written["metadata"][field],
                "{field}"
            );
        }
        object["metadata"]["resourceVersion"] = kept["metadata"]["resourceVersion"].clone();

        object["status"] = json!({"conditions": [{"type": "a"}, {"type": "a"}]});
        let refused = registry
            .update(&user, &target, object.to_string().as_bytes(), &options)
            .await
            .unwrap_err();
        assert!(
            refused
                .message
                .contains("status.conditions[1].type: Duplicate value: "),
            "{}",
            refused.message
        );
    }
}
