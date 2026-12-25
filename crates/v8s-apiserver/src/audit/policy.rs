//! The audit policy: at which level a request is recorded and which of its stages are
//! left out, by the first of its rules that matches. Reads `audit.k8s.io/v1` Policy files.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use v8s_api::meta::validation::name_is_dns_subdomain;
use v8s_api::patch::yaml;
use v8s_api::status::field::{Error as FieldError, ErrorList, Path as FieldPath};

use super::Stage;
use crate::authz::Attributes;

const API_VERSION: &str = "audit.k8s.io/v1";
/// Starts the keys of annotations that hold the patch of a mutating webhook.
pub(crate) const PATCH_PREFIX: &str = "patch.webhook.admission.k8s.io/";

/// How much of a request is recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Level {
    None,
    Metadata,
    /// With the object of the request.
    Request,
    /// With the objects of the request and of the response.
    RequestResponse,
}

impl Level {
    const NAMES: [&str; 4] = ["None", "Metadata", "Request", "RequestResponse"];

    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "None" => Self::None,
            "Metadata" => Self::Metadata,
            "Request" => Self::Request,
            "RequestResponse" => Self::RequestResponse,
            _ => return None,
        })
    }

    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Metadata => "Metadata",
            Self::Request => "Request",
            Self::RequestResponse => "RequestResponse",
        }
    }
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("audit policy {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("audit policy: {0}")]
    Decode(String),
    #[error(
        "audit policy: expected kind Policy of \"audit.k8s.io/v1\", found kind {kind:?} of {api_version:?}"
    )]
    Kind { api_version: String, kind: String },
    #[error("audit policy: {0}")]
    Invalid(String),
    #[error("audit policy: it has no rules")]
    Empty,
}

/// What the policy says about one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub level: Level,
    omitted: Stages,
    /// Whether recorded objects go without `metadata.managedFields`.
    pub omit_managed_fields: bool,
}

impl Decision {
    /// Whether an event is written for `stage`.
    #[must_use]
    pub fn records(&self, stage: Stage) -> bool {
        self.level != Level::None && !self.omitted.contains(stage)
    }

    /// Whether events carry the annotation `key`: a patch is part of the object, which
    /// the lower levels leave out.
    pub(super) fn records_annotation(&self, key: &str) -> bool {
        self.level >= Level::Request || !key.starts_with(PATCH_PREFIX)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Stages(u8);

impl Stages {
    fn of(stages: &[Stage]) -> Self {
        Self(stages.iter().fold(0, |set, stage| set | Self::bit(*stage)))
    }

    fn bit(stage: Stage) -> u8 {
        1 << stage as u8
    }

    fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    fn contains(self, stage: Stage) -> bool {
        self.0 & Self::bit(stage) != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    decision: Decision,
    users: Vec<String>,
    user_groups: Vec<String>,
    verbs: Vec<String>,
    resources: Vec<GroupResources>,
    namespaces: Vec<String>,
    non_resource_urls: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GroupResources {
    #[serde(default)]
    group: Option<String>,
    #[serde(default, deserialize_with = "list")]
    resources: Vec<String>,
    #[serde(default, deserialize_with = "list")]
    resource_names: Vec<String>,
    #[serde(flatten)]
    unknown: Unknown,
}

/// Fields the format does not have. They are named in a warning and otherwise ignored.
#[derive(Debug, Clone, Default, Deserialize)]
struct Unknown(BTreeMap<String, IgnoredAny>);

impl PartialEq for Unknown {
    fn eq(&self, other: &Self) -> bool {
        self.0.keys().eq(other.0.keys())
    }
}

impl Eq for Unknown {}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WirePolicy {
    #[serde(default, rename = "metadata")]
    _metadata: Option<IgnoredAny>,
    #[serde(default, deserialize_with = "list")]
    rules: Vec<WireRule>,
    #[serde(default, deserialize_with = "list")]
    omit_stages: Vec<String>,
    #[serde(default)]
    omit_managed_fields: Option<bool>,
    #[serde(flatten)]
    unknown: Unknown,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRule {
    #[serde(default)]
    level: Option<String>,
    #[serde(default, deserialize_with = "list")]
    users: Vec<String>,
    #[serde(default, deserialize_with = "list")]
    user_groups: Vec<String>,
    #[serde(default, deserialize_with = "list")]
    verbs: Vec<String>,
    #[serde(default, deserialize_with = "list")]
    resources: Vec<GroupResources>,
    #[serde(default, deserialize_with = "list")]
    namespaces: Vec<String>,
    #[serde(default, rename = "nonResourceURLs", deserialize_with = "list")]
    non_resource_urls: Vec<String>,
    #[serde(default, deserialize_with = "list")]
    omit_stages: Vec<String>,
    #[serde(default)]
    omit_managed_fields: Option<bool>,
    #[serde(flatten)]
    unknown: Unknown,
}

/// A list that may be written as `null`.
fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>>(from: D) -> Result<Vec<T>, D::Error> {
    Option::<Vec<T>>::deserialize(from).map(Option::unwrap_or_default)
}

impl Default for Policy {
    /// Who did what to which object and how it ended, for every request, and never a body.
    /// A watch is recorded once, when it starts.
    fn default() -> Self {
        let rule = |verbs: &[&str], omitted: &[Stage]| Rule {
            decision: Decision {
                level: Level::Metadata,
                omitted: Stages::of(omitted),
                omit_managed_fields: false,
            },
            users: Vec::new(),
            user_groups: Vec::new(),
            verbs: verbs.iter().map(ToString::to_string).collect(),
            resources: Vec::new(),
            namespaces: Vec::new(),
            non_resource_urls: Vec::new(),
        };
        Self {
            rules: vec![
                rule(
                    &["watch"],
                    &[Stage::RequestReceived, Stage::ResponseComplete],
                ),
                rule(&[], &[Stage::RequestReceived]),
            ],
        }
    }
}

impl Policy {
    /// Reads a policy file.
    ///
    /// # Errors
    /// The file cannot be read or holds no valid policy.
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let text = std::fs::read(path).map_err(|source| PolicyError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text)
    }

    /// Reads a policy from YAML or JSON.
    ///
    /// # Errors
    /// The text holds no valid policy.
    pub fn parse(text: &[u8]) -> Result<Self, PolicyError> {
        let decode = |error: &dyn std::fmt::Display| PolicyError::Decode(error.to_string());
        let mut value = yaml::to_value(text).map_err(|e| decode(&e))?;
        let mut type_field = |key: &str| {
            let field = value.as_object_mut().and_then(|object| object.remove(key));
            field
                .and_then(|field| field.as_str().map(str::to_owned))
                .unwrap_or_default()
        };
        let (api_version, kind) = (type_field("apiVersion"), type_field("kind"));
        if api_version != API_VERSION || kind != "Policy" {
            return Err(PolicyError::Kind { api_version, kind });
        }
        let wire: WirePolicy = serde_json::from_value(value).map_err(|e| decode(&e))?;
        for complaint in yaml::duplicate_keys(text).into_iter().chain(wire.unknown()) {
            tracing::warn!("audit policy: {complaint}; ignored");
        }
        Self::new(wire)
    }

    fn new(wire: WirePolicy) -> Result<Self, PolicyError> {
        let mut errors = ErrorList::new();
        let everywhere = stages(
            &wire.omit_stages,
            &FieldPath::new("omitStages"),
            &mut errors,
        );
        let omit_managed_fields = wire.omit_managed_fields.unwrap_or_default();
        let path = FieldPath::new("rules");
        let mut rules = Vec::with_capacity(wire.rules.len());
        for (index, rule) in wire.rules.into_iter().enumerate() {
            let path = path.index(index);
            let level = level(rule.level.as_deref(), &path.child("level"), &mut errors);
            validate_urls(&rule, &path.child("nonResourceURLs"), &mut errors);
            validate_resources(&rule.resources, &path.child("resources"), &mut errors);
            let omitted = stages(&rule.omit_stages, &path.child("omitStages"), &mut errors);
            rules.push(Rule {
                decision: Decision {
                    level,
                    omitted: omitted.union(everywhere),
                    omit_managed_fields: rule.omit_managed_fields.unwrap_or(omit_managed_fields),
                },
                users: rule.users,
                user_groups: rule.user_groups,
                verbs: rule.verbs,
                resources: rule.resources,
                namespaces: rule.namespaces,
                non_resource_urls: rule.non_resource_urls,
            });
        }
        if !errors.is_empty() {
            let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
            return Err(PolicyError::Invalid(messages.join("; ")));
        }
        if rules.is_empty() {
            return Err(PolicyError::Empty);
        }
        Ok(Self { rules })
    }

    /// What is recorded of a request; nothing when no rule matches it.
    #[must_use]
    pub fn decide(&self, request: &Attributes<'_>) -> Decision {
        self.rules.iter().find(|rule| rule.matches(request)).map_or(
            Decision {
                level: Level::None,
                omitted: Stages::default(),
                omit_managed_fields: false,
            },
            |rule| rule.decision,
        )
    }

    /// The resources that carry credentials and whose objects this policy writes to the
    /// log, as `<resource>[/<subresource>]`.
    #[must_use]
    pub fn exposes(&self) -> Vec<&'static str> {
        const CREDENTIALS: [(&str, &str, &str, &str); 3] = [
            ("", "secrets", "", "secrets"),
            ("", "serviceaccounts", "token", "serviceaccounts/token"),
            ("authentication.k8s.io", "tokenreviews", "", "tokenreviews"),
        ];
        CREDENTIALS
            .into_iter()
            .filter(|(group, resource, subresource, _)| {
                for rule in &self.rules {
                    let Some(always) = rule.concerns(group, resource, subresource) else {
                        continue;
                    };
                    if rule.decision.level >= Level::Request {
                        return true;
                    }
                    if always {
                        break;
                    }
                }
                false
            })
            .map(|(.., name)| name)
            .collect()
    }
}

impl WirePolicy {
    fn unknown(&self) -> Vec<String> {
        let mut found = Vec::new();
        let mut note = |path: String, unknown: &Unknown| {
            found.extend(
                unknown
                    .0
                    .keys()
                    .map(|field| format!("unknown field \"{path}{field}\"")),
            );
        };
        note(String::new(), &self.unknown);
        for (index, rule) in self.rules.iter().enumerate() {
            note(format!("rules[{index}]."), &rule.unknown);
            for (inner, resources) in rule.resources.iter().enumerate() {
                note(
                    format!("rules[{index}].resources[{inner}]."),
                    &resources.unknown,
                );
            }
        }
        found
    }
}

fn level(name: Option<&str>, path: &FieldPath, errors: &mut ErrorList) -> Level {
    let name = name.unwrap_or_default();
    if let Some(level) = Level::parse(name) {
        return level;
    }
    errors.push(if name.is_empty() {
        FieldError::required(path, "")
    } else {
        FieldError::not_supported(path, name, &Level::NAMES)
    });
    Level::None
}

fn stages(names: &[String], path: &FieldPath, errors: &mut ErrorList) -> Stages {
    let mut found = Vec::with_capacity(names.len());
    for (index, name) in names.iter().enumerate() {
        match Stage::ALL.into_iter().find(|stage| stage.name() == name) {
            Some(stage) => found.push(stage),
            None => {
                let allowed = Stage::ALL.map(Stage::name).join(",");
                errors.push(FieldError::invalid(
                    &path.index(index),
                    name.as_str(),
                    format!("allowed stages are {allowed}"),
                ));
            }
        }
    }
    Stages::of(&found)
}

fn validate_urls(rule: &WireRule, path: &FieldPath, errors: &mut ErrorList) {
    for (index, url) in rule.non_resource_urls.iter().enumerate() {
        if url == "*" {
            continue;
        }
        let mut refuse = |detail: &str| {
            errors.push(FieldError::invalid(
                &path.index(index),
                url.as_str(),
                detail,
            ));
        };
        if !url.starts_with('/') {
            refuse("non-resource URL rules must begin with a '/' character");
        }
        if url.strip_suffix('*').unwrap_or(url).contains('*') {
            refuse("non-resource URL wildcards '*' must be the final character of the rule");
        }
    }
    if !rule.non_resource_urls.is_empty()
        && !(rule.resources.is_empty() && rule.namespaces.is_empty())
    {
        errors.push(FieldError::invalid(
            path,
            rule.non_resource_urls.join(","),
            "rules cannot apply to both regular resources and non-resource URLs",
        ));
    }
}

fn validate_resources(resources: &[GroupResources], path: &FieldPath, errors: &mut ErrorList) {
    for covered in resources {
        let group = covered.group();
        if !group.is_empty() && group != "*" {
            let wrong = name_is_dns_subdomain(group, false);
            if !wrong.is_empty() {
                let detail = wrong.join(",");
                errors.push(FieldError::invalid(&path.child("group"), group, detail));
            }
        }
        if !covered.resource_names.is_empty() && covered.resources.is_empty() {
            errors.push(FieldError::invalid(
                &path.child("resourceNames"),
                covered.resource_names.join(","),
                "using resourceNames requires at least one resource",
            ));
        }
    }
}

fn names(list: &[String], value: &str) -> bool {
    list.iter().any(|item| item == value)
}

impl Rule {
    /// None for a rule that matches no request for the resource, else whether it matches
    /// all of them.
    fn concerns(&self, group: &str, resource: &str, subresource: &str) -> Option<bool> {
        let mut always = self.users.is_empty()
            && self.user_groups.is_empty()
            && self.verbs.is_empty()
            && self.namespaces.is_empty();
        if !self.resources.is_empty() {
            let mut covering = self
                .resources
                .iter()
                .filter(|covered| covered.covers(group, resource, subresource))
                .peekable();
            covering.peek()?;
            always &= covering.any(|covered| covered.resource_names.is_empty());
        }
        self.non_resource_urls.is_empty().then_some(always)
    }

    fn matches(&self, request: &Attributes<'_>) -> bool {
        let user = request.user;
        if !self.users.is_empty() && !names(&self.users, &user.name) {
            return false;
        }
        if !self.user_groups.is_empty()
            && !user
                .groups
                .iter()
                .any(|group| names(&self.user_groups, group))
        {
            return false;
        }
        if !self.verbs.is_empty() && !names(&self.verbs, request.verb) {
            return false;
        }
        if !self.namespaces.is_empty() || !self.resources.is_empty() {
            return self.matches_resource(request);
        }
        if !self.non_resource_urls.is_empty() {
            return !request.is_resource_request
                && self
                    .non_resource_urls
                    .iter()
                    .any(|url| url_matches(request.path, url));
        }
        true
    }

    fn matches_resource(&self, request: &Attributes<'_>) -> bool {
        if !request.is_resource_request {
            return false;
        }
        // What has no namespace has the empty one.
        if !self.namespaces.is_empty() && !names(&self.namespaces, request.namespace) {
            return false;
        }
        self.resources.is_empty()
            || self.resources.iter().any(|covered| {
                covered.covers(request.api_group, request.resource, request.subresource)
                    && (covered.resource_names.is_empty()
                        || names(&covered.resource_names, request.name))
            })
    }
}

fn url_matches(path: &str, url: &str) -> bool {
    url == "*"
        || url == path
        || url
            .strip_suffix('*')
            .is_some_and(|prefix| path.starts_with(prefix.trim_end_matches('*')))
}

impl GroupResources {
    fn group(&self) -> &str {
        self.group.as_deref().unwrap_or_default()
    }

    /// Whether the entry is about a resource, whatever the name of the object.
    fn covers(&self, group: &str, resource: &str, subresource: &str) -> bool {
        if self.group() != group && self.group() != "*" {
            return false;
        }
        self.resources.is_empty()
            || self
                .resources
                .iter()
                .any(|pattern| match pattern.split_once('/') {
                    None => pattern == "*" || (subresource.is_empty() && pattern == resource),
                    Some((left, "*")) => left == resource,
                    Some((left, right)) => {
                        !subresource.is_empty()
                            && right == subresource
                            && (left == "*" || left == resource)
                    }
                })
    }
}

#[cfg(test)]
mod tests {
    use http::Method;

    use super::*;
    use crate::authn::UserInfo;
    use crate::request_info::RequestInfo;

    fn user(name: &str, groups: &[&str]) -> UserInfo {
        UserInfo {
            name: name.to_owned(),
            groups: groups.iter().map(ToString::to_string).collect(),
            ..UserInfo::default()
        }
    }

    fn policy(rules: &str) -> Policy {
        let text = format!("apiVersion: audit.k8s.io/v1\nkind: Policy\n{rules}");
        Policy::parse(text.as_bytes()).unwrap()
    }

    fn decide(policy: &Policy, user: &UserInfo, method: &Method, path: &str) -> Decision {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let request = RequestInfo::resolve(method, path, Some(query)).unwrap();
        policy.decide(&Attributes::new(user, &request))
    }

    #[test]
    fn the_patches_of_webhooks_are_recorded_where_objects_are() {
        let jane = user("jane", &[]);
        for (level, recorded) in [
            (Level::Metadata, false),
            (Level::Request, true),
            (Level::RequestResponse, true),
        ] {
            let policy = policy(&format!("rules:\n- level: {}\n", level.name()));
            let decision = decide(&policy, &jane, &Method::POST, "/api/v1/namespaces");
            assert_eq!(decision.level, level);
            let key = "patch.webhook.admission.k8s.io/round_0_index_0";
            assert_eq!(decision.records_annotation(key), recorded, "{level:?}");
            let key = "mutation.webhook.admission.k8s.io/round_0_index_0";
            assert!(decision.records_annotation(key), "{level:?}");
        }
    }

    #[test]
    fn the_first_matching_rule_decides() {
        let policy = policy(
            r#"
rules:
- level: None
  users: ["system:kube-proxy"]
  verbs: ["watch"]
- level: None
  userGroups: ["system:nodes"]
  nonResourceURLs: ["/api*", "/version"]
- level: Metadata
  resources:
  - group: ""
    resources: ["secrets", "pods/log", "nodes/*", "*/scale"]
- level: Request
  namespaces: ["kube-system"]
  resources:
  - resources: ["configmaps"]
    resourceNames: ["controller-leader"]
- level: RequestResponse
  namespaces: [""]
  resources: [{group: "*", resources: ["*"]}]
"#,
        );
        let jane = user("jane", &["devs"]);
        let node = user("system:node:a", &["system:nodes"]);
        let proxy = user("system:kube-proxy", &[]);
        let level = |user: &UserInfo, path: &str| decide(&policy, user, &Method::GET, path).level;
        let in_system = "/api/v1/namespaces/kube-system";
        let cases = [
            (&proxy, "/api/v1/services?watch=true", Level::None),
            (&node, "/api/v1", Level::None),
            (&node, "/version", Level::None),
            (&node, "/versions", Level::None),
            (&jane, "/version", Level::None),
            (&jane, "/api/v1/namespaces/a/secrets/s", Level::Metadata),
            (&jane, "/api/v1/namespaces/a/pods/p/log", Level::Metadata),
            (&jane, "/api/v1/namespaces/a/pods/p", Level::None),
            (&jane, "/api/v1/nodes/n/proxy", Level::Metadata),
            (&jane, "/api/v1/nodes/n", Level::Metadata),
            (&jane, "/api/v1/namespaces/a", Level::None),
            (&jane, "/api/v1/persistentvolumes/v", Level::RequestResponse),
            (
                &jane,
                "/api/v1/namespaces/a/replicationcontrollers/r/scale",
                Level::Metadata,
            ),
            (
                &jane,
                "/apis/apps/v1/namespaces/a/deployments/d/scale",
                Level::None,
            ),
            (
                &jane,
                "/apis/rbac.authorization.k8s.io/v1/clusterroles",
                Level::RequestResponse,
            ),
        ];
        for (user, path, expected) in cases {
            assert_eq!(level(user, path), expected, "{} {path}", user.name);
        }
        assert_eq!(
            level(&jane, &format!("{in_system}/configmaps/controller-leader")),
            Level::Request
        );
        assert_eq!(
            level(&jane, &format!("{in_system}/configmaps/other")),
            Level::None
        );
    }

    #[test]
    fn a_rule_adds_to_the_stages_and_overrides_the_managed_fields_of_the_policy() {
        let policy = policy(
            "omitStages: [RequestReceived]\n\
             omitManagedFields: true\n\
             rules:\n\
             - {level: Request, verbs: [get], omitStages: [ResponseStarted], omitManagedFields: false}\n\
             - {level: Metadata}\n",
        );
        let jane = user("jane", &[]);
        let get = decide(&policy, &jane, &Method::GET, "/api/v1/nodes/n");
        assert!(!get.records(Stage::RequestReceived) && !get.records(Stage::ResponseStarted));
        assert!(get.records(Stage::ResponseComplete) && !get.omit_managed_fields);
        let list = decide(&policy, &jane, &Method::GET, "/api/v1/nodes");
        assert!(!list.records(Stage::RequestReceived) && list.records(Stage::ResponseStarted));
        assert!(list.omit_managed_fields);
    }

    #[test]
    fn the_default_records_metadata_of_everything_and_no_body() {
        let policy = Policy::default();
        let jane = user("jane", &[]);
        for path in [
            "/api/v1/namespaces/a/secrets",
            "/api/v1/namespaces/a/configmaps",
            "/apis/authentication.k8s.io/v1/tokenreviews",
            "/healthz",
        ] {
            for method in [Method::GET, Method::POST] {
                let decision = decide(&policy, &jane, &method, path);
                assert_eq!(decision.level, Level::Metadata, "{method} {path}");
                assert!(!decision.records(Stage::RequestReceived));
                assert!(decision.records(Stage::ResponseComplete));
            }
        }
        let watch = decide(&policy, &jane, &Method::GET, "/api/v1/pods?watch=true");
        assert!(watch.records(Stage::ResponseStarted) && !watch.records(Stage::ResponseComplete));
        assert!(policy.exposes().is_empty());
    }

    #[test]
    fn a_policy_that_logs_credentials_is_known() {
        let everything = policy("rules: [{level: Request}]");
        assert_eq!(
            everything.exposes(),
            ["secrets", "serviceaccounts/token", "tokenreviews"]
        );
        let some = policy(
            "rules:\n\
             - {level: Metadata, resources: [{resources: [secrets]}]}\n\
             - {level: RequestResponse, resources: [{resources: [\"serviceaccounts/*\"]}]}\n\
             - {level: Metadata, verbs: [create], resources: [{group: authentication.k8s.io}]}\n\
             - {level: Metadata, resources: [{group: \"*\", resources: [tokenreviews]}]}\n\
             - {level: Request}\n",
        );
        assert_eq!(some.exposes(), ["serviceaccounts/token"]);
    }

    #[test]
    fn what_is_no_policy_is_refused() {
        let refused = |text: &str| Policy::parse(text.as_bytes()).unwrap_err().to_string();
        let head = "apiVersion: audit.k8s.io/v1\nkind: Policy\n";
        assert!(refused("").contains("expected kind Policy"));
        assert!(refused("apiVersion: audit.k8s.io/v1beta1\nkind: Policy").contains("v1beta1"));
        assert_eq!(refused(head), "audit policy: it has no rules");
        let cases = [
            ("rules: [{}]", "rules[0].level: Required value"),
            (
                "rules: [{level: All}]",
                "rules[0].level: Unsupported value: \"All\"",
            ),
            (
                "omitStages: [Done]\nrules: [{level: None}]",
                "omitStages[0]: Invalid value: \"Done\": allowed stages are \
                 RequestReceived,ResponseStarted,ResponseComplete,Panic",
            ),
            (
                "rules: [{level: None, nonResourceURLs: [healthz, \"/a*b\"]}]",
                "must begin with a '/' character",
            ),
            (
                "rules: [{level: None, nonResourceURLs: [\"/a*b\"]}]",
                "must be the final character",
            ),
            (
                "rules: [{level: None, nonResourceURLs: [/a], namespaces: [b]}]",
                "rules cannot apply to both regular resources and non-resource URLs",
            ),
            (
                "rules: [{level: None, resources: [{group: apps/v1}]}]",
                "rules[0].resources.group: Invalid value: \"apps/v1\"",
            ),
            (
                "rules: [{level: None, resources: [{resourceNames: [a]}]}]",
                "using resourceNames requires at least one resource",
            ),
        ];
        for (rules, expected) in cases {
            let message = refused(&format!("{head}{rules}"));
            assert!(message.contains(expected), "{message}");
        }
    }

    #[test]
    fn unknown_fields_and_nulls_do_not_invalidate_a_policy() {
        let policy = policy(
            "metadata: {name: a}\nextra: 1\nomitStages: null\n\
             rules: [{level: Metadata, users: null, user: jane}]",
        );
        let anyone = user("anyone", &[]);
        let decision = decide(&policy, &anyone, &Method::GET, "/version");
        assert_eq!(decision.level, Level::Metadata);
    }
}
