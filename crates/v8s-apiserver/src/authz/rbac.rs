//! Role-based access control, evaluated over a [`RuleSource`].
//!
//! Besides authorizing requests this answers the two questions writes to
//! RBAC objects depend on: whether a user holds every permission a role
//! would grant ([`confirm_no_escalation`]), and whether a user may bind a
//! role ([`may_bind`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::Deserialize;
use thiserror::Error;

use super::{Attributes, Authorization, Authorizer, PRIVILEGED_GROUP};
use crate::authn::{LookupError, UserInfo};

pub const API_GROUP: &str = "rbac.authorization.k8s.io";

const ALL: &str = "*";

#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRule {
    #[serde(default)]
    pub verbs: Vec<String>,
    #[serde(default)]
    pub api_groups: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub resource_names: Vec<String>,
    #[serde(default, rename = "nonResourceURLs")]
    pub non_resource_urls: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subject {
    /// `User`, `Group` or `ServiceAccount`.
    pub kind: String,
    #[serde(default)]
    pub api_group: String,
    pub name: String,
    #[serde(default)]
    pub namespace: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleRef {
    #[serde(default)]
    pub api_group: String,
    /// `Role` or `ClusterRole`.
    pub kind: String,
    pub name: String,
}

/// A RoleBinding, or a ClusterRoleBinding when `namespace` is empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Binding {
    pub namespace: String,
    pub name: String,
    pub subjects: Vec<Subject>,
    pub role_ref: RoleRef,
}

/// The stored RBAC objects, as the evaluator reads them. Implementations
/// hand out shared snapshots; a lookup must not block.
pub trait RuleSource: Send + Sync {
    fn cluster_role_bindings(&self) -> Result<Arc<[Binding]>, LookupError>;
    /// The RoleBindings in `namespace`.
    fn role_bindings(&self, namespace: &str) -> Result<Arc<[Binding]>, LookupError>;
    /// The rules of a ClusterRole; `Ok(None)` when it does not exist.
    fn cluster_role(&self, name: &str) -> Result<Option<Arc<[PolicyRule]>>, LookupError>;
    /// The rules of a Role; `Ok(None)` when it does not exist.
    fn role(&self, namespace: &str, name: &str) -> Result<Option<Arc<[PolicyRule]>>, LookupError>;
}

impl<T: RuleSource + ?Sized> RuleSource for Arc<T> {
    fn cluster_role_bindings(&self) -> Result<Arc<[Binding]>, LookupError> {
        (**self).cluster_role_bindings()
    }

    fn role_bindings(&self, namespace: &str) -> Result<Arc<[Binding]>, LookupError> {
        (**self).role_bindings(namespace)
    }

    fn cluster_role(&self, name: &str) -> Result<Option<Arc<[PolicyRule]>>, LookupError> {
        (**self).cluster_role(name)
    }

    fn role(&self, namespace: &str, name: &str) -> Result<Option<Arc<[PolicyRule]>>, LookupError> {
        (**self).role(namespace, name)
    }
}

#[derive(Debug, Error)]
pub enum RuleError {
    #[error(transparent)]
    Lookup(#[from] LookupError),
    #[error("clusterrole.rbac.authorization.k8s.io {0:?} not found")]
    ClusterRoleNotFound(String),
    #[error("role.rbac.authorization.k8s.io {0:?} not found")]
    RoleNotFound(String),
    #[error("unsupported role reference kind: {0:?}")]
    UnsupportedRoleKind(String),
}

fn has(set: &[String], element: &str) -> bool {
    set.iter().any(|s| s == element)
}

impl PolicyRule {
    /// Whether the rule grants what `attributes` asks.
    pub fn allows(&self, attributes: &Attributes<'_>) -> bool {
        let verb = has(&self.verbs, ALL) || has(&self.verbs, attributes.verb);
        if !attributes.is_resource_request {
            return verb
                && self
                    .non_resource_urls
                    .iter()
                    .any(|url| url_covers(url, attributes.path));
        }
        verb && (has(&self.api_groups, ALL) || has(&self.api_groups, attributes.api_group))
            && self.resource_matches(attributes.resource, attributes.subresource)
            && (self.resource_names.is_empty() || has(&self.resource_names, attributes.name))
    }

    fn resource_matches(&self, resource: &str, subresource: &str) -> bool {
        self.resources.iter().any(|rule| {
            if rule == ALL {
                return true;
            }
            if subresource.is_empty() {
                return rule == resource;
            }
            // `resource/subresource`, or `*/subresource` for the subresource of any resource.
            rule.split_once('/')
                .is_some_and(|(r, s)| s == subresource && (r == resource || r == ALL))
        })
    }

    /// The rule in the compact form error messages use.
    fn compact(&self) -> String {
        let mut parts = Vec::new();
        let mut part = |name: &str, values: &[String]| {
            if !values.is_empty() {
                let quoted: Vec<String> = values.iter().map(|value| format!("{value:?}")).collect();
                parts.push(format!("{name}:[{}]", quoted.join(" ")));
            }
        };
        part("APIGroups", &self.api_groups);
        part("Resources", &self.resources);
        part("NonResourceURLs", &self.non_resource_urls);
        part("ResourceNames", &self.resource_names);
        part("Verbs", &self.verbs);
        format!("{{{}}}", parts.join(", "))
    }

    /// One rule per combination of the rule's values.
    fn breakdown(&self) -> Vec<Self> {
        let one = |value: &String| vec![value.clone()];
        let mut rules = Vec::new();
        for group in &self.api_groups {
            for resource in &self.resources {
                for verb in &self.verbs {
                    let rule = Self {
                        api_groups: one(group),
                        resources: one(resource),
                        verbs: one(verb),
                        ..Self::default()
                    };
                    if self.resource_names.is_empty() {
                        rules.push(rule);
                    } else {
                        rules.extend(self.resource_names.iter().map(|name| Self {
                            resource_names: one(name),
                            ..rule.clone()
                        }));
                    }
                }
            }
        }
        for url in &self.non_resource_urls {
            for verb in &self.verbs {
                rules.push(Self {
                    non_resource_urls: one(url),
                    verbs: one(verb),
                    ..Self::default()
                });
            }
        }
        rules
    }

    /// Whether this rule grants everything `other` grants.
    fn covers(&self, other: &Self) -> bool {
        let has_all = |set: &[String], wanted: &[String]| wanted.iter().all(|w| has(set, w));
        let verbs = has(&self.verbs, ALL) || has_all(&self.verbs, &other.verbs);
        let groups = has(&self.api_groups, ALL) || has_all(&self.api_groups, &other.api_groups);
        let resources = has(&self.resources, ALL)
            || other.resources.iter().all(|resource| {
                has(&self.resources, resource)
                    || resource
                        .split_once('/')
                        .is_some_and(|(_, sub)| has(&self.resources, &format!("*/{sub}")))
            });
        let urls = other.non_resource_urls.iter().all(|url| {
            self.non_resource_urls
                .iter()
                .any(|owner| url_covers(owner, url))
        });
        let names = self.resource_names.is_empty()
            || (!other.resource_names.is_empty()
                && has_all(&self.resource_names, &other.resource_names));
        verbs && groups && resources && urls && names
    }
}

/// `pattern` is a path, `*`, or a path prefix ending in `*`.
fn url_covers(pattern: &str, path: &str) -> bool {
    pattern == ALL
        || pattern == path
        || (pattern.ends_with('*') && path.starts_with(pattern.trim_end_matches('*')))
}

/// Whether `owner` grants everything `wanted` grants, and what it does not.
pub fn covers(owner: &[PolicyRule], wanted: &[PolicyRule]) -> (bool, Vec<PolicyRule>) {
    let uncovered: Vec<PolicyRule> = wanted
        .iter()
        .flat_map(PolicyRule::breakdown)
        .filter(|rule| !owner.iter().any(|owner| owner.covers(rule)))
        .collect();
    (uncovered.is_empty(), uncovered)
}

/// Merges rules that differ only in their verbs.
fn compact(rules: Vec<PolicyRule>) -> Vec<PolicyRule> {
    let mut compacted = Vec::new();
    let mut simple: BTreeMap<(String, String, Option<String>), PolicyRule> = BTreeMap::new();
    for rule in rules {
        let is_simple = rule.resource_names.len() <= 1
            && rule.non_resource_urls.is_empty()
            && rule.api_groups.len() == 1
            && rule.resources.len() == 1;
        if !is_simple {
            compacted.push(rule);
            continue;
        }
        let key = (
            rule.api_groups[0].clone(),
            rule.resources[0].clone(),
            rule.resource_names.first().cloned(),
        );
        match simple.get_mut(&key) {
            Some(existing) => existing.verbs.extend(rule.verbs),
            None => {
                simple.insert(key, rule);
            }
        }
    }
    compacted.extend(simple.into_values());
    compacted
}

fn subject_applies(subject: &Subject, user: &UserInfo, namespace: &str) -> bool {
    match subject.kind.as_str() {
        "User" => user.name == subject.name,
        "Group" => has(&user.groups, &subject.name),
        "ServiceAccount" => {
            let namespace = if subject.namespace.is_empty() {
                namespace
            } else {
                &subject.namespace
            };
            !namespace.is_empty()
                && user
                    .name
                    .strip_prefix("system:serviceaccount:")
                    .and_then(|rest| rest.strip_prefix(namespace))
                    .and_then(|rest| rest.strip_prefix(':'))
                    == Some(subject.name.as_str())
        }
        _ => false,
    }
}

/// The first subject of a binding that is `user`.
fn applies_to<'a>(
    subjects: &'a [Subject],
    user: &UserInfo,
    namespace: &str,
) -> Option<&'a Subject> {
    subjects
        .iter()
        .find(|subject| subject_applies(subject, user, namespace))
}

fn describe(binding: &Binding, subject: &Subject) -> String {
    let subject = if subject.kind == "ServiceAccount" {
        let namespace = if subject.namespace.is_empty() {
            &binding.namespace
        } else {
            &subject.namespace
        };
        format!(
            "ServiceAccount {:?}",
            format!("{}/{namespace}", subject.name)
        )
    } else {
        format!("{} {:?}", subject.kind, subject.name)
    };
    let (kind, name) = (&binding.role_ref.kind, &binding.role_ref.name);
    if binding.namespace.is_empty() {
        format!(
            "ClusterRoleBinding {:?} of {kind} {name:?} to {subject}",
            binding.name
        )
    } else {
        let binding = format!("{}/{}", binding.name, binding.namespace);
        format!("RoleBinding {binding:?} of {kind} {name:?} to {subject}")
    }
}

/// The rules a role reference stands for, for a binding in `namespace`.
pub fn role_rules<S: RuleSource + ?Sized>(
    source: &S,
    role_ref: &RoleRef,
    namespace: &str,
) -> Result<Arc<[PolicyRule]>, RuleError> {
    let name = role_ref.name.as_str();
    match role_ref.kind.as_str() {
        "Role" => source
            .role(namespace, name)?
            .ok_or_else(|| RuleError::RoleNotFound(name.to_owned())),
        "ClusterRole" => source
            .cluster_role(name)?
            .ok_or_else(|| RuleError::ClusterRoleNotFound(name.to_owned())),
        kind => Err(RuleError::UnsupportedRoleKind(kind.to_owned())),
    }
}

/// A rule that applies to a user, with the binding and subject that make it apply.
struct Applied<'a> {
    binding: &'a Binding,
    subject: &'a Subject,
    rule: &'a PolicyRule,
}

/// Calls `visit` with every rule that applies to `user` cluster-wide and in
/// `namespace`, and with every failure to resolve one, until `visit`
/// returns false.
fn visit_rules<S: RuleSource + ?Sized>(
    source: &S,
    user: &UserInfo,
    namespace: &str,
    visit: &mut dyn FnMut(Result<Applied<'_>, RuleError>) -> bool,
) {
    let mut scopes = vec![(source.cluster_role_bindings(), "")];
    if !namespace.is_empty() {
        scopes.push((source.role_bindings(namespace), namespace));
    }
    for (bindings, namespace) in scopes {
        let bindings = match bindings {
            Ok(bindings) => bindings,
            Err(error) => {
                if !visit(Err(error.into())) {
                    return;
                }
                continue;
            }
        };
        for binding in bindings.iter() {
            let Some(subject) = applies_to(&binding.subjects, user, namespace) else {
                continue;
            };
            match role_rules(source, &binding.role_ref, namespace) {
                Ok(rules) => {
                    for rule in rules.iter() {
                        if !visit(Ok(Applied {
                            binding,
                            subject,
                            rule,
                        })) {
                            return;
                        }
                    }
                }
                Err(error) => {
                    if !visit(Err(error)) {
                        return;
                    }
                }
            }
        }
    }
}

/// Every rule that applies to `user`, with the failures to resolve some.
pub fn rules_for<S: RuleSource + ?Sized>(
    source: &S,
    user: &UserInfo,
    namespace: &str,
) -> (Vec<PolicyRule>, Vec<RuleError>) {
    let (mut rules, mut errors) = (Vec::new(), Vec::new());
    visit_rules(source, user, namespace, &mut |visited| {
        match visited {
            Ok(applied) => rules.push(applied.rule.clone()),
            Err(error) => errors.push(error),
        }
        true
    });
    (rules, errors)
}

fn join_errors(errors: &[RuleError]) -> String {
    match errors {
        [one] => one.to_string(),
        many => format!(
            "[{}]",
            many.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Authorizes by the roles bound to the user.
pub struct Rbac<S> {
    source: S,
}

impl<S: RuleSource> Rbac<S> {
    pub fn new(source: S) -> Self {
        Self { source }
    }
}

impl<S: RuleSource> Authorizer for Rbac<S> {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        let mut allowed_by = None;
        let mut errors = Vec::new();
        visit_rules(
            &self.source,
            attributes.user,
            attributes.namespace,
            &mut |visited| match visited {
                Ok(applied) if applied.rule.allows(attributes) => {
                    allowed_by = Some(describe(applied.binding, applied.subject));
                    false
                }
                Ok(_) => true,
                Err(error) => {
                    errors.push(error);
                    true
                }
            },
        );
        match allowed_by {
            Some(origin) => Authorization::allow(format!("RBAC: allowed by {origin}")),
            None if errors.is_empty() => Authorization::no_opinion(""),
            None => Authorization::no_opinion(format!("RBAC: {}", join_errors(&errors))),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("{0}")]
pub struct EscalationError(pub String);

/// Fails unless `user` already holds, in `namespace`, every permission `rules` grant.
pub fn confirm_no_escalation<S: RuleSource + ?Sized>(
    source: &S,
    user: &UserInfo,
    namespace: &str,
    rules: &[PolicyRule],
) -> Result<(), EscalationError> {
    let (held, errors) = rules_for(source, user, namespace);
    let (covered, missing) = covers(&held, rules);
    if covered {
        return Ok(());
    }
    let missing: BTreeSet<String> = compact(missing).iter().map(PolicyRule::compact).collect();
    let groups: Vec<String> = user
        .groups
        .iter()
        .map(|group| format!("{group:?}"))
        .collect();
    let mut message = format!(
        "user {:?} (groups=[{}]) is attempting to grant RBAC permissions not currently held:\n{}",
        user.name,
        groups.join(" "),
        missing.into_iter().collect::<Vec<_>>().join("\n")
    );
    if !errors.is_empty() {
        let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
        message.push_str(&format!("; resolution errors: [{}]", errors.join(" ")));
    }
    Err(EscalationError(message))
}

fn role_resource(role_ref: &RoleRef) -> Option<&'static str> {
    match role_ref.kind.as_str() {
        "ClusterRole" => Some("clusterroles"),
        "Role" => Some("roles"),
        _ => None,
    }
}

fn verb_on_role<'a>(
    user: &'a UserInfo,
    verb: &'static str,
    api_group: &'a str,
    resource: &'a str,
    name: &'a str,
    namespace: &'a str,
) -> Attributes<'a> {
    Attributes {
        user,
        verb,
        is_resource_request: true,
        path: "",
        namespace,
        api_group,
        api_version: "*",
        resource,
        subresource: "",
        name,
        field_selector: "",
        label_selector: "",
    }
}

/// Whether `user` may bind `role_ref` in `binding_namespace` (empty for a
/// ClusterRoleBinding) without holding the role's permissions: by
/// membership of the privileged group or by the `bind` verb on the role.
pub fn may_bind(
    authorizer: &dyn Authorizer,
    user: &UserInfo,
    role_ref: &RoleRef,
    binding_namespace: &str,
) -> bool {
    if has(&user.groups, PRIVILEGED_GROUP) {
        return true;
    }
    role_resource(role_ref).is_some_and(|resource| {
        let attributes = verb_on_role(
            user,
            "bind",
            &role_ref.api_group,
            resource,
            &role_ref.name,
            binding_namespace,
        );
        authorizer.authorize(&attributes).is_allowed()
    })
}

/// Whether the user of `request`, a write to a Role or ClusterRole, may
/// grant permissions they do not hold: by membership of the privileged
/// group or by the `escalate` verb on the role.
pub fn may_escalate(authorizer: &dyn Authorizer, request: &Attributes<'_>) -> bool {
    if has(&request.user.groups, PRIVILEGED_GROUP) {
        return true;
    }
    let is_role = request.is_resource_request
        && request.api_group == API_GROUP
        && matches!(request.resource, "roles" | "clusterroles");
    is_role && {
        let attributes = verb_on_role(
            request.user,
            "escalate",
            request.api_group,
            request.resource,
            request.name,
            request.namespace,
        );
        authorizer.authorize(&attributes).is_allowed()
    }
}

/// The subjects RBAC allows what `attributes` asks, in binding order and
/// with repetitions, after the privileged group. Roles that cannot be
/// resolved are reported and grant nothing.
pub fn allowed_subjects<S: RuleSource + ?Sized>(
    source: &S,
    attributes: &Attributes<'_>,
) -> (Vec<Subject>, Vec<RuleError>) {
    let mut subjects = vec![Subject {
        kind: "Group".to_owned(),
        api_group: API_GROUP.to_owned(),
        name: PRIVILEGED_GROUP.to_owned(),
        namespace: String::new(),
    }];
    let mut errors = Vec::new();
    let mut scopes = vec![(source.cluster_role_bindings(), "")];
    if !attributes.namespace.is_empty() {
        scopes.push((
            source.role_bindings(attributes.namespace),
            attributes.namespace,
        ));
    }
    for (bindings, namespace) in scopes {
        let bindings = match bindings {
            Ok(bindings) => bindings,
            Err(error) => {
                errors.push(error.into());
                continue;
            }
        };
        for binding in bindings.iter() {
            match role_rules(source, &binding.role_ref, namespace) {
                Ok(rules) if rules.iter().any(|rule| rule.allows(attributes)) => {
                    subjects.extend(binding.subjects.iter().cloned());
                }
                Ok(_) => {}
                Err(error) => errors.push(error),
            }
        }
    }
    (subjects, errors)
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// RBAC objects held in memory.
    #[derive(Default)]
    pub(crate) struct StaticRoles {
        pub roles: Vec<(&'static str, &'static str, Vec<PolicyRule>)>,
        pub cluster_roles: Vec<(&'static str, Vec<PolicyRule>)>,
        pub role_bindings: Vec<Binding>,
        pub cluster_role_bindings: Vec<Binding>,
        pub broken: bool,
    }

    impl RuleSource for StaticRoles {
        fn cluster_role_bindings(&self) -> Result<Arc<[Binding]>, LookupError> {
            if self.broken {
                return Err(LookupError("store closed".to_owned()));
            }
            Ok(self.cluster_role_bindings.clone().into())
        }

        fn role_bindings(&self, namespace: &str) -> Result<Arc<[Binding]>, LookupError> {
            Ok(self
                .role_bindings
                .iter()
                .filter(|b| b.namespace == namespace)
                .cloned()
                .collect())
        }

        fn cluster_role(&self, name: &str) -> Result<Option<Arc<[PolicyRule]>>, LookupError> {
            Ok(self
                .cluster_roles
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, rules)| rules.clone().into()))
        }

        fn role(
            &self,
            namespace: &str,
            name: &str,
        ) -> Result<Option<Arc<[PolicyRule]>>, LookupError> {
            let role = self
                .roles
                .iter()
                .find(|(ns, n, _)| *ns == namespace && *n == name);
            Ok(role.map(|(_, _, rules)| rules.clone().into()))
        }
    }

    pub(crate) fn strings(values: &str) -> Vec<String> {
        values.split(',').map(str::to_owned).collect()
    }

    /// A rule from comma-separated lists.
    pub(crate) fn rule(verbs: &str, groups: &str, resources: &str, urls: &str) -> PolicyRule {
        PolicyRule {
            verbs: strings(verbs),
            api_groups: strings(groups),
            resources: strings(resources),
            resource_names: Vec::new(),
            non_resource_urls: strings(urls),
        }
    }

    /// A binding to `kind` `role` for subjects written `Kind:name`.
    pub(crate) fn binding(namespace: &str, kind: &str, role: &str, subjects: &[&str]) -> Binding {
        Binding {
            namespace: namespace.to_owned(),
            name: String::new(),
            subjects: subjects
                .iter()
                .map(|subject| {
                    let (kind, name) = subject.split_once(':').unwrap();
                    let api_group = if kind == "ServiceAccount" {
                        ""
                    } else {
                        API_GROUP
                    };
                    Subject {
                        kind: kind.to_owned(),
                        api_group: api_group.to_owned(),
                        name: name.to_owned(),
                        namespace: String::new(),
                    }
                })
                .collect(),
            role_ref: RoleRef {
                api_group: API_GROUP.to_owned(),
                kind: kind.to_owned(),
                name: role.to_owned(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{StaticRoles, binding, rule, strings};
    use super::*;
    use crate::authz::Decision;
    use crate::authz::testing::{path, resource, user};

    fn subject(kind: &str, name: &str, namespace: &str) -> Subject {
        Subject {
            kind: kind.to_owned(),
            api_group: String::new(),
            name: name.to_owned(),
            namespace: namespace.to_owned(),
        }
    }

    fn resource_rule(verbs: &str, groups: &str, resources: &str) -> PolicyRule {
        PolicyRule {
            non_resource_urls: Vec::new(),
            ..rule(verbs, groups, resources, "")
        }
    }

    fn url_rule(verbs: &str, urls: &str) -> PolicyRule {
        PolicyRule {
            verbs: strings(verbs),
            non_resource_urls: strings(urls),
            ..PolicyRule::default()
        }
    }

    #[test]
    fn effective_rules() {
        let read_pods = resource_rule("GET,WATCH", "v1", "pods");
        let read_services = resource_rule("GET,WATCH", "v1", "services");
        let write_nodes = resource_rule("PUT,CREATE,UPDATE", "v1", "nodes");
        let admin = resource_rule("*", "*", "*");
        let roles = StaticRoles {
            roles: vec![(
                "namespace1",
                "readthings",
                vec![read_pods.clone(), read_services.clone()],
            )],
            cluster_roles: vec![
                ("cluster-admin", vec![admin.clone()]),
                ("write-nodes", vec![write_nodes]),
            ],
            role_bindings: vec![binding(
                "namespace1",
                "Role",
                "readthings",
                &["User:foobar", "Group:group1"],
            )],
            cluster_role_bindings: vec![binding(
                "",
                "ClusterRole",
                "cluster-admin",
                &["User:admin", "Group:admin"],
            )],
            broken: false,
        };
        let cases = [
            (
                user("foobar", &[]),
                "namespace1",
                vec![read_pods, read_services],
            ),
            (user("foobar", &[]), "namespace2", vec![]),
            // Without a namespace only cluster rules apply.
            (user("foobar", &["admin"]), "", vec![admin]),
            (user("", &[]), "", vec![]),
        ];
        for (user, namespace, expected) in cases {
            let (rules, errors) = rules_for(&roles, &user, namespace);
            assert!(errors.is_empty());
            assert_eq!(rules, expected, "{} in {namespace:?}", user.name);
        }
    }

    #[test]
    fn subjects_apply_to_users() {
        let authenticated = [
            subject("Group", "system:authenticated", ""),
            subject("Group", "system:unauthenticated", ""),
        ];
        type Case = (
            &'static str,
            Vec<Subject>,
            UserInfo,
            &'static str,
            Option<usize>,
        );
        let cases: Vec<Case> = vec![
            (
                "single subject that matches username",
                vec![subject("User", "foobar", "")],
                user("foobar", &[]),
                "",
                Some(0),
            ),
            (
                "multiple subjects, one that matches username",
                vec![subject("User", "barfoo", ""), subject("User", "foobar", "")],
                user("foobar", &[]),
                "",
                Some(1),
            ),
            (
                "multiple subjects, none that match username",
                vec![subject("User", "barfoo", ""), subject("User", "foobar", "")],
                user("zimzam", &[]),
                "",
                None,
            ),
            (
                "multiple subjects, one that match group",
                vec![
                    subject("User", "barfoo", ""),
                    subject("Group", "foobar", ""),
                ],
                user("zimzam", &["foobar"]),
                "",
                Some(1),
            ),
            (
                "multiple subjects, one that match group, should ignore namespace",
                vec![
                    subject("User", "barfoo", ""),
                    subject("Group", "foobar", ""),
                ],
                user("zimzam", &["foobar"]),
                "namespace1",
                Some(1),
            ),
            (
                "multiple subjects with a service account that matches",
                vec![
                    subject("User", "barfoo", ""),
                    subject("Group", "foobar", ""),
                    subject("ServiceAccount", "default", "kube-system"),
                ],
                user("system:serviceaccount:kube-system:default", &[]),
                "default",
                Some(2),
            ),
            (
                "* user subject name doesn't match all users",
                vec![subject("User", "*", "")],
                user("foobar", &[]),
                "default",
                None,
            ),
            (
                "binding to all authenticated and unauthenticated subjects matches authenticated user",
                authenticated.to_vec(),
                user("foobar", &["system:authenticated"]),
                "default",
                Some(0),
            ),
            (
                "binding to all authenticated and unauthenticated subjects matches anonymous user",
                authenticated.to_vec(),
                user("system:anonymous", &["system:unauthenticated"]),
                "default",
                Some(1),
            ),
            (
                "service account subject without namespace takes the binding's",
                vec![subject("ServiceAccount", "default", "")],
                user("system:serviceaccount:ns1:default", &[]),
                "ns1",
                Some(0),
            ),
            (
                "service account subject without any namespace matches nobody",
                vec![subject("ServiceAccount", "default", "")],
                user("system:serviceaccount::default", &[]),
                "",
                None,
            ),
            (
                "service account names are compared whole",
                vec![subject("ServiceAccount", "default", "kube")],
                user("system:serviceaccount:kube-system:default", &[]),
                "",
                None,
            ),
            (
                "unknown subject kinds match nobody",
                vec![subject("Robot", "foobar", "")],
                user("foobar", &["foobar"]),
                "",
                None,
            ),
        ];
        for (name, subjects, user, namespace, expected) in cases {
            let index = applies_to(&subjects, &user, namespace).map(|found| {
                subjects
                    .iter()
                    .position(|subject| std::ptr::eq(subject, found))
                    .unwrap()
            });
            assert_eq!(index, expected, "{name}");
        }
    }

    #[test]
    fn authorizer() {
        let admin_binding = || {
            vec![binding(
                "ns1",
                "ClusterRole",
                "admin",
                &["User:admin", "Group:admins"],
            )]
        };
        type Request = (
            &'static str,
            &'static str,
            &'static str,
            &'static str,
            &'static str,
            &'static str,
        );
        // user, groups, verb, resource, subresource, namespace
        let cases: Vec<(StaticRoles, Vec<Request>, Vec<Request>)> = vec![
            (
                StaticRoles {
                    cluster_roles: vec![("admin", vec![rule("*", "*", "*", "*")])],
                    role_bindings: admin_binding(),
                    ..StaticRoles::default()
                },
                vec![
                    ("admin", "", "get", "Pods", "", "ns1"),
                    ("admin", "", "watch", "Pods", "", "ns1"),
                    ("admin", "group1", "watch", "Foobar", "", "ns1"),
                    ("joe", "admins", "watch", "Foobar", "", "ns1"),
                    ("joe", "group1,admins", "watch", "Foobar", "", "ns1"),
                ],
                vec![
                    ("admin", "", "GET", "Pods", "", "ns2"),
                    ("admin", "", "GET", "Nodes", "", ""),
                    ("admin", "admins", "GET", "Pods", "", "ns2"),
                    ("admin", "admins", "GET", "Nodes", "", ""),
                ],
            ),
            (
                StaticRoles {
                    cluster_roles: vec![("admin", vec![rule("*", "*", "pods", "*")])],
                    role_bindings: admin_binding(),
                    ..StaticRoles::default()
                },
                vec![("admin", "", "get", "pods", "", "ns1")],
                vec![("admin", "", "get", "pods", "status", "ns1")],
            ),
            (
                StaticRoles {
                    cluster_roles: vec![(
                        "admin",
                        vec![
                            rule("*", "*", "pods/status", "*"),
                            rule("*", "*", "*/scale", "*"),
                        ],
                    )],
                    role_bindings: admin_binding(),
                    ..StaticRoles::default()
                },
                vec![
                    ("admin", "", "get", "pods", "status", "ns1"),
                    ("admin", "", "get", "pods", "scale", "ns1"),
                    ("admin", "", "get", "deployments", "scale", "ns1"),
                    ("admin", "", "get", "anything", "scale", "ns1"),
                ],
                vec![("admin", "", "get", "pods", "", "ns1")],
            ),
        ];
        for (index, (roles, pass, fail)) in cases.into_iter().enumerate() {
            let rbac = Rbac::new(roles);
            let decide = |(name, groups, verb, res, subresource, namespace): Request| {
                let groups: Vec<&str> = groups.split(',').collect();
                let user = user(name, &groups);
                rbac.authorize(&Attributes {
                    subresource,
                    namespace,
                    ..resource(&user, verb, "", res)
                })
                .decision
            };
            for request in pass {
                assert_eq!(
                    decide(request),
                    Decision::Allow,
                    "case {index}: {request:?}"
                );
            }
            for request in fail {
                assert_eq!(
                    decide(request),
                    Decision::NoOpinion,
                    "case {index}: {request:?}"
                );
            }
        }
    }

    #[test]
    fn authorizer_non_resource_urls() {
        let rbac = Rbac::new(StaticRoles {
            cluster_roles: vec![
                (
                    "non-resource-url-getter",
                    vec![rule("get", "", "", "/apis")],
                ),
                ("non-resource-url", vec![rule("*", "", "", "/apis")]),
                (
                    "non-resource-url-prefix",
                    vec![rule("get", "", "", "/apis/*")],
                ),
            ],
            cluster_role_bindings: vec![
                binding(
                    "",
                    "ClusterRole",
                    "non-resource-url-getter",
                    &["User:foo", "Group:bar"],
                ),
                binding(
                    "",
                    "ClusterRole",
                    "non-resource-url",
                    &["User:admin", "Group:admin"],
                ),
                binding(
                    "",
                    "ClusterRole",
                    "non-resource-url-prefix",
                    &["User:prefixed", "Group:prefixed"],
                ),
            ],
            ..StaticRoles::default()
        });
        // user, group, verb, path, allowed
        let cases = [
            ("foo", "", "get", "/apis", true),
            ("", "bar", "get", "/apis", true),
            ("admin", "", "get", "/apis", true),
            ("", "admin", "get", "/apis", true),
            ("admin", "", "watch", "/apis", true),
            ("", "admin", "watch", "/apis", true),
            ("prefixed", "", "get", "/apis/v1", true),
            ("", "prefixed", "get", "/apis/v1", true),
            ("prefixed", "", "get", "/apis/v1/foobar", true),
            ("", "prefixed", "get", "/apis/v1/foobar", true),
            ("foo", "", "watch", "/apis", false),
            ("", "bar", "watch", "/apis", false),
            ("foo", "", "get", "/api/v1", false),
            ("", "bar", "get", "/api/v1", false),
            ("admin", "", "get", "/api/v1", false),
            ("", "admin", "get", "/api/v1", false),
            ("prefixed", "", "get", "/api/v1", false),
            ("", "prefixed", "get", "/api/v1", false),
        ];
        for (name, group, verb, url, allowed) in cases {
            let user = user(name, &[group]);
            assert_eq!(
                rbac.authorize(&path(&user, verb, url)).is_allowed(),
                allowed,
                "{name} {group} {verb} {url}"
            );
        }
    }

    #[test]
    fn rule_matching() {
        let grid = |expected: [bool; 8]| -> Vec<(&str, &str, &str, &str, bool)> {
            let mut requests = Vec::new();
            for verb in ["verb1", "verb2"] {
                for resource in ["resource1", "resource2"] {
                    for group in ["group1", "group2"] {
                        requests.push((verb, group, resource, "", expected[requests.len()]));
                    }
                }
            }
            requests
        };
        let cases = vec![
            (
                "star verb, exact match other",
                resource_rule("*", "group1", "resource1"),
                grid([true, false, false, false, true, false, false, false]),
            ),
            (
                "star group, exact match other",
                resource_rule("verb1", "*", "resource1"),
                grid([true, true, false, false, false, false, false, false]),
            ),
            (
                "star resource, exact match other",
                resource_rule("verb1", "group1", "*"),
                grid([true, false, true, false, false, false, false, false]),
            ),
            (
                "tuple expansion",
                resource_rule("verb1,verb2", "group1,group2", "resource1,resource2"),
                grid([true; 8]),
            ),
            (
                "subresource expansion",
                resource_rule("*", "*", "resource1/subresource1"),
                vec![
                    ("verb1", "group1", "resource1", "subresource1", true),
                    ("verb1", "group2", "resource1", "subresource2", false),
                    ("verb1", "group1", "resource2", "subresource1", false),
                    ("verb1", "group2", "resource2", "subresource1", false),
                    ("verb2", "group1", "resource1", "subresource1", true),
                    ("verb2", "group2", "resource1", "subresource2", false),
                    ("verb2", "group1", "resource2", "subresource1", false),
                    ("verb2", "group2", "resource2", "subresource1", false),
                ],
            ),
        ];
        let nobody = user("", &[]);
        for (name, rule, requests) in cases {
            for (verb, group, res, subresource, expected) in requests {
                let attributes = Attributes {
                    subresource,
                    ..resource(&nobody, verb, group, res)
                };
                assert_eq!(
                    rule.allows(&attributes),
                    expected,
                    "{name}: {verb} {group} {res}/{subresource}"
                );
            }
        }

        let urls = [
            "/foo",
            "/foo/bar",
            "/foo/baz",
            "/foo/bar/one",
            "/foo/baz/one",
        ];
        let not_foo = [
            "/notfoo",
            "/notfoo/bar",
            "/notfoo/baz",
            "/notfoo/bar/one",
            "/notfoo/baz/one",
        ];
        type UrlCase = (
            &'static str,
            PolicyRule,
            Vec<(&'static str, &'static str, bool)>,
        );
        let url_cases: Vec<UrlCase> = vec![
            (
                "star nonresource, exact match other",
                url_rule("verb1", "*"),
                urls.iter()
                    .map(|u| ("verb1", *u, true))
                    .chain(urls.iter().map(|u| ("verb2", *u, false)))
                    .collect(),
            ),
            (
                "star nonresource subpath",
                url_rule("verb1", "/foo/*"),
                urls.iter()
                    .map(|u| ("verb1", *u, *u != "/foo"))
                    .chain(not_foo.iter().map(|u| ("verb1", *u, false)))
                    .collect(),
            ),
            (
                "star verb, exact nonresource",
                url_rule("*", "/foo,/foo/bar/one"),
                ["verb1", "verb2"]
                    .iter()
                    .flat_map(|verb| {
                        urls.iter()
                            .map(|u| (*verb, *u, matches!(*u, "/foo" | "/foo/bar/one")))
                    })
                    .collect(),
            ),
        ];
        for (name, rule, requests) in url_cases {
            for (verb, url, expected) in requests {
                assert_eq!(
                    rule.allows(&path(&nobody, verb, url)),
                    expected,
                    "{name}: {verb} {url}"
                );
            }
        }
    }

    #[test]
    fn resource_names_restrict_a_rule() {
        let nobody = user("", &[]);
        let named = PolicyRule {
            resource_names: strings("a,b"),
            ..resource_rule("get", "", "configmaps")
        };
        let get = |name| Attributes {
            name,
            ..resource(&nobody, "get", "", "configmaps")
        };
        assert!(named.allows(&get("a")));
        assert!(!named.allows(&get("c")));
        // A list has no name, so a rule restricted to names never allows it.
        assert!(!named.allows(&get("")));
        // Resource rules say nothing about paths, and the other way round.
        assert!(!resource_rule("*", "*", "*").allows(&path(&nobody, "get", "/healthz")));
        assert!(!url_rule("*", "*").allows(&resource(&nobody, "get", "", "pods")));
    }

    #[test]
    fn allow_reason_names_the_binding() {
        let mut cluster = binding("", "ClusterRole", "admin", &["Group:admins"]);
        cluster.name = "admins".to_owned();
        let mut local = binding("ns1", "Role", "reader", &["ServiceAccount:builder"]);
        local.name = "readers".to_owned();
        let rbac = Rbac::new(StaticRoles {
            roles: vec![("ns1", "reader", vec![resource_rule("get", "", "pods")])],
            cluster_roles: vec![("admin", vec![resource_rule("*", "*", "nodes")])],
            role_bindings: vec![local],
            cluster_role_bindings: vec![cluster],
            broken: false,
        });
        let admin = user("jane", &["admins"]);
        assert_eq!(
            rbac.authorize(&resource(&admin, "get", "", "nodes")),
            Authorization::allow(
                r#"RBAC: allowed by ClusterRoleBinding "admins" of ClusterRole "admin" to Group "admins""#
            )
        );
        let builder = user("system:serviceaccount:ns1:builder", &[]);
        assert_eq!(
            rbac.authorize(&Attributes {
                namespace: "ns1",
                ..resource(&builder, "get", "", "pods")
            }),
            Authorization::allow(
                r#"RBAC: allowed by RoleBinding "readers/ns1" of Role "reader" to ServiceAccount "builder/ns1""#
            )
        );
    }

    #[test]
    fn unresolvable_roles_grant_nothing_and_are_reported() {
        let jane = user("jane", &[]);
        let dangling = Rbac::new(StaticRoles {
            cluster_role_bindings: vec![
                binding("", "ClusterRole", "gone", &["User:jane"]),
                binding("", "Role", "local", &["User:jane"]),
                binding("", "Policy", "odd", &["User:jane"]),
            ],
            ..StaticRoles::default()
        });
        assert_eq!(
            dangling.authorize(&resource(&jane, "get", "", "pods")),
            Authorization::no_opinion(
                r#"RBAC: [clusterrole.rbac.authorization.k8s.io "gone" not found, role.rbac.authorization.k8s.io "local" not found, unsupported role reference kind: "Policy"]"#
            )
        );
        let broken = Rbac::new(StaticRoles {
            broken: true,
            ..StaticRoles::default()
        });
        assert_eq!(
            broken.authorize(&resource(&jane, "get", "", "pods")),
            Authorization::no_opinion("RBAC: store closed")
        );
    }

    #[test]
    fn rule_coverage() {
        let names = |rule: PolicyRule, names: &str| PolicyRule {
            resource_names: strings(names),
            ..rule
        };
        // owner, wanted, covered
        let cases = vec![
            (
                "star covers everything",
                vec![resource_rule("*", "*", "*")],
                vec![resource_rule("get", "apps", "deployments")],
                true,
            ),
            (
                "exact",
                vec![resource_rule("get,list", "", "pods")],
                vec![resource_rule("get", "", "pods")],
                true,
            ),
            (
                "missing verb",
                vec![resource_rule("get", "", "pods")],
                vec![resource_rule("get,delete", "", "pods")],
                false,
            ),
            (
                "missing group",
                vec![resource_rule("get", "", "pods")],
                vec![resource_rule("get", "apps", "pods")],
                false,
            ),
            (
                "split across owner rules",
                vec![
                    resource_rule("get", "", "pods"),
                    resource_rule("list", "", "pods"),
                ],
                vec![resource_rule("get,list", "", "pods")],
                true,
            ),
            (
                "resource does not cover its subresource",
                vec![resource_rule("get", "", "pods")],
                vec![resource_rule("get", "", "pods/log")],
                false,
            ),
            (
                "star subresource",
                vec![resource_rule("get", "", "*/scale")],
                vec![resource_rule("get", "", "deployments/scale")],
                true,
            ),
            (
                "star subresource does not cover resources",
                vec![resource_rule("get", "", "*/scale")],
                vec![resource_rule("get", "", "deployments")],
                false,
            ),
            (
                "unnamed covers named",
                vec![resource_rule("get", "", "pods")],
                vec![names(resource_rule("get", "", "pods"), "a")],
                true,
            ),
            (
                "named does not cover unnamed",
                vec![names(resource_rule("get", "", "pods"), "a")],
                vec![resource_rule("get", "", "pods")],
                false,
            ),
            (
                "names subset",
                vec![names(resource_rule("get", "", "pods"), "a,b")],
                vec![names(resource_rule("get", "", "pods"), "b")],
                true,
            ),
            (
                "names not held",
                vec![names(resource_rule("get", "", "pods"), "a,b")],
                vec![names(resource_rule("get", "", "pods"), "b,c")],
                false,
            ),
            (
                "url exact",
                vec![url_rule("get", "/healthz")],
                vec![url_rule("get", "/healthz")],
                true,
            ),
            (
                "url prefix",
                vec![url_rule("get", "/api/*")],
                vec![url_rule("get", "/api/v1")],
                true,
            ),
            (
                "url prefix covers narrower prefix",
                vec![url_rule("get", "/api/*")],
                vec![url_rule("get", "/api/v1/*")],
                true,
            ),
            (
                "url not held",
                vec![url_rule("get", "/api/*")],
                vec![url_rule("get", "/apis")],
                false,
            ),
            (
                "resource rule does not cover urls",
                vec![resource_rule("*", "*", "*")],
                vec![url_rule("get", "/healthz")],
                false,
            ),
            ("nothing wanted", vec![], vec![], true),
        ];
        for (name, owner, wanted, expected) in cases {
            assert_eq!(covers(&owner, &wanted).0, expected, "{name}");
        }
        let (_, missing) = covers(
            &[resource_rule("get", "", "pods")],
            &[resource_rule("get,delete", "", "pods,nodes")],
        );
        assert_eq!(
            missing,
            [
                resource_rule("delete", "", "pods"),
                resource_rule("get", "", "nodes"),
                resource_rule("delete", "", "nodes")
            ]
        );
    }

    #[test]
    fn escalation_is_refused_with_the_missing_permissions() {
        let roles = StaticRoles {
            roles: vec![("ns1", "reader", vec![resource_rule("get,list", "", "pods")])],
            cluster_roles: vec![("nodes", vec![resource_rule("get", "", "nodes")])],
            role_bindings: vec![
                binding("ns1", "Role", "reader", &["User:jane"]),
                binding("ns1", "Role", "gone", &["User:jane"]),
            ],
            cluster_role_bindings: vec![binding("", "ClusterRole", "nodes", &["Group:devs"])],
            broken: false,
        };
        let jane = user("jane", &["devs", "system:authenticated"]);
        let held = [resource_rule("get", "", "pods,nodes")];
        assert_eq!(confirm_no_escalation(&roles, &jane, "ns1", &held), Ok(()));
        // Outside the namespace the role does not count.
        assert!(confirm_no_escalation(&roles, &jane, "", &held).is_err());

        let wanted = [
            resource_rule("get,delete,update", "", "pods"),
            PolicyRule {
                resource_names: strings("x"),
                ..resource_rule("create", "apps", "deployments")
            },
            url_rule("get", "/metrics"),
        ];
        assert_eq!(
            confirm_no_escalation(&roles, &jane, "ns1", &wanted)
                .unwrap_err()
                .0,
            "user \"jane\" (groups=[\"devs\" \"system:authenticated\"]) is attempting to grant RBAC permissions not currently held:\n\
             {APIGroups:[\"\"], Resources:[\"pods\"], Verbs:[\"delete\" \"update\"]}\n\
             {APIGroups:[\"apps\"], Resources:[\"deployments\"], ResourceNames:[\"x\"], Verbs:[\"create\"]}\n\
             {NonResourceURLs:[\"/metrics\"], Verbs:[\"get\"]}; \
             resolution errors: [role.rbac.authorization.k8s.io \"gone\" not found]"
        );
    }

    #[test]
    fn bind_and_escalate_verbs() {
        let roles = StaticRoles {
            cluster_roles: vec![(
                "binder",
                vec![
                    PolicyRule {
                        resource_names: strings("view"),
                        ..resource_rule("bind", API_GROUP, "clusterroles")
                    },
                    resource_rule("escalate", API_GROUP, "roles"),
                ],
            )],
            role_bindings: vec![binding("ns1", "ClusterRole", "binder", &["User:jane"])],
            ..StaticRoles::default()
        };
        let rbac = Rbac::new(roles);
        let jane = user("jane", &[]);
        let master = user("root", &["system:masters"]);
        let role_ref = |kind: &str, name: &str| RoleRef {
            api_group: API_GROUP.to_owned(),
            kind: kind.to_owned(),
            name: name.to_owned(),
        };

        assert!(may_bind(
            &rbac,
            &jane,
            &role_ref("ClusterRole", "view"),
            "ns1"
        ));
        assert!(!may_bind(
            &rbac,
            &jane,
            &role_ref("ClusterRole", "edit"),
            "ns1"
        ));
        assert!(!may_bind(
            &rbac,
            &jane,
            &role_ref("ClusterRole", "view"),
            "ns2"
        ));
        assert!(!may_bind(
            &rbac,
            &jane,
            &role_ref("ClusterRole", "view"),
            ""
        ));
        assert!(!may_bind(&rbac, &jane, &role_ref("Role", "view"), "ns1"));
        assert!(!may_bind(&rbac, &jane, &role_ref("Policy", "view"), "ns1"));
        assert!(may_bind(
            &rbac,
            &master,
            &role_ref("ClusterRole", "edit"),
            ""
        ));

        let write = |user, resource_name, namespace| Attributes {
            namespace,
            name: "r",
            ..resource(user, "update", API_GROUP, resource_name)
        };
        assert!(may_escalate(&rbac, &write(&jane, "roles", "ns1")));
        assert!(!may_escalate(&rbac, &write(&jane, "roles", "ns2")));
        assert!(!may_escalate(&rbac, &write(&jane, "clusterroles", "")));
        assert!(!may_escalate(&rbac, &write(&jane, "rolebindings", "ns1")));
        assert!(may_escalate(&rbac, &write(&master, "clusterroles", "")));
    }

    #[test]
    fn subject_locator() {
        let group = |kind: &str, name: &str| Subject {
            kind: kind.to_owned(),
            api_group: API_GROUP.to_owned(),
            name: name.to_owned(),
            namespace: String::new(),
        };
        let masters = group("Group", "system:masters");
        let super_admins = [group("User", "super-admin"), group("Group", "super-admins")];
        let admins = [group("User", "admin"), group("Group", "admins")];
        let nobody = user("", &[]);
        let locate = |roles: &StaticRoles, verb, namespace| {
            let attributes = Attributes {
                namespace,
                ..resource(&nobody, verb, "", "Pods")
            };
            let (subjects, errors) = allowed_subjects(roles, &attributes);
            assert!(errors.is_empty());
            subjects
        };
        let all = |parts: &[&[Subject]]| -> Vec<Subject> {
            std::iter::once(masters.clone())
                .chain(parts.iter().flat_map(|p| p.iter().cloned()))
                .collect()
        };

        // Star matches star.
        let roles = StaticRoles {
            cluster_roles: vec![("admin", vec![rule("*", "*", "*", "*")])],
            cluster_role_bindings: vec![binding(
                "",
                "ClusterRole",
                "admin",
                &["User:super-admin", "Group:super-admins"],
            )],
            role_bindings: vec![binding(
                "ns1",
                "ClusterRole",
                "admin",
                &["User:admin", "Group:admins"],
            )],
            ..StaticRoles::default()
        };
        assert_eq!(locate(&roles, "get", "ns1"), all(&[&super_admins, &admins]));
        assert_eq!(locate(&roles, "*", "*"), all(&[&super_admins]));
        assert_eq!(locate(&roles, "*", ""), all(&[&super_admins]));

        // Local roles work.
        let roles = StaticRoles {
            roles: vec![("ns1", "admin", vec![rule("get", "*", "Pods", "*")])],
            cluster_roles: vec![("admin", vec![rule("*", "*", "*", "*")])],
            cluster_role_bindings: vec![binding(
                "",
                "ClusterRole",
                "admin",
                &["User:super-admin", "Group:super-admins"],
            )],
            role_bindings: vec![binding(
                "ns1",
                "Role",
                "admin",
                &["User:admin", "Group:admins"],
            )],
            broken: false,
        };
        assert_eq!(locate(&roles, "get", "ns1"), all(&[&super_admins, &admins]));
        assert_eq!(locate(&roles, "create", "ns1"), all(&[&super_admins]));
        assert_eq!(locate(&roles, "get", "ns2"), all(&[&super_admins]));

        // A binding to a missing role is reported and grants nothing.
        let dangling = StaticRoles {
            cluster_role_bindings: vec![binding("", "ClusterRole", "gone", &["User:x"])],
            ..StaticRoles::default()
        };
        let (subjects, errors) = allowed_subjects(&dangling, &resource(&nobody, "get", "", "pods"));
        assert_eq!(subjects, std::slice::from_ref(&masters));
        assert_eq!(errors.len(), 1);
    }
}
