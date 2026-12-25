//! Which requests a webhook or a policy applies to: rules over operation and resource,
//! a selector over the namespace's labels and one over the object's.

use std::sync::Arc;

use v8s_api::ident::GroupVersionResource;
use v8s_api::meta::StringMap;
use v8s_api::selector::{LabelSelector, Selector};
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Request};
use crate::registry::ResourceInfo;

static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");

const CONFIGURATION_GROUP: &str = "admissionregistration.k8s.io";
const CONFIGURATION_RESOURCES: [&str; 6] = [
    "validatingwebhookconfigurations",
    "mutatingwebhookconfigurations",
    "validatingadmissionpolicies",
    "validatingadmissionpolicybindings",
    "mutatingadmissionpolicies",
    "mutatingadmissionpolicybindings",
];

/// Whether the request is about admission configuration itself. Webhooks and policies
/// never see these, so that a broken one can always be repaired.
pub(super) fn is_admission_configuration(request: &Request<'_>) -> bool {
    request.resource.group == CONFIGURATION_GROUP
        && CONFIGURATION_RESOURCES.contains(&request.resource.resource.as_str())
}

fn strings(value: &Value, field: &str) -> Vec<String> {
    value
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(str::to_owned))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    operations: Vec<String>,
    groups: Vec<String>,
    versions: Vec<String>,
    resources: Vec<String>,
    scope: String,
    /// Only on the rules of a policy; empty selects every name.
    names: Vec<String>,
}

impl Rule {
    fn parse(rule: &Value) -> Self {
        Self {
            operations: strings(rule, "operations"),
            groups: strings(rule, "apiGroups"),
            versions: strings(rule, "apiVersions"),
            resources: strings(rule, "resources"),
            scope: rule
                .get("scope")
                .and_then(Value::as_str)
                .unwrap_or("*")
                .to_owned(),
            names: strings(rule, "resourceNames"),
        }
    }

    /// Whether the rule selects the request, were it addressed to `resource`.
    fn matches(&self, request: &Request<'_>, resource: &GroupVersionResource) -> bool {
        let any = |list: &[String], value: &str| list.iter().any(|x| x == "*" || x == value);
        let is_namespace = request.is_resource("", "namespaces");
        let scope = match self.scope.as_str() {
            "Namespaced" => !is_namespace && !request.namespace.is_empty(),
            "Cluster" => is_namespace || request.namespace.is_empty(),
            _ => true,
        };
        let named = self.resources.iter().any(|pattern| {
            let (name, subresource) = pattern.split_once('/').unwrap_or((pattern, ""));
            (name == "*" || resource.resource == name)
                && (subresource == "*" || subresource == request.subresource)
        });
        scope
            && named
            && any(&self.operations, request.operation.as_str())
            && any(&self.groups, &resource.group)
            && any(&self.versions, &resource.version)
            && (self.names.is_empty() || self.names.iter().any(|name| name == request.name))
    }
}

/// The form of the request's resource that rules selected.
#[derive(Clone)]
pub(super) enum Matched {
    /// The one the request holds its objects in.
    Requested,
    /// Another one: what matched sees the request converted to it.
    Equivalent(Arc<ResourceInfo>),
}

impl Matched {
    /// The form the client addressed, which for an alias is not the one of the objects.
    fn addressed(request: &Request<'_>) -> Self {
        let (_, addressed) = request.requested;
        if addressed == request.resource {
            return Self::Requested;
        }
        let info = request.registry.catalog().get(addressed);
        info.map_or(Self::Requested, Self::Equivalent)
    }

    /// Whether both name the same form.
    pub(super) fn is(&self, version: Option<&Arc<ResourceInfo>>) -> bool {
        match (self, version) {
            (Self::Requested, None) => true,
            (Self::Equivalent(matched), Some(version)) => matched.gvr == version.gvr,
            _ => false,
        }
    }
}

/// The match criteria of one webhook or one policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Criteria {
    rules: Vec<Rule>,
    excluded: Vec<Rule>,
    /// `matchPolicy: Equivalent`, the default: a rule naming another form of the
    /// request's resource selects the request too.
    equivalent: bool,
    namespaces: Selector,
    objects: Selector,
}

fn selector(holder: &Value, field: &str) -> Result<Selector, String> {
    match holder.get(field) {
        None | Some(Value::Null) => Ok(Selector::everything()),
        Some(value) => serde_json::from_value::<LabelSelector>(value.clone())
            .map_err(|e| e.to_string())?
            .as_selector()
            .map_err(|e| format!("{field}: {e}")),
    }
}

fn equivalent(holder: &Value) -> bool {
    holder.get("matchPolicy").and_then(Value::as_str) != Some("Exact")
}

fn rules(holder: &Value, field: &str) -> Vec<Rule> {
    holder
        .get(field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(Rule::parse)
        .collect()
}

impl Criteria {
    /// From one entry of `webhooks` of a webhook configuration.
    pub(super) fn of_webhook(webhook: &Value) -> Result<Self, String> {
        Ok(Self {
            rules: rules(webhook, "rules"),
            excluded: Vec::new(),
            equivalent: equivalent(webhook),
            namespaces: selector(webhook, "namespaceSelector")?,
            objects: selector(webhook, "objectSelector")?,
        })
    }

    /// From `matchConstraints` of a policy or `matchResources` of a binding.
    pub(super) fn of_match_resources(resources: &Value) -> Result<Self, String> {
        Ok(Self {
            rules: rules(resources, "resourceRules"),
            excluded: rules(resources, "excludeResourceRules"),
            equivalent: equivalent(resources),
            namespaces: selector(resources, "namespaceSelector")?,
            objects: selector(resources, "objectSelector")?,
        })
    }

    /// A binding without `matchResources` narrows nothing.
    pub(super) fn everything() -> Self {
        Self {
            rules: Vec::new(),
            excluded: Vec::new(),
            equivalent: true,
            namespaces: Selector::everything(),
            objects: Selector::everything(),
        }
    }

    /// The form of the request's resource the rules select, the addressed one before
    /// any other. `open` is for policies and bindings, where no rule selects every
    /// request that is not excluded.
    fn select(&self, request: &Request<'_>, open: bool) -> Option<Matched> {
        let named = |rules: &[Rule], resource: &GroupVersionResource| {
            rules.iter().any(|rule| rule.matches(request, resource))
        };
        let (_, addressed) = request.requested;
        if named(&self.excluded, addressed) {
            return None;
        }
        let exact = (open && self.rules.is_empty()) || named(&self.rules, addressed);
        if !self.equivalent || (exact && self.excluded.is_empty()) {
            return exact.then(|| Matched::addressed(request));
        }
        let others = request.registry.catalog().equivalents(request.resource);
        if named(&self.excluded, request.resource)
            || others.iter().any(|other| named(&self.excluded, &other.gvr))
        {
            return None;
        }
        if exact {
            return Some(Matched::addressed(request));
        }
        if named(&self.rules, request.resource) {
            return Some(Matched::Requested);
        }
        others
            .into_iter()
            .find(|other| named(&self.rules, &other.gvr))
            .map(Matched::Equivalent)
    }

    /// What the rules of a policy or binding select: none selects every request that
    /// is not excluded.
    pub(super) fn narrows_to(&self, request: &Request<'_>) -> Option<Matched> {
        self.select(request, true)
    }

    /// What the rules of a webhook select.
    pub(super) fn rules_match(&self, request: &Request<'_>) -> Option<Matched> {
        self.select(request, false)
    }

    /// Whether the selectors accept the request's namespace and object.
    pub(super) fn selectors_match(
        &self,
        request: &Request<'_>,
        object: &Value,
    ) -> Result<bool, Status> {
        Ok(self.namespace_matches(request, object)? && self.object_matches(request, object))
    }

    fn namespace_matches(&self, request: &Request<'_>, object: &Value) -> Result<bool, Status> {
        if self.namespaces.is_empty() {
            return Ok(true);
        }
        if request.is_resource("", "namespaces") && request.subresource.is_empty() {
            // A namespace is selected by its own labels: the new ones, or on deletion
            // the ones it had.
            let subject = match request.operation {
                Operation::Delete => request.old_object,
                _ => Some(object),
            };
            return Ok(subject.is_some_and(|namespace| self.namespaces.matches(&labels(namespace))));
        }
        if request.namespace.is_empty() {
            return Ok(true);
        }
        match request.get(&NAMESPACES, None, request.namespace)? {
            Some(namespace) => Ok(self.namespaces.matches(&labels(&namespace))),
            None => Err(Status::not_found(
                &NAMESPACES.group_resource(),
                request.namespace,
            )),
        }
    }

    fn object_matches(&self, request: &Request<'_>, object: &Value) -> bool {
        if self.objects.is_empty() {
            return true;
        }
        [Some(object), request.old_object]
            .into_iter()
            .flatten()
            .any(|candidate| candidate.is_object() && self.objects.matches(&labels(candidate)))
    }
}

pub(super) fn labels(object: &Value) -> StringMap {
    object
        .pointer("/metadata/labels")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some((key.as_str(), value.as_str()?)))
        .collect()
}
