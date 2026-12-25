//! Which requests a webhook or a policy applies to: rules over operation and resource,
//! a selector over the namespace's labels and one over the object's.

use v8s_api::ident::GroupVersionResource;
use v8s_api::meta::StringMap;
use v8s_api::selector::{LabelSelector, Selector};
use v8s_api::status::Status;
use v8s_api::value::Value;

use super::{Operation, Request};

static NAMESPACES: GroupVersionResource = GroupVersionResource::from_static("", "v1", "namespaces");

const CONFIGURATION_GROUP: &str = "admissionregistration.k8s.io";
const CONFIGURATION_KINDS: [&str; 6] = [
    "ValidatingWebhookConfiguration",
    "MutatingWebhookConfiguration",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
    "MutatingAdmissionPolicy",
    "MutatingAdmissionPolicyBinding",
];

/// Whether the request is about admission configuration itself. Webhooks and policies
/// never see these, so that a broken one can always be repaired.
pub(super) fn is_admission_configuration(request: &Request<'_>) -> bool {
    request.kind.group == CONFIGURATION_GROUP
        && CONFIGURATION_KINDS.contains(&request.kind.kind.as_str())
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

    fn matches(&self, request: &Request<'_>) -> bool {
        let any = |list: &[String], value: &str| list.iter().any(|x| x == "*" || x == value);
        let is_namespace = request.is_resource("", "namespaces");
        let scope = match self.scope.as_str() {
            "Namespaced" => !is_namespace && !request.namespace.is_empty(),
            "Cluster" => is_namespace || request.namespace.is_empty(),
            _ => true,
        };
        let resource = self.resources.iter().any(|pattern| {
            let (resource, subresource) = pattern.split_once('/').unwrap_or((pattern, ""));
            (resource == "*" || request.resource.resource == resource)
                && (subresource == "*" || subresource == request.subresource)
        });
        scope
            && resource
            && any(&self.operations, request.operation.as_str())
            && any(&self.groups, &request.resource.group)
            && any(&self.versions, &request.resource.version)
            && (self.names.is_empty() || self.names.iter().any(|name| name == request.name))
    }
}

/// The match criteria of one webhook or one policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Criteria {
    rules: Vec<Rule>,
    excluded: Vec<Rule>,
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
            namespaces: selector(webhook, "namespaceSelector")?,
            objects: selector(webhook, "objectSelector")?,
        })
    }

    /// From `matchConstraints` of a policy or `matchResources` of a binding.
    pub(super) fn of_match_resources(resources: &Value) -> Result<Self, String> {
        Ok(Self {
            rules: rules(resources, "resourceRules"),
            excluded: rules(resources, "excludeResourceRules"),
            namespaces: selector(resources, "namespaceSelector")?,
            objects: selector(resources, "objectSelector")?,
        })
    }

    /// A binding without `matchResources` narrows nothing.
    pub(super) fn everything() -> Self {
        Self {
            rules: Vec::new(),
            excluded: Vec::new(),
            namespaces: Selector::everything(),
            objects: Selector::everything(),
        }
    }

    /// Whether the rules of a policy or binding leave the request in: none selects
    /// every request that is not excluded.
    pub(super) fn narrows_to(&self, request: &Request<'_>) -> bool {
        !self.excluded.iter().any(|rule| rule.matches(request))
            && (self.rules.is_empty() || self.rules.iter().any(|rule| rule.matches(request)))
    }

    /// Whether the rules select the request. Every resource is served in one version,
    /// so `matchPolicy: Equivalent` has no other version to try and equals `Exact`.
    pub(super) fn rules_match(&self, request: &Request<'_>) -> bool {
        !self.excluded.iter().any(|rule| rule.matches(request))
            && self.rules.iter().any(|rule| rule.matches(request))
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
