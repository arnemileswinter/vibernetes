//! SubjectAccessReview and LocalSubjectAccessReview: asks the authorizer whether a named
//! subject may do something. Nothing is stored.

use std::collections::BTreeSet;

use serde_json::json;
use v8s_api::ident::GroupKind;
use v8s_api::selector::fields::escape_value;
use v8s_api::selector::{FieldSelector, Operator, Selector};
use v8s_api::status::Status;
use v8s_api::status::field::{Error, ErrorList, Path};
use v8s_api::value::Value;

use super::access::{existing_mut, remove};
use super::features::CONDITIONAL_AUTHORIZATION;
use super::{Context, Strategy};
use crate::authn::UserInfo;
use crate::authz::{Attributes, Authorizer, Decision};
use crate::registry::objectmeta::meta_str;

pub struct SubjectAccessReview {
    pub local: bool,
}

pub(super) const GROUP: &str = "authorization.k8s.io";

fn text<'a>(object: &'a Value, pointer: &str) -> &'a str {
    object
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// The term of a field selector that says exactly what the requirement does.
fn field_term(key: &str, operator: &str, values: &[&str]) -> Option<String> {
    let [value] = values else { return None };
    let (sign, operator) = match operator {
        "In" => ("=", Operator::Equals),
        "NotIn" => ("!=", Operator::NotEquals),
        _ => return None,
    };
    let term = format!("{key}{sign}{}", escape_value(value));
    let read = FieldSelector::parse(&term).ok()?;
    let [only] = read.requirements() else {
        return None;
    };
    (&*only.field == key && only.operator == operator && &*only.value == *value).then_some(term)
}

/// As [`field_term`], for a label selector.
fn label_term(key: &str, operator: &str, values: &[&str]) -> Option<String> {
    let (term, operator) = match operator {
        "In" => (format!("{key} in ({})", values.join(",")), Operator::In),
        "NotIn" => (
            format!("{key} notin ({})", values.join(",")),
            Operator::NotIn,
        ),
        "Exists" => (key.to_owned(), Operator::Exists),
        "DoesNotExist" => (format!("!{key}"), Operator::DoesNotExist),
        _ => return None,
    };
    let read = Selector::parse(&term).ok()?;
    let [only] = read.requirements() else {
        return None;
    };
    let asked: BTreeSet<&str> = values.iter().copied().collect();
    let same = only.key() == key
        && only.operator() == operator
        && only.values().collect::<BTreeSet<_>>() == asked;
    same.then_some(term)
}

/// A selector of the review as the raw string a request would carry. A requirement that no
/// request can make is left out, as upstream: what is decided on is then the wider request.
fn selector(
    attributes: &Value,
    name: &str,
    term: impl Fn(&str, &str, &[&str]) -> Option<String>,
) -> String {
    let Some(selector) = attributes.get(name) else {
        return String::new();
    };
    let requirements = selector.get("requirements").and_then(Value::as_array);
    let Some(requirements) = requirements.filter(|all| !all.is_empty()) else {
        return text(selector, "/rawSelector").to_owned();
    };
    let terms: Vec<String> = requirements
        .iter()
        .filter_map(|requirement| {
            let values: Vec<&str> = requirement
                .get("values")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let operator = text(requirement, "/operator");
            term(text(requirement, "/key"), operator, &values)
        })
        .collect();
    terms.join(",")
}

/// Checks that the spec asks about exactly one of a resource and a path. The options that
/// only conditional authorization reads are dropped first, so that the answer does not
/// repeat them as if they had been taken into account.
pub(super) fn spec_errors(kind: &str, object: &mut Value) -> Result<(), Status> {
    if !CONDITIONAL_AUTHORIZATION && let Some(spec) = existing_mut(object, "spec") {
        remove(spec, "authorizationOptions");
    }
    let spec = object.get("spec").cloned().unwrap_or_default();
    let resource = spec.get("resourceAttributes").is_some_and(Value::is_object);
    let path = spec
        .get("nonResourceAttributes")
        .is_some_and(Value::is_object);
    let field = Path::new("spec");
    let mut errors = ErrorList::new();
    if resource && path {
        errors.push(Error::invalid(
            &field.child("nonResourceAttributes"),
            "",
            "cannot be specified in combination with resourceAttributes",
        ));
    } else if !resource && !path {
        errors.push(Error::invalid(
            &field.child("resourceAttributes"),
            "",
            "exactly one of nonResourceAttributes or resourceAttributes must be specified",
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(Status::invalid(&GroupKind::new(GROUP, kind), "", &errors))
    }
}

/// Authorizes what the spec describes for `user` and writes the review's status.
pub(super) fn decide(authorizer: &dyn Authorizer, user: &UserInfo, object: &mut Value) {
    let spec = object.get("spec").cloned().unwrap_or_default();
    let (field_selector, label_selector);
    let attributes = if let Some(resource) = spec.get("resourceAttributes") {
        field_selector = selector(resource, "fieldSelector", field_term);
        label_selector = selector(resource, "labelSelector", label_term);
        Attributes {
            user,
            verb: text(resource, "/verb"),
            is_resource_request: true,
            path: "",
            namespace: text(resource, "/namespace"),
            api_group: text(resource, "/group"),
            api_version: text(resource, "/version"),
            resource: text(resource, "/resource"),
            subresource: text(resource, "/subresource"),
            name: text(resource, "/name"),
            field_selector: &field_selector,
            label_selector: &label_selector,
        }
    } else {
        Attributes {
            user,
            verb: text(&spec, "/nonResourceAttributes/verb"),
            is_resource_request: false,
            path: text(&spec, "/nonResourceAttributes/path"),
            namespace: "",
            api_group: "",
            api_version: "",
            resource: "",
            subresource: "",
            name: "",
            field_selector: "",
            label_selector: "",
        }
    };
    let authorization = authorizer.authorize(&attributes);
    let mut status = json!({"allowed": authorization.is_allowed()});
    if authorization.decision == Decision::Deny {
        status["denied"] = true.into();
    }
    if !authorization.reason.is_empty() {
        status["reason"] = authorization.reason.into();
    }
    object["status"] = status;
}

fn strings(spec: &Value, name: &str) -> Vec<String> {
    let values = spec.get(name).and_then(Value::as_array);
    values
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

impl Strategy for SubjectAccessReview {
    fn review(&self, ctx: &Context<'_>, object: &mut Value) -> Option<Result<(), Status>> {
        let kind = if self.local {
            "LocalSubjectAccessReview"
        } else {
            "SubjectAccessReview"
        };
        if let Err(status) = spec_errors(kind, object) {
            return Some(Err(status));
        }
        let spec = object.get("spec").cloned().unwrap_or_default();
        let user = UserInfo {
            name: text(&spec, "/user").to_owned(),
            uid: text(&spec, "/uid").to_owned(),
            groups: strings(&spec, "groups"),
            extra: spec
                .get("extra")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .map(|(key, _)| (key.clone(), strings(&spec["extra"], key)))
                .collect(),
        };
        let mut errors = ErrorList::new();
        if user.name.is_empty() && user.groups.is_empty() {
            errors.push(Error::invalid(
                &Path::new("spec").child("user"),
                "",
                "at least one of user or group must be specified",
            ));
        }
        let namespace = text(&spec, "/resourceAttributes/namespace");
        if self.local && namespace != meta_str(object, "namespace") {
            errors.push(Error::invalid(
                &Path::new("spec")
                    .child("resourceAttributes")
                    .child("namespace"),
                namespace,
                "must match metadata.namespace",
            ));
        }
        if !errors.is_empty() {
            return Some(Err(Status::invalid(
                &GroupKind::new(GROUP, kind),
                "",
                &errors,
            )));
        }
        decide(&ctx.registry.authorizer(), &user, object);
        Some(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requirement(key: &str, operator: &str, values: &[&str]) -> Value {
        json!({"key": key, "operator": operator, "values": values})
    }

    #[test]
    fn a_value_stays_a_value() {
        let fields = |requirements: &[Value]| {
            let attributes = json!({"fieldSelector": {"requirements": requirements}});
            selector(&attributes, "fieldSelector", field_term)
        };
        let node = "n1,metadata.name=x";
        let raw = fields(&[
            requirement("spec.nodeName", "In", &[node]),
            requirement("a", "NotIn", &["b"]),
        ]);
        assert_eq!(raw, r"spec.nodeName=n1\,metadata.name\=x,a!=b");
        let read = FieldSelector::parse(&raw).unwrap();
        assert_eq!(read.requires_exact_match("spec.nodeName"), Some(node));
        assert_eq!(read.requires_exact_match("metadata.name"), None);
        for (key, operator, values) in [
            ("a=b,spec.nodeName", "In", &["n1"][..]),
            ("a,spec.nodeName", "In", &["n1"]),
            ("spec.nodeName!", "In", &["n1"]),
            ("a", "In", &["b", "c"]),
            ("a", "In", &[]),
            ("a", "Exists", &[]),
        ] {
            assert_eq!(fields(&[requirement(key, operator, values)]), "", "{key}");
        }
    }

    #[test]
    fn a_label_requirement_is_one_term() {
        let labels = |requirements: &[Value]| {
            let attributes = json!({"labelSelector": {"requirements": requirements}});
            selector(&attributes, "labelSelector", label_term)
        };
        let raw = labels(&[
            requirement("a", "In", &["x", "y"]),
            requirement("b", "NotIn", &["z"]),
            requirement("c", "Exists", &[]),
            requirement("d", "DoesNotExist", &[]),
        ]);
        assert_eq!(raw, "a in (x,y),b notin (z),c,!d");
        for (key, operator, values) in [
            ("a", "In", &["x,y"][..]),
            ("a", "In", &["x),b in (y"]),
            ("a", "Exists", &["x"]),
            ("a,b", "Exists", &[]),
            ("a=b", "Exists", &[]),
            ("!a", "Exists", &[]),
            ("a", "Near", &["x"]),
        ] {
            assert_eq!(labels(&[requirement(key, operator, values)]), "", "{key}");
        }
    }

    #[test]
    fn requirements_come_before_the_raw_selector() {
        let attributes = json!({"fieldSelector": {
            "rawSelector": "",
            "requirements": [requirement("a", "In", &["b"])],
        }});
        assert_eq!(selector(&attributes, "fieldSelector", field_term), "a=b");
        let attributes = json!({"fieldSelector": {"rawSelector": "a!=b"}});
        assert_eq!(selector(&attributes, "fieldSelector", field_term), "a!=b");
    }
}

#[cfg(test)]
mod options_tests {
    use super::super::fixture::Fixture;
    use super::*;

    #[tokio::test]
    async fn authorization_options_are_not_echoed() {
        let attributes = json!({"verb": "get", "resource": "pods", "namespace": "default"});
        let options = json!({"handledDecisionTypes": ["Allow", "Deny", "NoOpinion"]});
        for (resource, kind) in [
            ("subjectaccessreviews", "SubjectAccessReview"),
            ("localsubjectaccessreviews", "LocalSubjectAccessReview"),
            ("selfsubjectaccessreviews", "SelfSubjectAccessReview"),
        ] {
            let f = Fixture::new(GROUP, resource).await;
            let mut review = json!({
                "apiVersion": "authorization.k8s.io/v1",
                "kind": kind,
                "metadata": {},
                "spec": {"resourceAttributes": attributes, "authorizationOptions": options},
            });
            if kind != "SelfSubjectAccessReview" {
                review["spec"]["user"] = "jane".into();
            }
            if kind == "LocalSubjectAccessReview" {
                review["metadata"]["namespace"] = "default".into();
            }
            let answer = f.create(review).await.unwrap();
            assert_eq!(answer["spec"].get("authorizationOptions"), None, "{kind}");
            assert_eq!(answer["spec"]["resourceAttributes"], attributes, "{kind}");
        }
    }
}
