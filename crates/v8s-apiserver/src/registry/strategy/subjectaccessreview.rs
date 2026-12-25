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

/// A selector as authorizers get it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Narrowing {
    raw: String,
    /// How much of the selector was left out, if any of it was.
    ignored: Option<&'static str>,
}

/// A selector of the review as the raw string a request would carry. What no request can
/// say is left out, as upstream: what is decided on is then the wider request.
fn selector(
    attributes: &Value,
    name: &str,
    term: impl Fn(&str, &str, &[&str]) -> Option<String>,
    parses: impl Fn(&str) -> bool,
) -> Narrowing {
    let Some(selector) = attributes.get(name) else {
        return Narrowing::default();
    };
    let requirements = selector.get("requirements").and_then(Value::as_array);
    let Some(requirements) = requirements.filter(|all| !all.is_empty()) else {
        let raw = text(selector, "/rawSelector");
        return if raw.is_empty() || parses(raw) {
            Narrowing {
                raw: raw.to_owned(),
                ignored: None,
            }
        } else {
            Narrowing {
                raw: String::new(),
                ignored: Some("ignored"),
            }
        };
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
    Narrowing {
        raw: terms.join(","),
        ignored: match terms.len() {
            0 => Some("ignored"),
            kept if kept < requirements.len() => Some("partially ignored"),
            _ => None,
        },
    }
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
    let mut errors = Vec::new();
    let attributes = if let Some(resource) = spec.get("resourceAttributes") {
        field_selector = selector(resource, "fieldSelector", field_term, |raw| {
            FieldSelector::parse(raw).is_ok()
        });
        label_selector = selector(resource, "labelSelector", label_term, |raw| {
            Selector::parse(raw).is_ok()
        });
        for (name, narrowing) in [
            ("fieldSelector", &field_selector),
            ("labelSelector", &label_selector),
        ] {
            if let Some(ignored) = narrowing.ignored {
                errors.push(format!(
                    "spec.resourceAttributes.{name} {ignored} due to parse error"
                ));
            }
        }
        Attributes {
            user,
            verb: text(resource, "/verb"),
            is_resource_request: true,
            path: "",
            namespace: text(resource, "/namespace"),
            api_group: text(resource, "/group"),
            api_version: match text(resource, "/version") {
                "" => "*",
                version => version,
            },
            resource: text(resource, "/resource"),
            subresource: text(resource, "/subresource"),
            name: text(resource, "/name"),
            field_selector: &field_selector.raw,
            label_selector: &label_selector.raw,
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
    if !authorization.error.is_empty() {
        errors.insert(0, authorization.error);
    }
    if !errors.is_empty() {
        status["evaluationError"] = errors.join("; ").into();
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
    use crate::authz::Authorization;

    fn requirement(key: &str, operator: &str, values: &[&str]) -> Value {
        json!({"key": key, "operator": operator, "values": values})
    }

    #[test]
    fn a_value_stays_a_value() {
        let fields = |requirements: &[Value]| {
            let attributes = json!({"fieldSelector": {"requirements": requirements}});
            selector(&attributes, "fieldSelector", field_term, |_| true).raw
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
            selector(&attributes, "labelSelector", label_term, |_| true).raw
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
        assert_eq!(
            selector(&attributes, "fieldSelector", field_term, |_| true).raw,
            "a=b"
        );
        let attributes = json!({"fieldSelector": {"rawSelector": "a!=b"}});
        assert_eq!(
            selector(&attributes, "fieldSelector", field_term, |_| true).raw,
            "a!=b"
        );
    }

    struct Answers(Decision, &'static str, &'static str);

    impl Authorizer for Answers {
        fn authorize(&self, _: &Attributes<'_>) -> Authorization {
            Authorization {
                decision: self.0,
                reason: self.1.to_owned(),
                error: self.2.to_owned(),
            }
        }
    }

    fn status(authorizer: &Answers, resource: &Value) -> Value {
        let mut review = json!({"spec": {"user": "bob", "resourceAttributes": resource}});
        decide(authorizer, &UserInfo::default(), &mut review);
        review["status"].take()
    }

    #[test]
    fn evaluation_errors_as_upstream() {
        use Decision::{Allow, Deny, NoOpinion};
        let fields = "spec.resourceAttributes.fieldSelector ignored due to parse error";
        let labels = "spec.resourceAttributes.labelSelector ignored due to parse error";
        let both = json!({
            "fieldSelector": {"rawSelector": "key in value"},
            "labelSelector": {"rawSelector": "&"},
        });
        assert_eq!(
            status(&Answers(NoOpinion, "myreason", "myerror"), &json!({})),
            json!({"allowed": false, "reason": "myreason", "evaluationError": "myerror"})
        );
        assert_eq!(
            status(&Answers(Allow, "allowed", ""), &json!({})),
            json!({"allowed": true, "reason": "allowed"})
        );
        assert_eq!(
            status(
                &Answers(Deny, "", ""),
                &json!({
                    "fieldSelector": {"rawSelector": "foo=bar"},
                    "labelSelector": {"rawSelector": "key=value"},
                })
            ),
            json!({"allowed": false, "denied": true})
        );
        assert_eq!(
            status(&Answers(Deny, "", ""), &both),
            json!({
                "allowed": false,
                "denied": true,
                "evaluationError": format!("{fields}; {labels}"),
            })
        );
        assert_eq!(
            status(&Answers(NoOpinion, "", "myerror"), &both)["evaluationError"],
            format!("myerror; {fields}; {labels}")
        );
    }

    #[test]
    fn a_selector_that_is_read_in_part_is_ignored_in_part() {
        let (good, bad) = (
            requirement("a", "In", &["b"]),
            requirement("a", "Near", &["b"]),
        );
        for (requirements, expected) in [
            (vec![&good], None),
            (vec![&good, &bad], Some("partially ignored")),
            (vec![&bad], Some("ignored")),
        ] {
            let resource = json!({
                "fieldSelector": {"requirements": requirements},
                "labelSelector": {"requirements": requirements},
            });
            let status = status(&Answers(Decision::Allow, "", ""), &resource);
            let expected = expected.map(|ignored| {
                let text = |name: &str| {
                    format!("spec.resourceAttributes.{name} {ignored} due to parse error")
                };
                json!(format!(
                    "{}; {}",
                    text("fieldSelector"),
                    text("labelSelector")
                ))
            });
            assert_eq!(status.get("evaluationError"), expected.as_ref());
        }
    }

    #[test]
    fn a_review_without_a_version_is_about_all_of_them() {
        struct Version(&'static str);
        impl Authorizer for Version {
            fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
                assert_eq!(attributes.api_version, self.0);
                Authorization::no_opinion("")
            }
        }
        for (resource, version) in [
            (json!({}), "*"),
            (json!({"version": ""}), "*"),
            (json!({"version": "v1"}), "v1"),
        ] {
            let mut review = json!({"spec": {"resourceAttributes": resource}});
            decide(&Version(version), &UserInfo::default(), &mut review);
            assert_eq!(review["status"]["allowed"], false);
        }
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
