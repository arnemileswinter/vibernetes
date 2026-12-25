//! Authorization: whether an authenticated user may do what a request asks.
//!
//! Authorizers are asked in order. The first to allow or deny decides; when
//! none has an opinion the request is denied.

use crate::authn::UserInfo;
use crate::request_info::RequestInfo;

pub mod bootstrap_policy;
pub mod configuration;
pub mod node;
pub mod rbac;
mod webhook;

/// The group whose members may do anything.
pub const PRIVILEGED_GROUP: &str = "system:masters";

/// What is being asked, by whom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attributes<'a> {
    pub user: &'a UserInfo,
    pub verb: &'a str,
    /// When false only `verb` and `path` are meaningful.
    pub is_resource_request: bool,
    pub path: &'a str,
    pub namespace: &'a str,
    pub api_group: &'a str,
    pub api_version: &'a str,
    pub resource: &'a str,
    pub subresource: &'a str,
    pub name: &'a str,
    /// The raw selectors of list, watch and deletecollection requests.
    pub field_selector: &'a str,
    pub label_selector: &'a str,
}

impl<'a> Attributes<'a> {
    pub fn new(user: &'a UserInfo, request: &'a RequestInfo) -> Self {
        Self {
            user,
            verb: &request.verb,
            is_resource_request: request.is_resource_request,
            path: &request.path,
            namespace: &request.namespace,
            api_group: &request.api_group,
            api_version: &request.api_version,
            resource: &request.resource,
            subresource: &request.subresource,
            name: &request.name,
            field_selector: &request.field_selector,
            label_selector: &request.label_selector,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
    NoOpinion,
}

/// A decision and what led to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    pub decision: Decision,
    pub reason: String,
}

impl Authorization {
    pub fn allow(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::Allow,
            reason: reason.into(),
        }
    }

    pub fn no_opinion(reason: impl Into<String>) -> Self {
        Self {
            decision: Decision::NoOpinion,
            reason: reason.into(),
        }
    }

    pub fn is_allowed(&self) -> bool {
        self.decision == Decision::Allow
    }
}

pub trait Authorizer: Send + Sync {
    /// An authorizer that cannot reach the state it decides on has no opinion.
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization;
}

/// Authorizers in order; the first that allows or denies decides.
pub struct Union {
    authorizers: Vec<Box<dyn Authorizer>>,
}

impl Union {
    pub fn new(authorizers: Vec<Box<dyn Authorizer>>) -> Self {
        Self { authorizers }
    }
}

impl Authorizer for Union {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        let mut reasons = Vec::new();
        for authorizer in &self.authorizers {
            let authorization = authorizer.authorize(attributes);
            if authorization.decision != Decision::NoOpinion {
                return authorization;
            }
            if !authorization.reason.is_empty() {
                reasons.push(authorization.reason);
            }
        }
        Authorization::no_opinion(reasons.join("\n"))
    }
}

/// Allows members of [`PRIVILEGED_GROUP`] everything.
pub struct PrivilegedGroup;

impl Authorizer for PrivilegedGroup {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        if attributes
            .user
            .groups
            .iter()
            .any(|group| group == PRIVILEGED_GROUP)
        {
            Authorization::allow("")
        } else {
            Authorization::no_opinion("")
        }
    }
}

/// The message of the 403 response to a request that was not allowed.
pub fn forbidden_message(attributes: &Attributes<'_>, reason: &str) -> String {
    let user = &attributes.user.name;
    let verb = attributes.verb;
    let mut message = if attributes.is_resource_request {
        let mut resource = attributes.resource.to_owned();
        if !attributes.subresource.is_empty() {
            resource.push('/');
            resource.push_str(attributes.subresource);
        }
        let group = attributes.api_group;
        if attributes.namespace.is_empty() {
            format!(
                "User {user:?} cannot {verb} resource {resource:?} in API group {group:?} at the cluster scope"
            )
        } else {
            let namespace = attributes.namespace;
            format!(
                "User {user:?} cannot {verb} resource {resource:?} in API group {group:?} in the namespace {namespace:?}"
            )
        }
    } else {
        format!("User {user:?} cannot {verb} path {:?}", attributes.path)
    };
    if !reason.is_empty() {
        message.push_str(": ");
        message.push_str(reason);
    }
    message
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    pub(crate) fn user(name: &str, groups: &[&str]) -> UserInfo {
        UserInfo {
            name: name.to_owned(),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            ..UserInfo::default()
        }
    }

    /// A resource request with everything else empty.
    pub(crate) fn resource<'a>(
        user: &'a UserInfo,
        verb: &'a str,
        group: &'a str,
        resource: &'a str,
    ) -> Attributes<'a> {
        Attributes {
            user,
            verb,
            is_resource_request: true,
            path: "",
            namespace: "",
            api_group: group,
            api_version: "",
            resource,
            subresource: "",
            name: "",
            field_selector: "",
            label_selector: "",
        }
    }

    pub(crate) fn path<'a>(user: &'a UserInfo, verb: &'a str, path: &'a str) -> Attributes<'a> {
        Attributes {
            is_resource_request: false,
            path,
            ..resource(user, verb, "", "")
        }
    }
}

#[cfg(test)]
mod tests {
    use http::Method;

    use super::testing::{path, resource, user};
    use super::*;

    struct Fixed(Decision, &'static str);

    impl Authorizer for Fixed {
        fn authorize(&self, _: &Attributes<'_>) -> Authorization {
            Authorization {
                decision: self.0,
                reason: self.1.to_owned(),
            }
        }
    }

    fn union(authorizers: Vec<Fixed>) -> Authorization {
        let user = user("jane", &[]);
        let authorizers = authorizers
            .into_iter()
            .map(|a| Box::new(a) as Box<dyn Authorizer>)
            .collect();
        Union::new(authorizers).authorize(&path(&user, "get", "/"))
    }

    #[test]
    fn first_decision_wins() {
        use Decision::{Allow, Deny, NoOpinion};
        assert_eq!(union(vec![]), Authorization::no_opinion(""));
        assert_eq!(
            union(vec![
                Fixed(NoOpinion, "a"),
                Fixed(Allow, "b"),
                Fixed(Deny, "c")
            ])
            .decision,
            Allow
        );
        assert_eq!(
            union(vec![
                Fixed(NoOpinion, "a"),
                Fixed(Deny, "b"),
                Fixed(Allow, "c")
            ])
            .decision,
            Deny
        );
        assert_eq!(
            union(vec![
                Fixed(NoOpinion, "a"),
                Fixed(NoOpinion, ""),
                Fixed(NoOpinion, "c")
            ]),
            Authorization::no_opinion("a\nc")
        );
    }

    #[test]
    fn privileged_group_is_always_allowed() {
        let master = user("anyone", &["system:masters"]);
        let other = user("system:masters", &["system:authenticated"]);
        assert!(
            PrivilegedGroup
                .authorize(&resource(&master, "delete", "", "nodes"))
                .is_allowed()
        );
        assert!(
            PrivilegedGroup
                .authorize(&path(&master, "get", "/anything"))
                .is_allowed()
        );
        assert_eq!(
            PrivilegedGroup
                .authorize(&resource(&other, "get", "", "pods"))
                .decision,
            Decision::NoOpinion
        );
    }

    #[test]
    fn attributes_follow_the_request() {
        let user = user("jane", &[]);
        let query = Some("labelSelector=a%3Db&fieldSelector=x%3Dy");
        let request = RequestInfo::resolve(
            &Method::GET,
            "/apis/apps/v1/namespaces/ns/deployments",
            query,
        )
        .unwrap();
        let attributes = Attributes::new(&user, &request);
        assert_eq!(
            attributes,
            Attributes {
                namespace: "ns",
                api_version: "v1",
                path: "/apis/apps/v1/namespaces/ns/deployments",
                field_selector: "x=y",
                label_selector: "a=b",
                ..resource(&user, "list", "apps", "deployments")
            }
        );
    }

    #[test]
    fn forbidden_messages() {
        let user = user("jane", &[]);
        let pods = Attributes {
            namespace: "ns",
            ..resource(&user, "list", "", "pods")
        };
        assert_eq!(
            forbidden_message(&pods, ""),
            r#"User "jane" cannot list resource "pods" in API group "" in the namespace "ns""#
        );
        let scale = Attributes {
            subresource: "scale",
            ..resource(&user, "update", "apps", "deployments")
        };
        assert_eq!(
            forbidden_message(&scale, "no"),
            r#"User "jane" cannot update resource "deployments/scale" in API group "apps" at the cluster scope: no"#
        );
        assert_eq!(
            forbidden_message(&path(&user, "get", "/metrics"), ""),
            r#"User "jane" cannot get path "/metrics""#
        );
    }
}
