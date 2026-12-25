//! Impersonation: a request that asks to act as someone else, and the check that the
//! requester may.
//!
//! There are two kinds of permission. The narrow ones name what is impersonated and what
//! is done meanwhile: `impersonate:<mode>` on the identity and
//! `impersonate-on:<mode>:<verb>` on the request itself. The verb `impersonate` alone
//! allows an identity for whatever it may do. The narrow ones are tried first.

use std::collections::BTreeMap;

use http::{HeaderMap, HeaderValue};
use v8s_api::ident::GroupResource;
use v8s_api::meta::validation::{is_dns1123_label, is_dns1123_subdomain};
use v8s_api::status::Status;
use v8s_api::status::field::Path;

use crate::authn::{ANONYMOUS_USER, AUTHENTICATED_GROUP, UNAUTHENTICATED_GROUP, UserInfo};
use crate::authz::{Attributes, Authorizer, OWN_PREFIX, PRIVILEGED_GROUP, forbidden_message};
use crate::registry::strategy::domain_prefixed_path;

const USER: &str = "impersonate-user";
const GROUP: &str = "impersonate-group";
const UID: &str = "impersonate-uid";
const EXTRA_PREFIX: &str = "impersonate-extra-";
const AUTHENTICATION_GROUP: &str = "authentication.k8s.io";
const SERVICE_ACCOUNT_PREFIX: &str = "system:serviceaccount:";
const NODE_PREFIX: &str = "system:node:";
const NODES_GROUP: &str = "system:nodes";
/// The extra key of a service account token bound to a pod that names the pod's node.
const NODE_NAME_KEY: &str = "authentication.kubernetes.io/node-name";
/// Stands for the extra values of a service account that acts as its own node: they
/// differ from node to node while its permission does not.
const ASSOCIATED_NODE_KEYS: &str = "authentication.kubernetes.io/associated-node-keys";
/// From this many groups or extra values on, one check for all of them is tried first.
const MANY: usize = 4;

/// Who a request acts as.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Impersonated {
    pub user: UserInfo,
    /// The narrow permission that allowed it; none for the verb `impersonate`.
    pub constraint: Option<&'static str>,
}

/// Percent-decodes the key of an extra header; one that is not encoded is taken as is.
fn percent_decode(text: &str) -> String {
    let decode = || {
        let mut out = Vec::with_capacity(text.len());
        let mut bytes = text.bytes();
        while let Some(byte) = bytes.next() {
            if byte == b'%' {
                let mut digit = || char::from(bytes.next()?).to_digit(16);
                let (high, low) = (digit()?, digit()?);
                out.push(u8::try_from(high * 16 + low).ok()?);
            } else {
                out.push(byte);
            }
        }
        String::from_utf8(out).ok()
    };
    decode().unwrap_or_else(|| text.to_owned())
}

/// A header that cannot be read must not be passed over: without it the request would
/// act as the requester, or as an identity with less in it than was asked for.
fn text(value: &HeaderValue) -> Result<String, Status> {
    String::from_utf8(value.as_bytes().to_vec())
        .map_err(|_| Status::bad_request("an impersonation header is not valid UTF-8"))
}

/// The value of a header that names one thing. Given twice it would be read differently by
/// whoever reads another of the two, and empty it would be no impersonation at all.
fn single(headers: &HeaderMap, name: &str) -> Result<Option<String>, Status> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if value.is_empty() || values.next().is_some() {
        return Err(Status::bad_request(format!(
            "the header {name} must have exactly one value and not an empty one"
        )));
    }
    text(value).map(Some)
}

/// Takes the impersonation headers off a request, so that nothing behind this sees them,
/// and returns the identity they name, if they name one.
pub(super) fn requested(headers: &mut HeaderMap) -> Result<Option<UserInfo>, Status> {
    let mut wanted = UserInfo {
        name: single(headers, USER)?.unwrap_or_default(),
        uid: single(headers, UID)?.unwrap_or_default(),
        groups: headers
            .get_all(GROUP)
            .iter()
            .map(text)
            .collect::<Result<_, _>>()?,
        extra: BTreeMap::new(),
    };
    let mut extra_headers = Vec::new();
    for name in headers.keys() {
        let Some(key) = name.as_str().strip_prefix(EXTRA_PREFIX) else {
            continue;
        };
        extra_headers.push(name.clone());
        let values = wanted.extra.entry(percent_decode(key)).or_default();
        for value in headers.get_all(name) {
            values.push(text(value)?);
        }
    }
    for name in [USER, GROUP, UID] {
        headers.remove(name);
    }
    for name in extra_headers {
        headers.remove(name);
    }
    if wanted.name.is_empty() {
        if wanted.uid.is_empty() && wanted.groups.is_empty() && wanted.extra.is_empty() {
            return Ok(None);
        }
        return Err(Status::bad_request(
            "requested impersonation of groups, a UID or extra fields without impersonating a \
             user name",
        ));
    }
    Ok(Some(wanted))
}

/// The namespace and the name of a service account's user name.
fn service_account(user: &str) -> Option<(&str, &str)> {
    let (namespace, name) = user.strip_prefix(SERVICE_ACCOUNT_PREFIX)?.split_once(':')?;
    (is_dns1123_label(namespace).is_empty() && is_dns1123_subdomain(name).is_empty())
        .then_some((namespace, name))
}

/// The name of the node of a node's user name.
fn node(user: &str) -> Option<&str> {
    user.strip_prefix(NODE_PREFIX)
        .filter(|name| is_dns1123_subdomain(name).is_empty())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A service account acts as the node its pod runs on.
    AssociatedNode,
    ArbitraryNode,
    ServiceAccount,
    /// Any identity that is neither a node nor a service account.
    UserInfo,
    /// The verb `impersonate`, whatever is done with the identity.
    Unconstrained,
}

impl Mode {
    const ALL: [Self; 5] = [
        Self::AssociatedNode,
        Self::ArbitraryNode,
        Self::ServiceAccount,
        Self::UserInfo,
        Self::Unconstrained,
    ];

    const fn verb(self) -> &'static str {
        match self {
            Self::AssociatedNode => "impersonate:associated-node",
            Self::ArbitraryNode => "impersonate:arbitrary-node",
            Self::ServiceAccount => "impersonate:serviceaccount",
            Self::UserInfo => "impersonate:user-info",
            Self::Unconstrained => "impersonate",
        }
    }

    /// What has to be allowed on the request itself: `impersonate-on:<mode>:<verb>`.
    fn verb_on(self, verb: &str) -> Option<String> {
        let mode = self.verb().strip_prefix("impersonate:")?;
        Some(format!("impersonate-on:{mode}:{verb}"))
    }

    /// Whether the mode is about such an identity. Of nodes and service accounts only
    /// the name can be asked for; the rest of them follows from it.
    fn applies(self, wanted: &UserInfo, requester: &UserInfo) -> bool {
        let only_name =
            wanted.uid.is_empty() && wanted.groups.is_empty() && wanted.extra.is_empty();
        match self {
            Self::AssociatedNode => {
                let own_node = match requester.extra.get(NODE_NAME_KEY).map(Vec::as_slice) {
                    Some([node]) => Some(node.as_str()),
                    _ => None,
                };
                only_name
                    && service_account(&requester.name).is_some()
                    && node(&wanted.name).is_some_and(|name| own_node == Some(name))
            }
            Self::ArbitraryNode => only_name && node(&wanted.name).is_some(),
            Self::ServiceAccount => only_name && service_account(&wanted.name).is_some(),
            Self::UserInfo => {
                node(&wanted.name).is_none() && service_account(&wanted.name).is_none()
            }
            Self::Unconstrained => true,
        }
    }
}

fn refused(attributes: &Attributes<'_>, reason: &str) -> Status {
    Status::forbidden(
        &GroupResource::new(attributes.api_group, attributes.resource),
        attributes.name,
        forbidden_message(attributes, reason),
    )
}

/// The checks of one mode for one request.
struct Check<'a> {
    mode: Mode,
    authorizer: &'a dyn Authorizer,
    requester: &'a UserInfo,
}

impl Check<'_> {
    fn allowed(&self, attributes: &Attributes<'_>) -> Result<(), Status> {
        let authorization = self.authorizer.authorize(attributes);
        if authorization.is_allowed() {
            Ok(())
        } else {
            Err(refused(attributes, &authorization.explanation()))
        }
    }

    fn attributes<'b>(
        &'b self,
        group: &'b str,
        resource: &'b str,
        name: &'b str,
    ) -> Attributes<'b> {
        Attributes {
            user: self.requester,
            verb: self.mode.verb(),
            is_resource_request: true,
            path: "",
            namespace: "",
            api_group: group,
            api_version: "v1",
            resource,
            subresource: "",
            name,
            field_selector: "",
            label_selector: "",
        }
    }

    fn is_constrained(&self) -> bool {
        self.mode != Mode::Unconstrained
    }

    /// The API group of the resources `users`, `groups`, `serviceaccounts` and `nodes`.
    fn identity_group(&self) -> &'static str {
        if self.is_constrained() {
            AUTHENTICATION_GROUP
        } else {
            ""
        }
    }

    /// Checks the name and returns the groups that come with it.
    fn name(&self, name: &str) -> Result<Vec<String>, Status> {
        let group = self.identity_group();
        if self.is_constrained() && name.starts_with(OWN_PREFIX) {
            let reason = "impersonating a user of the server itself is not allowed";
            return Err(refused(&self.attributes(group, "users", name), reason));
        }
        if self.is_constrained()
            && let Some(node) = node(name)
        {
            // The permission of a service account for its own node holds on every node.
            let node = if self.mode == Mode::AssociatedNode {
                "*"
            } else {
                node
            };
            self.allowed(&self.attributes(group, "nodes", node))?;
            return Ok(vec![NODES_GROUP.to_owned()]);
        }
        if let Some((namespace, account)) = service_account(name) {
            self.allowed(&Attributes {
                namespace,
                ..self.attributes(group, "serviceaccounts", account)
            })?;
            return Ok(vec![
                "system:serviceaccounts".to_owned(),
                format!("system:serviceaccounts:{namespace}"),
            ]);
        }
        self.allowed(&self.attributes(group, "users", name))?;
        Ok(Vec::new())
    }

    fn groups(&self, groups: &[String]) -> Result<(), Status> {
        let named = |name| self.attributes(self.identity_group(), "groups", name);
        if self.is_constrained() {
            if groups.iter().any(String::is_empty) {
                let reason = "impersonating the empty string group is not allowed";
                return Err(refused(&named(""), reason));
            }
            if groups.iter().any(|group| group == PRIVILEGED_GROUP) {
                let reason = "impersonating the system:masters group is not allowed";
                return Err(refused(&named(PRIVILEGED_GROUP), reason));
            }
            if let Some(own) = groups.iter().find(|group| group.starts_with(OWN_PREFIX)) {
                let reason = "impersonating a group of the server itself is not allowed";
                return Err(refused(&named(own), reason));
            }
            if groups.len() >= MANY && self.allowed(&named("*")).is_ok() {
                return Ok(());
            }
        }
        groups
            .iter()
            .try_for_each(|group| self.allowed(&named(group)))
    }

    fn extra(&self, extra: &BTreeMap<String, Vec<String>>) -> Result<(), Status> {
        let named = |key, value| Attributes {
            subresource: key,
            ..self.attributes(AUTHENTICATION_GROUP, "userextras", value)
        };
        if self.is_constrained() && !extra.is_empty() {
            if let Err(reason) = validate_extra(extra) {
                return Err(refused(&named("", ""), &reason));
            }
            let values: usize = extra.values().map(Vec::len).sum();
            if values >= MANY && self.allowed(&named("*", "*")).is_ok() {
                return Ok(());
            }
        }
        for (key, values) in extra {
            for value in values {
                self.allowed(&named(key, value))?;
            }
        }
        Ok(())
    }

    fn run(&self, wanted: &UserInfo, request: &Attributes<'_>) -> Result<UserInfo, Status> {
        if let Some(verb) = self.mode.verb_on(request.verb) {
            self.allowed(&Attributes {
                user: self.requester,
                verb: &verb,
                ..*request
            })?;
        }
        let implied = self.name(&wanted.name)?;
        if !wanted.uid.is_empty() {
            self.allowed(&self.attributes(AUTHENTICATION_GROUP, "uids", &wanted.uid))?;
        }
        self.groups(&wanted.groups)?;
        self.extra(&wanted.extra)?;

        let mut user = wanted.clone();
        if user.groups.is_empty() {
            user.groups = implied;
        }
        let mut ensure = |group: &str| {
            if !user.groups.iter().any(|have| have == group) {
                user.groups.push(group.to_owned());
            }
        };
        if wanted.name == ANONYMOUS_USER {
            ensure(UNAUTHENTICATED_GROUP);
        } else if !wanted.groups.iter().any(|g| g == UNAUTHENTICATED_GROUP) {
            ensure(AUTHENTICATED_GROUP);
        }
        Ok(user)
    }
}

/// What the narrow permissions refuse in extra fields and the verb `impersonate` does not.
fn validate_extra(extra: &BTreeMap<String, Vec<String>>) -> Result<(), String> {
    let path = Path::new("extra").child("key");
    for (key, values) in extra {
        if key.is_empty() {
            return Err("impersonating the empty string key in extra is not allowed".to_owned());
        }
        if let Some(errors) = domain_prefixed_path(&path, key).aggregate() {
            return Err(format!(
                "impersonating an invalid key in extra is not allowed: {errors}"
            ));
        }
        if key.chars().any(char::is_uppercase) {
            return Err(format!(
                "impersonating a non-lowercase key in extra is not allowed: {key:?}"
            ));
        }
        if values.is_empty() {
            return Err("impersonating empty values in extra is not allowed".to_owned());
        }
        if values.iter().any(String::is_empty) {
            return Err("impersonating the empty string value in extra is not allowed".to_owned());
        }
    }
    Ok(())
}

/// The identity `wanted` in full, if the requester of `request` may act as it there. When
/// no mode allows it, the refusal is that of the first one that is about such an identity.
pub(super) fn authorize(
    authorizer: &dyn Authorizer,
    wanted: &UserInfo,
    request: &Attributes<'_>,
) -> Result<Impersonated, Status> {
    let mut refusal = None;
    for mode in Mode::ALL {
        if !mode.applies(wanted, request.user) {
            continue;
        }
        let nameless;
        let requester = if mode == Mode::AssociatedNode {
            let keys = request.user.extra.keys().cloned().collect();
            nameless = UserInfo {
                extra: [(ASSOCIATED_NODE_KEYS.to_owned(), keys)].into(),
                ..request.user.clone()
            };
            &nameless
        } else {
            request.user
        };
        let check = Check {
            mode,
            authorizer,
            requester,
        };
        match check.run(wanted, request) {
            Ok(user) => {
                let constraint = check.is_constrained().then(|| mode.verb());
                return Ok(Impersonated { user, constraint });
            }
            Err(status) => {
                refusal.get_or_insert(status);
            }
        }
    }
    Err(refusal.unwrap_or_else(|| Status::internal_error("all impersonation modes failed")))
}

#[cfg(test)]
#[path = "impersonate_tests.rs"]
mod tests;
