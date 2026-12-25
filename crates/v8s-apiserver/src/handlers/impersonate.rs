//! Impersonation: a request that asks to act as someone else, and the check that the
//! requester may.

use http::HeaderMap;
use v8s_api::ident::GroupResource;
use v8s_api::status::Status;

use crate::authn::{ANONYMOUS_USER, AUTHENTICATED_GROUP, UNAUTHENTICATED_GROUP, UserInfo};
use crate::authz::{Attributes, Authorizer, forbidden_message};

const USER: &str = "impersonate-user";
const GROUP: &str = "impersonate-group";
const UID: &str = "impersonate-uid";
const EXTRA_PREFIX: &str = "impersonate-extra-";
const AUTHENTICATION_GROUP: &str = "authentication.k8s.io";
const SERVICE_ACCOUNT_PREFIX: &str = "system:serviceaccount:";

fn values<'a>(headers: &'a HeaderMap, name: &str) -> Vec<&'a str> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect()
}

fn percent_decode(text: &str) -> String {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        let decoded = (byte == b'%')
            .then(|| {
                let mut rest = bytes.clone();
                let hi = char::from(rest.next()?).to_digit(16)?;
                let lo = char::from(rest.next()?).to_digit(16)?;
                bytes = rest;
                u8::try_from(hi * 16 + lo).ok()
            })
            .flatten();
        out.push(decoded.unwrap_or(byte));
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Target<'a> {
    group: &'a str,
    resource: &'a str,
    subresource: &'a str,
    namespace: &'a str,
    name: &'a str,
}

/// The identity the request acts as: `user` itself unless impersonation headers name
/// another one and `user` is allowed to impersonate every part of it.
pub(super) fn resolve(
    authorizer: &dyn Authorizer,
    user: UserInfo,
    headers: &HeaderMap,
) -> Result<UserInfo, Status> {
    let names = values(headers, USER);
    let groups = values(headers, GROUP);
    let uids = values(headers, UID);
    let extras: Vec<(String, Vec<&str>)> = headers
        .keys()
        .filter_map(|name| {
            name.as_str()
                .strip_prefix(EXTRA_PREFIX)
                .map(|key| (name, key))
        })
        .map(|(name, key)| (percent_decode(key), values(headers, name.as_str())))
        .collect();
    if names.is_empty() && groups.is_empty() && uids.is_empty() && extras.is_empty() {
        return Ok(user);
    }
    let Some(name) = names.first().copied().filter(|name| !name.is_empty()) else {
        return Err(Status::internal_error(
            "requested impersonation of groups, a UID or extra fields without impersonating a \
             user",
        ));
    };

    let mut targets = Vec::new();
    let service_account = name
        .strip_prefix(SERVICE_ACCOUNT_PREFIX)
        .and_then(|rest| rest.split_once(':'));
    match service_account {
        Some((namespace, account)) => targets.push(Target {
            group: "",
            resource: "serviceaccounts",
            subresource: "",
            namespace,
            name: account,
        }),
        None => targets.push(Target {
            group: "",
            resource: "users",
            subresource: "",
            namespace: "",
            name,
        }),
    }
    for group in &groups {
        targets.push(Target {
            group: "",
            resource: "groups",
            subresource: "",
            namespace: "",
            name: group,
        });
    }
    for uid in &uids {
        targets.push(Target {
            group: AUTHENTICATION_GROUP,
            resource: "uids",
            subresource: "",
            namespace: "",
            name: uid,
        });
    }
    for (key, values) in &extras {
        for value in values {
            targets.push(Target {
                group: AUTHENTICATION_GROUP,
                resource: "userextras",
                subresource: key,
                namespace: "",
                name: value,
            });
        }
    }
    for target in &targets {
        let attributes = Attributes {
            user: &user,
            verb: "impersonate",
            is_resource_request: true,
            path: "",
            namespace: target.namespace,
            api_group: target.group,
            api_version: "v1",
            resource: target.resource,
            subresource: target.subresource,
            name: target.name,
            field_selector: "",
            label_selector: "",
        };
        let authorization = authorizer.authorize(&attributes);
        if !authorization.is_allowed() {
            return Err(Status::forbidden(
                &GroupResource::new(target.group, target.resource),
                target.name,
                forbidden_message(&attributes, &authorization.reason),
            ));
        }
    }

    let mut impersonated = UserInfo {
        name: name.to_owned(),
        uid: uids
            .first()
            .map(|uid| (*uid).to_owned())
            .unwrap_or_default(),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        extra: extras
            .into_iter()
            .map(|(key, values)| (key, values.into_iter().map(str::to_owned).collect()))
            .collect(),
    };
    if groups.is_empty()
        && let Some((namespace, _)) = service_account
    {
        impersonated
            .groups
            .push("system:serviceaccounts".to_owned());
        impersonated
            .groups
            .push(format!("system:serviceaccounts:{namespace}"));
    }
    let has = |group: &str| impersonated.groups.iter().any(|g| g == group);
    if name == ANONYMOUS_USER {
        if groups.is_empty() {
            impersonated.groups.push(UNAUTHENTICATED_GROUP.to_owned());
        }
    } else if !has(AUTHENTICATED_GROUP) && !has(UNAUTHENTICATED_GROUP) {
        impersonated.groups.push(AUTHENTICATED_GROUP.to_owned());
    }
    Ok(impersonated)
}
