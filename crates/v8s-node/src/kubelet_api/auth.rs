//! Who may call the kubelet API: the caller is the subject of its client certificate or
//! the user of its token, and the API server decides through a SubjectAccessReview on a subresource of this
//! node's Node object.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::Method;
use serde_json::json;
use tokio::time::Instant;
use v8s_api::client::{Client, WriteOptions};
use v8s_api::ident::{GroupVersionResource, ResourceScope};

const SUBJECT_ACCESS_REVIEWS: GroupVersionResource =
    GroupVersionResource::from_static("authorization.k8s.io", "v1", "subjectaccessreviews");

/// Decisions kept, allowed and denied together.
const CACHE_ENTRIES: usize = 256;
const ALLOWED_TTL: Duration = Duration::from_secs(300);
const DENIED_TTL: Duration = Duration::from_secs(30);
const REVIEW_TIMEOUT: Duration = Duration::from_secs(10);

/// The subject of a verified client certificate, or the user of a reviewed token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(crate) struct User {
    pub name: String,
    pub uid: String,
    pub groups: Vec<String>,
    pub extra: BTreeMap<String, Vec<String>>,
}

fn is_subpath(subpath: &str, path: &str) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    subpath == path
        || subpath
            .strip_prefix(path)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `path` starts a command in a container or opens streams into one.
fn opens_session(path: &str) -> bool {
    ["/exec/", "/attach/", "/portForward/", "/run/"]
        .iter()
        .any(|session| is_subpath(path, session))
}

/// The verb a request is reviewed as. Opening a session into a container is a
/// `create` whatever the method: a WebSocket client can only send GET.
pub(crate) fn verb(method: &Method, path: &str) -> &'static str {
    if opens_session(path) {
        return "create";
    }
    match *method {
        Method::POST => "create",
        Method::GET => "get",
        Method::PUT => "update",
        Method::PATCH => "patch",
        Method::DELETE => "delete",
        _ => "",
    }
}

/// The subresources of `nodes` that grant access to `path`: any one of them suffices.
/// The specific ones come first; `proxy` grants everything they do.
pub(crate) fn subresources(path: &str) -> Vec<&'static str> {
    let mut subresources = Vec::with_capacity(2);
    if is_subpath(path, "/allocatedPods") || is_subpath(path, "/pods") {
        subresources.push("pods");
    } else if is_subpath(path, "/healthz") {
        subresources.push("healthz");
    } else if is_subpath(path, "/configz") {
        subresources.push("configz");
    } else if is_subpath(path, "/runningpods/") {
        subresources.push("pods");
    }
    subresources.push(if is_subpath(path, "/stats/") {
        "stats"
    } else if is_subpath(path, "/metrics") {
        "metrics"
    } else if is_subpath(path, "/logs/") {
        "log"
    } else if is_subpath(path, "/checkpoint/") {
        "checkpoint"
    } else if is_subpath(path, "/statusz") {
        "statusz"
    } else if is_subpath(path, "/flagz") {
        "configz"
    } else {
        "proxy"
    });
    subresources
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    Allowed,
    Denied,
    /// The API server could not be asked.
    Unknown,
}

#[derive(PartialEq, Eq, Hash)]
struct Key {
    user: User,
    verb: &'static str,
    subresource: &'static str,
}

pub(crate) struct Authorizer {
    client: Arc<dyn Client>,
    node_name: String,
    cache: Mutex<HashMap<Key, (bool, Instant)>>,
}

impl Authorizer {
    pub(crate) fn new(client: Arc<dyn Client>, node_name: &str) -> Self {
        Self {
            client,
            node_name: node_name.to_owned(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) async fn authorize(&self, user: &User, method: &Method, path: &str) -> Decision {
        let verb = verb(method, path);
        let mut decision = Decision::Denied;
        for subresource in subresources(path) {
            match self.review(user, verb, subresource).await {
                Decision::Allowed => return Decision::Allowed,
                Decision::Unknown => decision = Decision::Unknown,
                Decision::Denied => {}
            }
        }
        decision
    }

    async fn review(&self, user: &User, verb: &'static str, subresource: &'static str) -> Decision {
        let key = Key {
            user: user.clone(),
            verb,
            subresource,
        };
        let now = Instant::now();
        let cached = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .filter(|(_, expires)| *expires > now)
            .map(|(allowed, _)| *allowed);
        if let Some(allowed) = cached {
            return decision(allowed);
        }
        let review = json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SubjectAccessReview",
            "spec": {
                "user": user.name,
                "uid": user.uid,
                "groups": user.groups,
                "extra": user.extra,
                "resourceAttributes": {
                    "verb": verb,
                    "version": "v1",
                    "resource": "nodes",
                    "subresource": subresource,
                    "name": self.node_name,
                },
            },
        });
        let scope = ResourceScope::all(SUBJECT_ACCESS_REVIEWS);
        let options = WriteOptions::default();
        let request = self
            .client
            .create(&scope, Bytes::from(review.to_string()), &options);
        let allowed = match tokio::time::timeout(REVIEW_TIMEOUT, request).await {
            Ok(Ok(answer)) => match answer.decode::<serde_json::Value>() {
                Ok(answer) => answer["status"]["allowed"].as_bool().unwrap_or(false),
                Err(_) => return Decision::Unknown,
            },
            Ok(Err(status)) => {
                tracing::warn!(%status, "subject access review failed");
                return Decision::Unknown;
            }
            Err(_) => {
                tracing::warn!("subject access review timed out");
                return Decision::Unknown;
            }
        };
        let ttl = if allowed { ALLOWED_TTL } else { DENIED_TTL };
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= CACHE_ENTRIES {
            cache.retain(|_, (_, expires)| *expires > now);
            if cache.len() >= CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (allowed, now + ttl));
        decision(allowed)
    }
}

fn decision(allowed: bool) -> Decision {
    if allowed {
        Decision::Allowed
    } else {
        Decision::Denied
    }
}

#[cfg(test)]
mod verb_tests {
    use super::*;

    #[test]
    fn sessions_into_containers_are_created_whatever_the_method() {
        for path in [
            "/exec/ns/pod/c",
            "/exec/ns/pod/uid/c",
            "/attach/ns/pod/c",
            "/portForward/ns/pod",
            "/run/ns/pod/c",
        ] {
            for method in [Method::GET, Method::POST, Method::PUT] {
                assert_eq!(verb(&method, path), "create", "{method} {path}");
            }
        }
        assert_eq!(verb(&Method::GET, "/pods"), "get");
        assert_eq!(verb(&Method::GET, "/executive"), "get");
        assert_eq!(verb(&Method::POST, "/checkpoint/ns/pod/c"), "create");
        assert_eq!(verb(&Method::DELETE, "/logs/x"), "delete");
    }
}
