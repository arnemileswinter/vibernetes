//! Decides the `Available` condition of remote APIServices: the Service resolves to a
//! ready endpoint and the extension API server answers its discovery document.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http::header::{ACCEPT, HeaderValue, IF_NONE_MATCH};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::proxy::{Backend, Requester, set_identity};
use crate::authz::PRIVILEGED_GROUP;
use crate::egress::{EgressError, ResolveError, ServiceResolver};
use crate::serve::empty;

/// Probes sent at once; the first that succeeds makes the APIService available.
const ATTEMPTS: usize = 5;
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The identity the aggregator's own requests to extension API servers carry.
pub const AGGREGATOR_USER: &str = "system:kube-aggregator";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub status: &'static str,
    pub reason: &'static str,
    pub message: String,
}

impl Verdict {
    fn unavailable(reason: &'static str, message: String) -> Self {
        Self {
            status: "False",
            reason,
            message,
        }
    }

    #[must_use]
    pub fn is_available(&self) -> bool {
        self.status == "True"
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CallError {
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error("{0}")]
    Client(String),
    #[error("Get {0:?}: {1}")]
    Send(String, EgressError),
    #[error("Get {0:?}: context deadline exceeded")]
    Timeout(String),
}

/// A `GET` the aggregator makes for itself, as `system:kube-aggregator`, to an endpoint
/// of `backend`. Returns the URL asked and the response head; the body streams.
pub async fn get(
    resolver: &dyn ServiceResolver,
    backend: &Backend,
    path: &str,
    accept: &str,
    etag: Option<&str>,
) -> Result<(String, Response<Incoming>), CallError> {
    let client = backend
        .client()
        .map_err(|e| CallError::Client(e.to_owned()))?;
    let addr: SocketAddr = resolver
        .resolve(&backend.namespace, &backend.service, backend.port)
        .await?;
    let url = format!("https://{addr}{path}");
    let mut request = Request::new(empty());
    if let Ok(uri) = path.parse() {
        *request.uri_mut() = uri;
    }
    let headers = request.headers_mut();
    let groups = [PRIVILEGED_GROUP.to_owned()];
    let requester = Requester {
        name: AGGREGATOR_USER,
        uid: "",
        groups: &groups,
        extra: &std::collections::BTreeMap::new(),
    };
    // The names are constants; they always fit a header.
    let _ = set_identity(headers, requester);
    if let Ok(accept) = HeaderValue::from_str(accept) {
        headers.insert(ACCEPT, accept);
    }
    if let Some(etag) = etag.and_then(|e| HeaderValue::from_str(e).ok()) {
        headers.insert(IF_NONE_MATCH, etag);
    }
    match timeout(PROBE_TIMEOUT, client.send(addr, request)).await {
        Ok(Ok(response)) => Ok((url, response)),
        Ok(Err(error)) => Err(CallError::Send(url, error)),
        Err(_) => Err(CallError::Timeout(url)),
    }
}

async fn probe(
    resolver: &dyn ServiceResolver,
    backend: &Backend,
    path: &str,
) -> Result<(), String> {
    match get(resolver, backend, path, "application/json", None).await {
        Ok((_, response)) if response.status().is_success() => Ok(()),
        Ok((url, response)) => Err(format!(
            "failing or missing response from {url}: bad status from {url}: {}",
            response.status().as_u16()
        )),
        Err(CallError::Send(url, error)) => Err(format!(
            "failing or missing response from {url}: Get {url:?}: {error}"
        )),
        Err(CallError::Timeout(url)) => Err(format!(
            "failing or missing response from {url}: Get {url:?}: context deadline exceeded"
        )),
        Err(error) => Err(error.to_string()),
    }
}

/// The path of the discovery document of a group-version.
#[must_use]
pub fn discovery_path(group: &str, version: &str) -> String {
    if group.is_empty() {
        format!("/api/{version}")
    } else {
        format!("/apis/{group}/{version}")
    }
}

/// Checks a remote APIService.
pub async fn check(resolver: &Arc<dyn ServiceResolver>, backend: &Arc<Backend>) -> Verdict {
    let (name, namespace) = (&backend.service, &backend.namespace);
    match resolver.resolve(namespace, name, backend.port).await {
        // What is wrong with an external name is what the probes find.
        Ok(_) | Err(ResolveError::UnsupportedType(_) | ResolveError::ExternalName(_)) => {}
        Err(ResolveError::ServiceNotFound { .. }) => {
            return Verdict::unavailable(
                "ServiceNotFound",
                format!("service/{name} in {namespace:?} is not present"),
            );
        }
        Err(ResolveError::NoServicePort { port, .. }) => {
            return Verdict::unavailable(
                "ServicePortError",
                format!("service/{name} in {namespace:?} is not listening on port {port}"),
            );
        }
        Err(ResolveError::NoEndpointSlices { .. }) => {
            return Verdict::unavailable(
                "EndpointsNotFound",
                format!("cannot find endpointslices for service/{name} in {namespace:?}"),
            );
        }
        Err(ResolveError::NoReadyEndpoint { port_name, .. }) => {
            return Verdict::unavailable(
                "MissingEndpoints",
                format!(
                    "endpointslices for service/{name} in {namespace:?} have no addresses with \
                     port name {port_name:?}"
                ),
            );
        }
        Err(ResolveError::Lookup(error)) => {
            return Verdict {
                status: "Unknown",
                reason: "ServiceAccessError",
                message: format!(
                    "service/{name} in {namespace:?} cannot be checked due to: {error}"
                ),
            };
        }
    }
    let path = discovery_path(&backend.group, &backend.version);
    let mut probes = JoinSet::new();
    for _ in 0..ATTEMPTS {
        let (resolver, backend, path) = (resolver.clone(), backend.clone(), path.clone());
        probes.spawn(async move { probe(&*resolver, &backend, &path).await });
    }
    let mut last = String::new();
    while let Some(result) = probes.join_next().await {
        match result {
            Ok(Ok(())) => {
                return Verdict {
                    status: "True",
                    reason: "Passed",
                    message: "all checks passed".to_owned(),
                };
            }
            Ok(Err(message)) => last = message,
            Err(error) => last = error.to_string(),
        }
    }
    Verdict::unavailable("FailedDiscoveryCheck", last)
}

/// Whether a response is worth reading as a document: `Ok(true)` for `200`, `Ok(false)`
/// for `304`.
pub fn modified(url: &str, response: &Response<Incoming>) -> Result<bool, String> {
    match response.status() {
        StatusCode::OK => Ok(true),
        StatusCode::NOT_MODIFIED => Ok(false),
        status => Err(format!("bad status from {url}: {}", status.as_u16())),
    }
}
