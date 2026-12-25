//! Forwards requests for remote group-versions to the extension API server behind an
//! APIService, asserting the authenticated identity through the front-proxy headers.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, PoisonError, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION, UPGRADE};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;

use super::apiservice::{ApiService, ServiceReference};
use crate::authn::RequestHeaderConfig;
use crate::authn::clear_credentials;
use crate::egress::{Client, ServerTrust, ServiceResolver, strip_hop_by_hop};
use crate::pki::Identity;
use crate::registry::node_identity::{Withdrawal, withdrawn};
use crate::serve::{Body, BoxError, empty, full};

/// APIServices the routing table holds; any beyond are not routed.
pub const MAX_API_SERVICES: usize = 4096;

/// The identity a proxied request is made for.
#[derive(Debug, Clone, Copy)]
pub struct Requester<'a> {
    pub name: &'a str,
    pub uid: &'a str,
    pub groups: &'a [String],
    pub extra: &'a BTreeMap<String, Vec<String>>,
}

impl<'a> From<&'a crate::authn::UserInfo> for Requester<'a> {
    fn from(user: &'a crate::authn::UserInfo) -> Self {
        Self {
            name: &user.name,
            uid: &user.uid,
            groups: &user.groups,
            extra: &user.extra,
        }
    }
}

/// The extension API server behind one APIService.
pub struct Backend {
    pub api_service: String,
    pub group: String,
    pub version: String,
    pub namespace: String,
    pub service: String,
    pub port: u16,
    pub available: bool,
    reference: ServiceReference,
    ca_bundle: Option<String>,
    insecure: bool,
    client: Result<Arc<Client>, String>,
}

impl Backend {
    /// The client for this backend's endpoints, or why none could be built.
    pub fn client(&self) -> Result<&Arc<Client>, &str> {
        self.client.as_ref().map_err(String::as_str)
    }

    fn same_transport(&self, service: &ApiService) -> bool {
        Some(&self.reference) == service.spec.service.as_ref()
            && self.ca_bundle == service.spec.ca_bundle
            && self.insecure == service.spec.insecure_skip_tls_verify
    }
}

/// Where requests for a group-version go.
#[derive(Clone)]
pub enum Route {
    /// This server serves it.
    Local,
    Remote(Arc<Backend>),
}

#[derive(Default)]
struct Table {
    by_group: HashMap<Box<str>, Vec<(Box<str>, Route)>>,
    backends: HashMap<String, Arc<Backend>>,
}

pub struct Proxy {
    resolver: Arc<dyn ServiceResolver>,
    identity: RwLock<Arc<Identity>>,
    table: RwLock<Arc<Table>>,
}

impl Proxy {
    /// `identity` is the front-proxy client certificate presented to extension API servers.
    pub fn new(resolver: Arc<dyn ServiceResolver>, identity: Identity) -> Self {
        Self {
            resolver,
            identity: RwLock::new(Arc::new(identity)),
            table: RwLock::default(),
        }
    }

    fn table(&self) -> Arc<Table> {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn resolver(&self) -> &Arc<dyn ServiceResolver> {
        &self.resolver
    }

    /// Where a group-version is served, if an APIService registers it. One map lookup
    /// and a scan of the group's versions; nothing is allocated.
    #[must_use]
    pub fn route(&self, group: &str, version: &str) -> Option<Route> {
        let table = self.table();
        let versions = table.by_group.get(group)?;
        versions
            .iter()
            .find(|(v, _)| &**v == version)
            .map(|(_, route)| route.clone())
    }

    /// The backend of a remote APIService, by the APIService's name.
    #[must_use]
    pub fn backend(&self, api_service: &str) -> Option<Arc<Backend>> {
        self.table().backends.get(api_service).cloned()
    }

    /// Replaces the front-proxy client certificate. Takes effect with the next
    /// [`Proxy::refresh`], which rebuilds every client.
    pub fn rotate(&self, identity: Identity) {
        *self
            .identity
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(identity);
        let mut table = self.table.write().unwrap_or_else(PoisonError::into_inner);
        let stale = Table {
            by_group: table.by_group.clone(),
            backends: HashMap::new(),
        };
        *table = Arc::new(stale);
    }

    /// Rebuilds the routing table from all APIServices. Clients, and with them their
    /// open connections, carry over for APIServices whose transport did not change.
    pub fn refresh<'a>(&self, services: impl Iterator<Item = &'a ApiService>) {
        let old = self.table();
        let identity = self
            .identity
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut table = Table::default();
        for service in services.take(MAX_API_SERVICES) {
            let name = &service.metadata.name;
            let route = match &service.spec.service {
                None => Route::Local,
                Some(reference) => {
                    let client = match old.backends.get(name) {
                        Some(old) if old.same_transport(service) => old.client.clone(),
                        _ => build_client(service, reference, &identity),
                    };
                    let backend = Arc::new(Backend {
                        api_service: name.clone(),
                        group: service.spec.group.clone(),
                        version: service.spec.version.clone(),
                        namespace: reference.namespace.clone(),
                        service: reference.name.clone(),
                        port: reference
                            .port
                            .and_then(|p| u16::try_from(p).ok())
                            .unwrap_or(443),
                        available: service.is_available(),
                        reference: reference.clone(),
                        ca_bundle: service.spec.ca_bundle.clone(),
                        insecure: service.spec.insecure_skip_tls_verify,
                        client,
                    });
                    table.backends.insert(name.clone(), backend.clone());
                    Route::Remote(backend)
                }
            };
            table
                .by_group
                .entry(service.spec.group.as_str().into())
                .or_default()
                .push((service.spec.version.as_str().into(), route));
        }
        *self.table.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(table);
    }

    /// Forwards an authenticated and authorized request to `backend` and returns its
    /// response; both bodies stream. An `Upgrade` request that the backend accepts
    /// turns into a byte pipe between the two connections, which keeps `guard` alive.
    pub async fn proxy<B, G>(
        &self,
        mut request: Request<B>,
        requester: Requester<'_>,
        backend: &Backend,
        guard: G,
    ) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + Sync + 'static,
        B::Error: Into<BoxError>,
        G: Send + 'static,
    {
        if !backend.available {
            return plain(StatusCode::SERVICE_UNAVAILABLE, "service unavailable");
        }
        let client = match backend.client() {
            Ok(client) => client.clone(),
            Err(message) => return plain(StatusCode::INTERNAL_SERVER_ERROR, message),
        };
        let to = match self
            .resolver
            .resolve(&backend.namespace, &backend.service, backend.port)
            .await
        {
            Ok(to) => to,
            Err(error) => {
                tracing::error!(
                    namespace = backend.namespace,
                    service = backend.service,
                    %error,
                    "error resolving the service of an APIService"
                );
                return plain(StatusCode::SERVICE_UNAVAILABLE, "service unavailable");
            }
        };
        if set_identity(request.headers_mut(), requester).is_err() {
            return plain(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the authenticated identity cannot be put into request headers",
            );
        }
        let upgrade = is_upgrade(request.headers());
        let inbound = upgrade.then(|| hyper::upgrade::on(&mut request));
        let withdrawal = request.extensions().get::<Withdrawal>().cloned();
        let request = request.map(|body| body.map_err(Into::into).boxed());
        let sent = if upgrade {
            client.send_upgrade(to, request).await
        } else {
            client.send(to, request).await
        };
        let mut response = match sent {
            Ok(response) => response,
            Err(error) => {
                return plain(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &format!("error trying to reach service: {error}"),
                );
            }
        };
        let status = response.status();
        // A client that follows it would send its credentials wherever the backend says.
        if redirects(status, response.headers()) {
            return plain(
                StatusCode::BAD_GATEWAY,
                "the backend attempted to redirect this request, which is not permitted",
            );
        }
        if upgrade && status != StatusCode::SWITCHING_PROTOCOLS && status.as_u16() < 400 {
            let message = format!("invalid upgrade response: status code {}", status.as_u16());
            return plain(StatusCode::SERVICE_UNAVAILABLE, &message);
        }
        if let Some(inbound) = inbound
            && status == StatusCode::SWITCHING_PROTOCOLS
        {
            let outbound = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                let _guard = guard;
                if let Ok((inbound, outbound)) = tokio::try_join!(inbound, outbound) {
                    let (mut inbound, mut outbound) =
                        (TokioIo::new(inbound), TokioIo::new(outbound));
                    // Either side closing ends the pipe; there is nobody to report to.
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                        () = withdrawn(withdrawal.as_ref()) => {}
                    }
                }
            });
            let (parts, _) = response.into_parts();
            return Response::from_parts(parts, empty());
        }
        strip_hop_by_hop(response.headers_mut());
        response.map(|body| body.map_err(Into::into).boxed())
    }
}

fn build_client(
    service: &ApiService,
    reference: &ServiceReference,
    identity: &Identity,
) -> Result<Arc<Client>, String> {
    let trust = if service.spec.insecure_skip_tls_verify {
        tracing::warn!(
            apiservice = service.metadata.name,
            "insecureSkipTLSVerify is set: the serving certificate of this APIService is not verified"
        );
        ServerTrust::Unverified
    } else {
        let pem = STANDARD
            .decode(service.spec.ca_bundle.as_deref().unwrap_or_default())
            .map_err(|_| "unable to load root certificates: caBundle is not base64".to_owned())?;
        ServerTrust::from_pem(&pem).map_err(|e| e.to_string())?
    };
    let server_name = format!("{}.{}.svc", reference.name, reference.namespace);
    Client::new(&trust, Some(identity), &server_name)
        .map(Arc::new)
        .map_err(|e| e.to_string())
}

fn plain(status: StatusCode, message: &str) -> Response<Body> {
    let mut response = Response::new(full(format!("{message}\n")));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn redirects(status: StatusCode, headers: &HeaderMap) -> bool {
    status.is_redirection() && headers.get(LOCATION).is_some_and(|to| !to.is_empty())
}

fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(UPGRADE)
        && headers
            .get_all(CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

#[derive(Debug)]
pub struct InvalidIdentity;

/// Replaces whatever credentials and asserted identity a request carries with
/// `requester`, in the headers extension API servers read it from.
pub fn set_identity(
    headers: &mut HeaderMap,
    requester: Requester<'_>,
) -> Result<(), InvalidIdentity> {
    clear_credentials(headers, &RequestHeaderConfig::new(Vec::new()));
    let value = |text: &str| HeaderValue::from_bytes(text.as_bytes()).map_err(|_| InvalidIdentity);
    headers.insert("x-remote-user", value(requester.name)?);
    if !requester.uid.is_empty() {
        headers.insert("x-remote-uid", value(requester.uid)?);
    }
    for group in requester.groups {
        headers.append("x-remote-group", value(group)?);
    }
    for (key, values) in requester.extra {
        let name = format!("x-remote-extra-{}", escape_extra_key(key));
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| InvalidIdentity)?;
        for extra in values {
            headers.append(name.clone(), value(extra)?);
        }
    }
    Ok(())
}

/// Percent-encodes every byte of an extra key that cannot be part of a header name,
/// and `%` itself.
fn escape_extra_key(key: &str) -> String {
    let mut escaped = String::with_capacity(key.len());
    for byte in key.bytes() {
        let legal = byte.is_ascii_alphanumeric() || b"!#$&'*+-.^_`|~".contains(&byte);
        if legal {
            escaped.push(char::from(byte));
        } else {
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_keys_are_percent_encoded_into_header_names() {
        assert_eq!(
            escape_extra_key("example.org/foo bar%"),
            "example.org%2Ffoo%20bar%25"
        );
        assert_eq!(escape_extra_key("scopes"), "scopes");
    }

    #[test]
    fn asserted_identity_replaces_inbound_identity_and_credentials() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("authorization", "Bearer secret"),
            ("x-remote-user", "mallory"),
            ("x-remote-uid", "0"),
            ("x-remote-group", "system:masters"),
            ("x-remote-extra-scopes", "all"),
            ("accept", "application/json"),
        ] {
            headers.append(name, value.parse().unwrap());
        }
        let groups = ["dev".to_owned(), "system:authenticated".to_owned()];
        let extra = BTreeMap::from([(
            "example.org/role".to_owned(),
            vec!["a".to_owned(), "b".to_owned()],
        )]);
        let requester = Requester {
            name: "alice",
            uid: "",
            groups: &groups,
            extra: &extra,
        };
        set_identity(&mut headers, requester).unwrap();
        let all = |name: &str| -> Vec<&str> {
            headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect()
        };
        assert_eq!(all("x-remote-user"), ["alice"]);
        assert_eq!(all("x-remote-group"), ["dev", "system:authenticated"]);
        assert_eq!(all("x-remote-extra-example.org%2frole"), ["a", "b"]);
        assert!(all("x-remote-uid").is_empty());
        assert!(all("x-remote-extra-scopes").is_empty());
        assert!(all("authorization").is_empty());
        assert_eq!(all("accept"), ["application/json"]);

        let newline = Requester {
            name: "a\nb",
            ..requester
        };
        assert!(set_identity(&mut headers, newline).is_err());
    }
}
