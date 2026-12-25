//! Calls to admission webhooks: where one is reached, the verified TLS connection to it
//! and the bounded set of connections kept open.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::HeaderValue;
use http::header::InvalidHeaderValue;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_rustls::TlsConnector;
use v8s_api::status::Status;
use v8s_api::value::Value;
use v8s_crypto::cert::TrustBundle;
use v8s_crypto::tls::{ClientCertificate, TlsError, client_config, renewable_client_config};

use super::BoxFuture;

/// Calls of one webhook in flight; further ones wait, and no other webhook does.
const MAX_CALLS_OF_ONE: usize = if cfg!(test) { 2 } else { 128 };
/// Calls in flight over all webhooks, which bounds what they hold in memory.
const MAX_CALLS: usize = if cfg!(test) { 4 } else { 512 };
/// How long a call waits for others to end before the request it is for is put off.
const MAX_WAIT: Duration = Duration::from_secs(10);
/// Connections kept open between calls.
const MAX_IDLE_CONNECTIONS: usize = 32;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_PORT: u16 = 443;
const RETRY_AFTER_SECONDS: i32 = 1;

/// A byte stream to a webhook, before TLS.
pub trait Connection: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Connection for T {}

/// Where a webhook listens.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    /// The Service `name` in `namespace`, on the port the Service exposes.
    Service {
        namespace: String,
        name: String,
        port: u16,
    },
    /// A host outside the cluster, from `clientConfig.url`.
    Host { host: String, port: u16 },
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Service {
                namespace,
                name,
                port,
            } => write!(f, "{name}.{namespace}.svc:{port}"),
            Self::Host { host, port } if host.contains(':') => write!(f, "[{host}]:{port}"),
            Self::Host { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

/// Resolves a webhook's address and connects to it. The server supplies it because
/// only the server knows how it reaches Service addresses and what egress it may use.
/// The connection carries TLS that is verified here; the dialer need not be trusted
/// with more than reachability.
pub trait Dialer: Send + Sync {
    fn dial<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, io::Result<Box<dyn Connection>>>;
}

/// What the server shows a webhook to say who it is. Both parts can be replaced while
/// they are in use.
#[derive(Default)]
pub struct Identity {
    certificate: Option<Arc<ClientCertificate>>,
    authorization: RwLock<Option<HeaderValue>>,
}

impl Identity {
    #[must_use]
    pub fn new(certificate: Option<Arc<ClientCertificate>>) -> Self {
        Self {
            certificate,
            authorization: RwLock::default(),
        }
    }

    /// Sends `token` with every call from now on.
    ///
    /// # Errors
    /// When the token cannot be sent in a header.
    pub fn set_token(&self, token: &str) -> Result<(), InvalidHeaderValue> {
        let mut value = HeaderValue::try_from(format!("Bearer {token}"))?;
        value.set_sensitive(true);
        *self
            .authorization
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(value);
        Ok(())
    }

    fn authorization(&self) -> Option<HeaderValue> {
        self.authorization
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The server a kubeconfig file names.
pub struct Backend {
    pub host: String,
    pub port: u16,
    /// Empty for the root.
    pub path: String,
    pub server_name: ServerName<'static>,
    pub trust: TrustBundle,
    pub identity: Arc<Identity>,
}

/// The users of a kubeconfig file, named after the servers they are for: `<host>:<port>`,
/// the host alone for port 443, either with `*` for its first labels, or `*`.
#[derive(Default)]
pub struct WebhookUsers {
    pub by_server: BTreeMap<String, Arc<Identity>>,
    /// The name of the user for every other server.
    pub current: Option<String>,
}

impl WebhookUsers {
    fn of(&self, target: &Target) -> Option<Arc<Identity>> {
        let server = target.to_string();
        let find = |name: &str, suffix: &str| {
            self.by_server.get(name).or_else(|| {
                name.match_indices('.')
                    .find_map(|(dot, _)| self.by_server.get(&format!("*{}{suffix}", &name[dot..])))
            })
        };
        find(&server, "")
            .or_else(|| {
                let host = server.strip_suffix(":443")?;
                match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
                    Some(address) => find(address, "]"),
                    None => find(host, ""),
                }
            })
            .or_else(|| self.by_server.get("*"))
            .or_else(|| self.by_server.get(self.current.as_ref()?))
            .cloned()
    }
}

/// Reads the kubeconfig files that say how webhooks are reached.
pub trait Kubeconfigs: Send + Sync {
    /// The server of the file's current context.
    ///
    /// # Errors
    /// With what is wrong with the file.
    fn backend(&self, path: &Path) -> Result<Backend, String>;

    /// Every user of the file.
    ///
    /// # Errors
    /// With what is wrong with the file.
    fn users(&self, path: &Path) -> Result<WebhookUsers, String>;
}

fn tls_config(
    trust: &TrustBundle,
    identity: Option<&Identity>,
) -> Result<Arc<rustls::ClientConfig>, TlsError> {
    let certificate = identity.and_then(|identity| identity.certificate.clone());
    let mut tls = match certificate {
        Some(certificate) => renewable_client_config(trust, certificate)?,
        None => client_config(trust, None)?,
    };
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(tls))
}

/// One webhook's `clientConfig`, checked.
#[derive(Clone)]
pub(super) struct Endpoint {
    target: Target,
    server_name: ServerName<'static>,
    path: String,
    tls: Arc<rustls::ClientConfig>,
    identity: Option<Arc<Identity>>,
    /// Whether the webhook is told how long the server waits.
    tells_timeout: bool,
    calls: Arc<Semaphore>,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}{}", self.target, self.path)
    }
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value.get(field).and_then(Value::as_str).unwrap_or("")
}

impl Endpoint {
    /// # Errors
    /// With what is wrong with the `clientConfig`; a webhook with such a configuration
    /// cannot be called and fails according to its failure policy.
    pub(super) fn parse(client_config: &Value, users: &WebhookUsers) -> Result<Self, String> {
        let (target, host, path) = match client_config.get("service") {
            Some(service) if service.is_object() => {
                let (namespace, name) = (text(service, "namespace"), text(service, "name"));
                let port = match service.get("port").and_then(Value::as_u64) {
                    None => DEFAULT_PORT,
                    Some(port) => {
                        u16::try_from(port).map_err(|_| format!("invalid port {port}"))?
                    }
                };
                let path = match text(service, "path") {
                    "" => "/".to_owned(),
                    path => path.to_owned(),
                };
                (
                    Target::Service {
                        namespace: namespace.to_owned(),
                        name: name.to_owned(),
                        port,
                    },
                    format!("{name}.{namespace}.svc"),
                    path,
                )
            }
            _ => {
                let url = text(client_config, "url");
                let uri: http::Uri = url
                    .parse()
                    .map_err(|e| format!("invalid url {url:?}: {e}"))?;
                if uri.scheme_str() != Some("https") {
                    return Err(format!("url {url:?} must use the https scheme"));
                }
                let host = uri
                    .host()
                    .ok_or_else(|| format!("url {url:?} has no host"))?
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_owned();
                let path = uri
                    .path_and_query()
                    .map_or("/", http::uri::PathAndQuery::as_str)
                    .to_owned();
                (
                    Target::Host {
                        host: host.clone(),
                        port: uri.port_u16().unwrap_or(DEFAULT_PORT),
                    },
                    host,
                    path,
                )
            }
        };
        let bundle = STANDARD
            .decode(text(client_config, "caBundle"))
            .map_err(|e| format!("caBundle is not base64: {e}"))?;
        let roots = CertificateDer::pem_slice_iter(&bundle)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("caBundle is not PEM: {e:?}"))?;
        // Without a bundle the webhook is verified against the authorities the system
        // trusts; where there are none it is not called.
        let trust = if roots.is_empty() {
            TrustBundle::system().map_err(|e| format!("no caBundle: {e}"))?
        } else {
            TrustBundle::new(roots).map_err(|e| format!("caBundle holds no usable CA: {e}"))?
        };
        let identity = users.of(&target);
        let tls = tls_config(&trust, identity.as_deref()).map_err(|e| e.to_string())?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("{host:?} is not a valid server name"))?;
        Ok(Self {
            target,
            server_name,
            path,
            tls,
            identity,
            tells_timeout: true,
            calls: Arc::new(Semaphore::new(MAX_CALLS_OF_ONE)),
        })
    }

    /// # Errors
    /// When no connection to such a server can be made.
    pub(super) fn of(backend: Backend) -> Result<Self, String> {
        let identity = Some(backend.identity);
        let tls = tls_config(&backend.trust, identity.as_deref()).map_err(|e| e.to_string())?;
        Ok(Self {
            target: Target::Host {
                host: backend.host,
                port: backend.port,
            },
            server_name: backend.server_name,
            path: match backend.path.as_str() {
                "" => "/".to_owned(),
                _ => backend.path,
            },
            tls,
            identity,
            tells_timeout: false,
            calls: Arc::new(Semaphore::new(MAX_CALLS_OF_ONE)),
        })
    }

    /// The URL a call with this timeout posts to.
    pub(super) fn url(&self, timeout: Duration) -> String {
        format!("https://{}{}", self.target, self.path_with(timeout))
    }

    fn path_with(&self, timeout: Duration) -> String {
        if !self.tells_timeout {
            return self.path.clone();
        }
        let separator = if self.path.contains('?') { '&' } else { '?' };
        format!("{}{separator}timeout={}s", self.path, timeout.as_secs())
    }
}

type Sender = SendRequest<Full<Bytes>>;

/// Why a call brought no answer.
#[derive(Debug)]
pub(super) struct CallError {
    reason: String,
    /// The same call may succeed a moment later.
    pub(super) is_transient: bool,
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl From<String> for CallError {
    fn from(reason: String) -> Self {
        Self {
            reason,
            is_transient: false,
        }
    }
}

/// The connection ended before the answer.
fn lost(error: &hyper::Error) -> CallError {
    CallError {
        reason: error.to_string(),
        is_transient: true,
    }
}

/// Too many calls are in flight to make one more. This says nothing about the webhook,
/// which was not called: no failure policy decides about it.
#[derive(Debug)]
pub(super) struct Busy;

impl Busy {
    /// The answer to the request the call was for: it may be repeated.
    pub(super) fn status(&self, webhook: &str) -> Status {
        Status::too_many_requests(
            format!(
                "too many calls of admission webhooks are in flight to ask {webhook:?}, please \
                 try again later"
            ),
            RETRY_AFTER_SECONDS,
        )
    }
}

/// The right to call a webhook once.
pub(super) struct Turn<'a> {
    endpoint: &'a Endpoint,
    _of_webhook: SemaphorePermit<'a>,
    _of_all: SemaphorePermit<'a>,
}

struct Idle {
    target: Target,
    tls: Arc<rustls::ClientConfig>,
    sender: Sender,
}

pub(super) struct Client {
    dialer: Arc<dyn Dialer>,
    idle: Mutex<Vec<Idle>>,
    calls: Semaphore,
    wait: Duration,
}

impl Client {
    pub(super) fn new(dialer: Arc<dyn Dialer>) -> Self {
        Self {
            dialer,
            idle: Mutex::new(Vec::new()),
            calls: Semaphore::new(MAX_CALLS),
            wait: MAX_WAIT,
        }
    }

    /// A client that puts a request off at once when too many calls are in flight.
    #[cfg(test)]
    pub(super) fn impatient(dialer: Arc<dyn Dialer>) -> Self {
        Self {
            wait: Duration::ZERO,
            ..Self::new(dialer)
        }
    }

    /// Waits until the webhook at `endpoint` may be called.
    ///
    /// # Errors
    /// When too many other calls stay in flight.
    pub(super) async fn turn<'a>(&'a self, endpoint: &'a Endpoint) -> Result<Turn<'a>, Busy> {
        let turn = async {
            Some(Turn {
                endpoint,
                _of_webhook: endpoint.calls.acquire().await.ok()?,
                _of_all: self.calls.acquire().await.ok()?,
            })
        };
        let turn = tokio::time::timeout(self.wait, turn).await;
        turn.ok().flatten().ok_or(Busy)
    }

    fn take(&self, endpoint: &Endpoint) -> Option<Sender> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.retain(|connection| !connection.sender.is_closed());
        let position = idle.iter().position(|connection| {
            connection.target == endpoint.target && Arc::ptr_eq(&connection.tls, &endpoint.tls)
        })?;
        Some(idle.swap_remove(position).sender)
    }

    fn keep(&self, endpoint: &Endpoint, sender: Sender) {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() >= MAX_IDLE_CONNECTIONS {
            idle.remove(0);
        }
        idle.push(Idle {
            target: endpoint.target.clone(),
            tls: Arc::clone(&endpoint.tls),
            sender,
        });
    }

    async fn connect(&self, endpoint: &Endpoint) -> Result<Sender, String> {
        let stream = self
            .dialer
            .dial(&endpoint.target)
            .await
            .map_err(|e| format!("dial {}: {e}", endpoint.target))?;
        let stream = TlsConnector::from(Arc::clone(&endpoint.tls))
            .connect(endpoint.server_name.clone(), stream)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        let (sender, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            // Ends when the webhook or the pool drops the connection; a failure shows
            // up at the call that was using it.
            let _ = connection.await;
        });
        Ok(sender)
    }

    async fn exchange(
        &self,
        endpoint: &Endpoint,
        body: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, CallError> {
        let host = match &endpoint.target {
            Target::Service { .. } => match &endpoint.server_name {
                ServerName::DnsName(name) => name.as_ref().to_owned(),
                _ => endpoint.target.to_string(),
            },
            Target::Host { .. } => endpoint.target.to_string(),
        };
        let authorization = endpoint.identity.as_ref().and_then(|i| i.authorization());
        let request = |body: Bytes| {
            let mut request = http::Request::post(endpoint.path_with(timeout));
            if let Some(authorization) = &authorization {
                request = request.header(http::header::AUTHORIZATION, authorization);
            }
            request
                .header(http::header::HOST, &host)
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(http::header::ACCEPT, "application/json")
                .header(http::header::USER_AGENT, "vibernetes-apiserver/admission")
                .body(Full::new(body))
                .map_err(|e| e.to_string())
        };
        // A kept connection may have been closed by the webhook meanwhile; such a call
        // is repeated once on a fresh one.
        let (mut sender, response) = match self.take(endpoint) {
            Some(mut kept) => match kept.send_request(request(body.clone())?).await {
                Ok(response) => (kept, response),
                Err(_) => {
                    let mut fresh = self.connect(endpoint).await?;
                    let response = fresh
                        .send_request(request(body)?)
                        .await
                        .map_err(|e| lost(&e))?;
                    (fresh, response)
                }
            },
            None => {
                let mut fresh = self.connect(endpoint).await?;
                let response = fresh
                    .send_request(request(body)?)
                    .await
                    .map_err(|e| lost(&e))?;
                (fresh, response)
            }
        };
        let status = response.status();
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| format!("reading the response: {e}"))?
            .to_bytes();
        if sender.ready().await.is_ok() {
            self.keep(endpoint, sender);
        }
        if !status.is_success() {
            return Err(CallError {
                reason: format!(
                    "the server responded with status {}: {}",
                    status.as_u16(),
                    String::from_utf8_lossy(&body[..body.len().min(256)])
                ),
                is_transient: matches!(status.as_u16(), 429 | 500 | 504),
            });
        }
        Ok(body)
    }

    /// Posts `body` and returns the response body, both within `timeout` of now.
    ///
    /// # Errors
    /// With the failure as upstream words it around a Go `Post` error.
    pub(super) async fn post(
        &self,
        turn: Turn<'_>,
        body: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, CallError> {
        let Turn {
            endpoint,
            _of_webhook,
            _of_all,
        } = turn;
        let failure =
            match tokio::time::timeout(timeout, self.exchange(endpoint, body, timeout)).await {
                Ok(Ok(body)) => return Ok(body),
                Ok(Err(failure)) => failure,
                Err(_) => CallError::from("context deadline exceeded".to_owned()),
            };
        Err(CallError {
            reason: format!("Post {:?}: {failure}", endpoint.url(timeout)),
            is_transient: failure.is_transient,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The authorization of the user that `users` name for a server, by the user's name.
    fn found(users: &[&str], current: Option<&str>, host: &str, port: u16) -> Option<String> {
        let by_server = users.iter().map(|name| {
            let identity = Identity::default();
            identity.set_token(name).unwrap();
            ((*name).to_owned(), Arc::new(identity))
        });
        let users = WebhookUsers {
            by_server: by_server.collect(),
            current: current.map(str::to_owned),
        };
        let target = Target::Host {
            host: host.to_owned(),
            port,
        };
        let authorization = users.of(&target)?.authorization()?;
        let token = authorization.to_str().unwrap().strip_prefix("Bearer ");
        token.map(str::to_owned)
    }

    #[test]
    fn a_user_is_found_by_the_server_it_is_for() {
        const THREE: &str = "one.two.three.com";
        const MAPPED: &str = "::ffff:1.2.3.4";
        for (users, host, port, expected) in [
            (
                &["foo.com", "*.com", "bar.com"][..],
                "foo.com",
                443,
                "foo.com",
            ),
            (&["*.com", "bar.com"], "foo.com", 443, "*.com"),
            (&["*", "bar.com"], "foo.com", 443, "*"),
            (
                &["*.two.three.com", "*.three.com", "*.com"],
                THREE,
                443,
                "*.two.three.com",
            ),
            (
                &["one.two.three.com:443", "*.two.three.com", "*"],
                THREE,
                443,
                "one.two.three.com:443",
            ),
            (
                &["*.two.three.com:443", "*.two.three.com", "*"],
                THREE,
                443,
                "*.two.three.com:443",
            ),
            (
                &["one.two.three.com:8443", "*.two.three.com", "*"],
                THREE,
                8443,
                "one.two.three.com:8443",
            ),
            (
                &["*.two.three.com:8443", "one.two.three.com", "*.com", "*"],
                THREE,
                8443,
                "*.two.three.com:8443",
            ),
            (
                &["one.two.three.com", "*.two.three.com", "*.com", "*"],
                THREE,
                8443,
                "*",
            ),
            (
                &["1.2.3.4", "*.2.3.4:8443", "*.2.3.4", "*"],
                "1.2.3.4",
                8443,
                "*.2.3.4:8443",
            ),
            (&["*.2.3.4", "*.3.4", "*.4", "*"], "1.2.3.4", 443, "*.2.3.4"),
            (
                &["::ffff:1.2.3.4", "*.2.3.4:8443", "*.2.3.4", "*"],
                MAPPED,
                8443,
                "*",
            ),
            (&["*.2.3.4", "*.3.4", "*"], MAPPED, 443, "*"),
            (
                &["::ffff:1.2.3.4", "*.2.3.4]:8443", "*.2.3.4:8443", "*"],
                MAPPED,
                8443,
                "*.2.3.4]:8443",
            ),
            (&["*.2.3.4", "*.2.3.4]", "*"], MAPPED, 443, "*.2.3.4]"),
        ] {
            let user = found(users, None, host, port);
            assert_eq!(user.as_deref(), Some(expected), "{host}:{port} {users:?}");
        }
        assert_eq!(found(&[], None, "foo.com", 443), None);
        assert_eq!(found(&["bar.com"], None, "foo.com", 443), None);
        let current = found(&["bar.com"], Some("bar.com"), "foo.com", 443);
        assert_eq!(current.as_deref(), Some("bar.com"));
    }

    #[test]
    fn a_service_is_named_by_its_cluster_name() {
        let users = WebhookUsers {
            by_server: BTreeMap::from([("*.default.svc".to_owned(), Arc::default())]),
            current: None,
        };
        let service = |namespace: &str| Target::Service {
            namespace: namespace.to_owned(),
            name: "hook".to_owned(),
            port: 443,
        };
        assert!(users.of(&service("default")).is_some());
        assert!(users.of(&service("other")).is_none());
    }
}
