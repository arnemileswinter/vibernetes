//! Calls to admission webhooks: where one is reached, the verified TLS connection to it
//! and the bounded set of connections kept open.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use v8s_api::value::Value;
use v8s_crypto::cert::TrustBundle;

use super::BoxFuture;

/// Calls in flight over all webhooks; further ones wait.
const MAX_CONCURRENT_CALLS: usize = 128;
/// Connections kept open between calls.
const MAX_IDLE_CONNECTIONS: usize = 32;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_PORT: u16 = 443;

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

/// One webhook's `clientConfig`, checked.
#[derive(Clone)]
pub(super) struct Endpoint {
    target: Target,
    server_name: ServerName<'static>,
    path: String,
    tls: Arc<rustls::ClientConfig>,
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
    pub(super) fn parse(client_config: &Value) -> Result<Self, String> {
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
        if roots.is_empty() {
            // Without a bundle there is nothing to verify the webhook against, and an
            // unverified webhook is never called.
            return Err("no caBundle to verify the webhook's certificate against".to_owned());
        }
        let trust =
            TrustBundle::new(roots).map_err(|e| format!("caBundle holds no usable CA: {e}"))?;
        let mut tls = v8s_crypto::tls::client_config(&trust, None).map_err(|e| e.to_string())?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("{host:?} is not a valid server name"))?;
        Ok(Self {
            target,
            server_name,
            path,
            tls: Arc::new(tls),
        })
    }

    /// The URL a call with this timeout posts to.
    pub(super) fn url(&self, timeout: Duration) -> String {
        format!("https://{}{}", self.target, self.path_with(timeout))
    }

    fn path_with(&self, timeout: Duration) -> String {
        let separator = if self.path.contains('?') { '&' } else { '?' };
        format!("{}{separator}timeout={}s", self.path, timeout.as_secs())
    }
}

type Sender = SendRequest<Full<Bytes>>;

struct Idle {
    target: Target,
    tls: Arc<rustls::ClientConfig>,
    sender: Sender,
}

pub(super) struct Client {
    dialer: Arc<dyn Dialer>,
    idle: Mutex<Vec<Idle>>,
    calls: Semaphore,
}

impl Client {
    pub(super) fn new(dialer: Arc<dyn Dialer>) -> Self {
        Self {
            dialer,
            idle: Mutex::new(Vec::new()),
            calls: Semaphore::new(MAX_CONCURRENT_CALLS),
        }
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
    ) -> Result<Bytes, String> {
        let _permit = self
            .calls
            .acquire()
            .await
            .map_err(|_| "the webhook client is shut down".to_owned())?;
        let host = match &endpoint.target {
            Target::Service { .. } => match &endpoint.server_name {
                ServerName::DnsName(name) => name.as_ref().to_owned(),
                _ => endpoint.target.to_string(),
            },
            Target::Host { .. } => endpoint.target.to_string(),
        };
        let request = |body: Bytes| {
            http::Request::post(endpoint.path_with(timeout))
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
                        .map_err(|e| e.to_string())?;
                    (fresh, response)
                }
            },
            None => {
                let mut fresh = self.connect(endpoint).await?;
                let response = fresh
                    .send_request(request(body)?)
                    .await
                    .map_err(|e| e.to_string())?;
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
            return Err(format!(
                "the server responded with status {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&body[..body.len().min(256)])
            ));
        }
        Ok(body)
    }

    /// Posts `body` and returns the response body.
    ///
    /// # Errors
    /// With the failure as upstream words it around a Go `Post` error.
    pub(super) async fn post(
        &self,
        endpoint: &Endpoint,
        body: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, String> {
        let failure =
            match tokio::time::timeout(timeout, self.exchange(endpoint, body, timeout)).await {
                Ok(Ok(body)) => return Ok(body),
                Ok(Err(failure)) => failure,
                Err(_) => "context deadline exceeded".to_owned(),
            };
        Err(format!("Post {:?}: {failure}", endpoint.url(timeout)))
    }
}
