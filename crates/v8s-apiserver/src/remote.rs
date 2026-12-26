//! HTTPS servers the configuration of the API server names, called by the server itself:
//! webhooks that authenticate and authorize, and token issuers.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER, USER_AGENT};
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Limited};
use rustls::ClientConfig;
use thiserror::Error;
use tokio::sync::Semaphore;
use v8s_crypto::secret::{self, SecretFileError};

use crate::egress::{Client, EgressError, Outside, ResolveError, lookup_host};
use crate::serve::{empty, full};

const MAX_RESPONSE_BYTES: usize = 3 * 1024 * 1024;
const DEFAULT_PORT: u16 = 443;
/// Calls of one URL in flight; further ones wait, but only for so long.
const MAX_CONCURRENT_CALLS: usize = 128;
const MAX_WAIT: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 10_000 });

/// Calls of a webhook before its failure counts, and the pauses between them.
const ATTEMPTS: u32 = 5;
const FIRST_PAUSE: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 500 });

/// When a call that failed is made again.
pub(crate) struct Again {
    pub first_pause: Duration,
    pub after: fn(&CallError) -> bool,
}

/// The bearer token of a caller.
pub(crate) enum Bearer {
    Token(HeaderValue),
    /// Read at every call, because whoever writes the file renews the token.
    File(PathBuf),
}

/// Why a text is no bearer token. The text is not repeated.
#[derive(Debug, Error)]
#[error("does not hold a bearer token")]
pub(crate) struct NotAToken;

/// The `Authorization` header for a token.
pub(crate) fn bearer(token: &str) -> Result<HeaderValue, NotAToken> {
    let token = token.trim();
    if token.is_empty() {
        return Err(NotAToken);
    }
    let mut value = HeaderValue::try_from(format!("Bearer {token}")).map_err(|_| NotAToken)?;
    value.set_sensitive(true);
    Ok(value)
}

#[derive(Debug, Error)]
pub(crate) enum CallError {
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error("reading the response: {0}")]
    Body(String),
    #[error("context deadline exceeded")]
    Timeout,
    #[error("the server responded with status {status}")]
    Status { status: StatusCode, delay: bool },
    #[error("{}: {reason}", .path.display())]
    Token { path: PathBuf, reason: String },
    #[error(transparent)]
    Secret(#[from] SecretFileError),
    #[error("the request cannot be built")]
    Request,
    /// Says nothing about the server: it was not called.
    #[error("too many calls are in flight")]
    Busy,
}

impl CallError {
    /// Whether the same call may well succeed in a moment.
    fn is_transient(&self) -> bool {
        match self {
            Self::Egress(EgressError::Http(_)) | Self::Body(_) => true,
            Self::Status { status, delay } => {
                *delay
                    || matches!(
                        *status,
                        StatusCode::INTERNAL_SERVER_ERROR
                            | StatusCode::GATEWAY_TIMEOUT
                            | StatusCode::TOO_MANY_REQUESTS
                    )
            }
            _ => false,
        }
    }
}

/// One URL of such a server.
pub(crate) struct Remote {
    client: Client,
    host: String,
    port: u16,
    path: String,
    bearer: Option<Bearer>,
    /// What the host has to be, if somebody else than the configuration named it.
    outside: Option<Arc<Outside>>,
    calls: Semaphore,
}

impl Remote {
    /// # Errors
    /// When the URL is not an `https` one, or carries a user.
    pub fn new(url: &str, tls: ClientConfig, server_name: Option<&str>) -> Result<Self, String> {
        let uri: Uri = url.parse().map_err(|e| format!("invalid URL: {e}"))?;
        if uri.scheme_str() != Some("https") {
            return Err("the URL must use the https scheme".to_owned());
        }
        let authority = uri
            .authority()
            .filter(|authority| !authority.as_str().contains('@'))
            .ok_or_else(|| "the URL must name a host and no user".to_owned())?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let client = Client::with_config(tls, server_name.unwrap_or(&host))
            .map_err(|e| e.to_string())?
            .with_authority(authority.as_str().to_owned());
        Ok(Self {
            client,
            port: authority.port_u16().unwrap_or(DEFAULT_PORT),
            host,
            path: uri
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str)
                .to_owned(),
            bearer: None,
            outside: None,
            calls: Semaphore::new(MAX_CONCURRENT_CALLS),
        })
    }

    #[must_use]
    pub fn with_bearer(mut self, bearer: Option<Bearer>) -> Self {
        self.bearer = bearer;
        self
    }

    #[must_use]
    pub fn confined_to(mut self, outside: Option<Arc<Outside>>) -> Self {
        self.outside = outside;
        self
    }

    fn authorization(&self) -> Result<Option<HeaderValue>, CallError> {
        match &self.bearer {
            None => Ok(None),
            Some(Bearer::Token(value)) => Ok(Some(value.clone())),
            Some(Bearer::File(path)) => {
                let failed = |reason: String| CallError::Token {
                    path: path.clone(),
                    reason,
                };
                let token = String::from_utf8(secret::read_file(path)?)
                    .map_err(|_| failed(NotAToken.to_string()))?;
                bearer(&token).map(Some).map_err(|e| failed(e.to_string()))
            }
        }
    }

    async fn exchange(&self, body: Option<Bytes>) -> Result<Bytes, CallError> {
        let method = if body.is_some() {
            Method::POST
        } else {
            Method::GET
        };
        let mut request = Request::builder()
            .method(method)
            .uri(self.path.as_str())
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, "vibernetes-apiserver");
        if body.is_some() {
            request = request.header(CONTENT_TYPE, "application/json");
        }
        if let Some(value) = self.authorization()? {
            request = request.header(AUTHORIZATION, value);
        }
        let request = request
            .body(body.map_or_else(empty, full))
            .map_err(|_| CallError::Request)?;
        let address = match &self.outside {
            Some(outside) => outside.lookup(&self.host, self.port).await?,
            None => lookup_host(&self.host, self.port).await?,
        };
        let response = self.client.send(address, request).await?;
        let status = response.status();
        if !status.is_success() {
            return Err(CallError::Status {
                status,
                delay: response.headers().contains_key(RETRY_AFTER),
            });
        }
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| CallError::Body(e.to_string()))?;
        Ok(body.to_bytes())
    }

    async fn call(&self, body: Option<Bytes>, timeout: Duration) -> Result<Bytes, CallError> {
        let Ok(Ok(_permit)) = tokio::time::timeout(MAX_WAIT, self.calls.acquire()).await else {
            return Err(CallError::Busy);
        };
        let exchanged = tokio::time::timeout(timeout, self.exchange(body)).await;
        exchanged.unwrap_or_else(|_| {
            // Nothing says that the connection is still alive.
            self.client.disconnect();
            Err(CallError::Timeout)
        })
    }

    /// The document at the URL. Redirects are not followed.
    pub async fn get(&self, timeout: Duration) -> Result<Bytes, CallError> {
        self.call(None, timeout).await
    }

    /// The answer to a review. A failure that may pass is tried again with growing
    /// pauses; `timeout` is for each attempt, once it is made.
    pub async fn post(&self, body: Bytes, timeout: Duration) -> Result<Bytes, CallError> {
        let again = Again {
            first_pause: FIRST_PAUSE,
            after: CallError::is_transient,
        };
        self.post_again(body, timeout, again).await
    }

    /// As [`Self::post`], with other pauses and for other failures.
    pub async fn post_again(
        &self,
        body: Bytes,
        timeout: Duration,
        again: Again,
    ) -> Result<Bytes, CallError> {
        let mut pause = again.first_pause;
        for _ in 1..ATTEMPTS {
            match self.call(Some(body.clone()), timeout).await {
                Err(error) if (again.after)(&error) => {
                    tracing::debug!(host = self.host, %error, "calling a webhook again");
                }
                result => return result,
            }
            tokio::time::sleep(pause).await;
            pause = pause * 3 / 2;
        }
        self.post_once(body, timeout).await
    }

    pub async fn post_once(&self, body: Bytes, timeout: Duration) -> Result<Bytes, CallError> {
        self.call(Some(body), timeout).await
    }
}

#[cfg(test)]
mod tests {
    use v8s_crypto::cert::TrustBundle;

    use super::*;

    fn remote(url: &str) -> Result<Remote, String> {
        let trust = TrustBundle::new([]).unwrap();
        let tls = v8s_crypto::tls::client_config(&trust, None).unwrap();
        Remote::new(url, tls, None)
    }

    #[test]
    fn urls() {
        let plain = remote("https://hook.example/authorize?a=b").unwrap();
        assert_eq!((plain.host.as_str(), plain.port), ("hook.example", 443));
        assert_eq!(plain.path, "/authorize?a=b");
        let address = remote("https://[::1]:8443").unwrap();
        assert_eq!((address.host.as_str(), address.port), ("::1", 8443));
        for url in [
            "http://hook.example",
            "hook.example",
            "https://a:b@host/",
            "",
        ] {
            assert!(remote(url).is_err(), "{url}");
        }
    }

    #[tokio::test]
    async fn only_failures_that_may_pass_are_tried_again() {
        for (status, attempts) in [(200, 1), (500, 5), (429, 5), (403, 1), (302, 1)] {
            let server = testing::Server::start(move |_| (status, serde_json::json!({}))).await;
            let result = server
                .remote("/")
                .post(Bytes::from_static(b"{}"), Duration::from_secs(30))
                .await;
            assert_eq!(result.is_ok(), status == 200, "{status}");
            assert_eq!(server.received().len(), attempts, "{status}");
        }
    }

    #[tokio::test]
    async fn waiting_for_other_calls_is_no_failure_of_the_server() {
        let server = testing::Server::start(|_| (200, serde_json::json!({}))).await;
        let body = Bytes::from_static(b"{}");
        let result = server.busy("/").post(body, Duration::from_millis(1)).await;
        assert!(matches!(result, Err(CallError::Busy)));
        assert!(server.received().is_empty());

        // The time a call has does not run while it waits.
        let remote = server.remote("/");
        let others = remote.calls.acquire_many(128).await.unwrap();
        let body = Bytes::from_static(b"{}");
        let waiting = remote.call(Some(body), Duration::from_millis(1));
        let free = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(others);
        };
        let (result, ()) = tokio::join!(waiting, free);
        assert!(!matches!(result, Err(CallError::Busy)));
    }

    #[test]
    fn bearer_tokens() {
        let value = bearer(" abc\n").unwrap();
        assert_eq!(value.to_str().unwrap(), "Bearer abc");
        assert!(value.is_sensitive());
        assert!(bearer(" ").is_err());
        assert!(bearer("a\nb").is_err());
    }
}

/// An HTTPS server on the loopback interface for the tests of what calls one.
#[cfg(test)]
pub(crate) mod testing {
    use std::convert::Infallible;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use bytes::Bytes;
    use http::header::AUTHORIZATION;
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use v8s_crypto::alg::KeyType;
    use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity};
    use v8s_crypto::key::PrivateKey;
    use v8s_crypto::tls::{ServerCertificate, client_config, server_config};

    use super::Remote;
    use crate::pki::pem_encode;

    /// What the server received.
    #[derive(Debug, Clone)]
    pub(crate) struct Received {
        pub path: String,
        pub authorization: Option<String>,
        pub body: Value,
    }

    pub(crate) struct Server {
        /// `https://127.0.0.1:<port>`.
        pub url: String,
        pub authority_pem: String,
        trust: TrustBundle,
        received: Arc<Mutex<Vec<Received>>>,
    }

    impl Server {
        /// `answer` gives the status and the document for a request; a string is sent
        /// as it is.
        pub async fn start(
            answer: impl Fn(&Received) -> (u16, Value) + Send + Sync + 'static,
        ) -> Self {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let now = i64::try_from(now.as_secs()).unwrap();
            let validity = Validity {
                not_before: now - 60,
                not_after: now + 3600,
            };
            let (authority, _) =
                CertificateAuthority::generate(KeyType::DEFAULT, "remote-ca", validity).unwrap();
            let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
            let leaf = LeafSpec {
                common_name: "remote",
                organization: None,
                usage: Usage::Server,
                dns_names: &[],
                ip_addresses: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            };
            let leaf = authority.issue(&leaf, key.public_key(), validity).unwrap();
            let trust = TrustBundle::new([authority.certificate().clone()]).unwrap();
            let certificate = ServerCertificate::new(vec![leaf], &key).unwrap();
            let config = server_config(&trust, certificate).unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("https://{}", listener.local_addr().unwrap());
            let received = Arc::new(Mutex::new(Vec::new()));
            let (log, answer) = (Arc::clone(&received), Arc::new(answer));
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (acceptor, log, answer) =
                        (acceptor.clone(), Arc::clone(&log), Arc::clone(&answer));
                    tokio::spawn(async move {
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let service =
                            service_fn(move |request: http::Request<hyper::body::Incoming>| {
                                let (log, answer) = (Arc::clone(&log), Arc::clone(&answer));
                                async move {
                                    let (parts, body) = request.into_parts();
                                    let body = body.collect().await.unwrap().to_bytes();
                                    let received = Received {
                                        path: parts.uri.path().to_owned(),
                                        authorization: parts
                                            .headers
                                            .get(AUTHORIZATION)
                                            .map(|value| value.to_str().unwrap().to_owned()),
                                        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                                    };
                                    let (status, document) = answer(&received);
                                    log.lock().unwrap().push(received);
                                    let body = match document {
                                        Value::String(text) => text,
                                        document => document.to_string(),
                                    };
                                    let body = Full::new(Bytes::from(body));
                                    let mut response = http::Response::new(body);
                                    *response.status_mut() = status.try_into().unwrap();
                                    Ok::<_, Infallible>(response)
                                }
                            });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            });
            Self {
                url,
                authority_pem: pem_encode("CERTIFICATE", authority.certificate()),
                trust,
                received,
            }
        }

        /// As [`Self::remote`], with so many calls in flight already that no other is made.
        pub fn busy(&self, path: &str) -> Remote {
            let mut remote = self.remote(path);
            remote.calls = tokio::sync::Semaphore::new(0);
            remote
        }

        pub fn remote(&self, path: &str) -> Remote {
            let tls = client_config(&self.trust, None).unwrap();
            Remote::new(&format!("{}{path}", self.url), tls, None).unwrap()
        }

        /// A kubeconfig for the server with a token, in a file of its own.
        pub fn kubeconfig(&self, path: &str) -> PathBuf {
            let config = json!({
                "apiVersion": "v1",
                "kind": "Config",
                "current-context": "it",
                "contexts": [{"name": "it", "context": {"cluster": "it", "user": "me"}}],
                "clusters": [{"name": "it", "cluster": {
                    "server": format!("{}{path}", self.url),
                    "certificate-authority-data": STANDARD.encode(&self.authority_pem),
                }}],
                "users": [{"name": "me", "user": {"token": "caller"}}],
            });
            temporary(&config.to_string())
        }

        pub fn received(&self) -> Vec<Received> {
            self.received.lock().unwrap().clone()
        }
    }

    /// A new file with this content.
    pub(crate) fn temporary(content: &str) -> PathBuf {
        let name = format!("v8s-{}", v8s_crypto::random::uuid().unwrap());
        let path = std::env::temp_dir().join(name);
        crate::pki::write_private(&path, content.as_bytes()).unwrap();
        path
    }
}
