//! The proxy between a client of the API and a backend in the cluster: plain HTTP
//! exchanges, and connections that leave HTTP through an upgrade.

use std::borrow::Cow;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::{Bytes, BytesMut};
use http::header::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, HOST, HeaderName, LOCATION, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::client::conn::http1;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use v8s_api::status::Status;
use v8s_crypto::cert::{inspect, key_pin};

use super::location::{Backend, Security};
use super::rewrite::{MAX_HTML, Rewriter};
use super::splice::splice;
use crate::authn::LookupError;
use crate::egress::{Connection, Dialer};
use crate::registry::Registry;
use crate::registry::node_identity::{NODE_USER_PREFIX, Withdrawal};
use crate::serve::{Body, BoxError, empty, full};

/// Time to connect to a backend, TLS handshake included.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Time a backend has to answer a request that asks for an upgrade.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(30);
/// An upgraded connection that carries nothing for this long is closed; the kubelet
/// applies the same limit to its streams.
const IDLE_TIMEOUT: Duration = Duration::from_secs(4 * 3600);

static KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
static PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");
static FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
static FORWARDED_URI: HeaderName = HeaderName::from_static("x-forwarded-uri");
const IMPERSONATION: &str = "impersonate-";

/// Which keys nodes serve with now.
pub(super) trait ServingKeys: Send + Sync {
    fn serves(&self, node: &str, pin: &[u8]) -> Result<bool, LookupError>;

    /// What ends a connection to `node` that begins now, when there is such a thing.
    fn withdrawal(&self, node: &str) -> Option<Withdrawal>;
}

impl ServingKeys for Registry {
    fn serves(&self, node: &str, pin: &[u8]) -> Result<bool, LookupError> {
        self.node_identities().serves(node, pin)
    }

    fn withdrawal(&self, node: &str) -> Option<Withdrawal> {
        Some(Withdrawal::of_node(self, node, SystemTime::now()))
    }
}

/// How the server reaches backends.
pub(super) struct Transport {
    pub dialer: Arc<dyn Dialer>,
    pub nodes: Box<dyn ServingKeys>,
    pub kubelet: Arc<ClientConfig>,
    pub unauthenticated: Arc<ClientConfig>,
}

/// One request to pass on.
pub(super) struct Forward<'a> {
    pub backend: Backend,
    /// Path at the backend, still percent-encoded; empty for its root.
    pub path: String,
    pub query: Option<Cow<'a, str>>,
    /// The path under which the client sees the backend's root, when the links the
    /// backend sends are to be rewritten to lead back through the server.
    pub rewrite: Option<&'a str>,
    /// Whether anything but an upgrade is refused.
    pub upgrade_required: bool,
    /// Time the backend has to send the head of its response.
    pub response_timeout: Duration,
}

impl Forward<'_> {
    fn target(&self) -> String {
        let path = if self.path.is_empty() {
            "/"
        } else {
            &self.path
        };
        match &self.query {
            Some(query) if !query.is_empty() => format!("{path}?{query}"),
            _ => path.to_owned(),
        }
    }
}

/// Whether the comma-separated values of header `name` include `token`.
pub(super) fn has_token(headers: &HeaderMap, name: &HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case(token))
}

pub(super) fn is_upgrade(headers: &HeaderMap) -> bool {
    has_token(headers, &CONNECTION, "upgrade")
}

/// Removes the headers that describe one connection only, including those the
/// `Connection` header names.
fn remove_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        &CONNECTION,
        &KEEP_ALIVE,
        &PROXY_AUTHENTICATE,
        &PROXY_AUTHORIZATION,
        &PROXY_CONNECTION,
        &TE,
        &TRAILER,
        &TRANSFER_ENCODING,
        &UPGRADE,
    ] {
        headers.remove(name);
    }
}

/// The headers of the client's request as the backend gets them. The credentials the
/// client showed the API server are not the backend's to see.
fn request_headers(parts: &Parts, remote: IpAddr, upgrade: bool) -> HeaderMap {
    let mut headers = parts.headers.clone();
    if !upgrade {
        remove_hop_by_hop(&mut headers);
    }
    headers.remove(AUTHORIZATION);
    let impersonation: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with(IMPERSONATION))
        .cloned()
        .collect();
    for name in impersonation {
        headers.remove(name);
    }
    let forwarded = match headers.get(&FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(earlier) => format!("{earlier}, {remote}"),
        None => remote.to_string(),
    };
    if let Ok(forwarded) = HeaderValue::from_str(&forwarded) {
        headers.insert(&FORWARDED_FOR, forwarded);
    }
    if !headers.contains_key(HOST)
        && let Some(authority) = parts.uri.authority()
        && let Ok(host) = HeaderValue::from_str(authority.as_str())
    {
        headers.insert(HOST, host);
    }
    headers
}

fn unreachable(error: impl std::fmt::Display) -> Status {
    Status::service_unavailable(format!("error trying to reach service: {error}"))
}

fn dial_failed(error: impl std::fmt::Display) -> Status {
    Status::internal_error(format!("error dialing backend: {error}"))
}

/// A response body that starts with bytes already read from it.
struct Prefixed {
    head: Option<Bytes>,
    rest: Incoming,
}

impl hyper::body::Body for Prefixed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(head) = self.head.take() {
            return Poll::Ready(Some(Ok(Frame::data(head))));
        }
        Pin::new(&mut self.rest)
            .poll_frame(context)
            .map_err(BoxError::from)
    }

    fn is_end_stream(&self) -> bool {
        self.head.is_none() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

fn streamed(body: Incoming) -> Body {
    body.map_err(BoxError::from).boxed()
}

impl Transport {
    async fn connect(&self, backend: &Backend) -> io::Result<Box<dyn Connection>> {
        let stream = self.dialer.dial(&backend.host, backend.port).await?;
        let config = match backend.security {
            Security::Plain => return Ok(stream),
            Security::Unauthenticated => &self.unauthenticated,
            Security::Kubelet => &self.kubelet,
        };
        let name = ServerName::try_from(backend.host.clone())
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let stream = TlsConnector::from(config.clone())
            .connect(name, stream)
            .await?;
        if let Some(node) = &backend.kubelet_of {
            let shown = stream.get_ref().1.peer_certificates();
            let leaf = shown.and_then(|chain| chain.first());
            self.is_node(node, leaf).map_err(io::Error::other)?;
        }
        Ok(Box::new(stream))
    }

    fn kubelet_withdrawal(&self, backend: &Backend) -> Option<Withdrawal> {
        self.nodes.withdrawal(backend.kubelet_of.as_deref()?)
    }

    /// Whether the certificate a kubelet showed is one `node` has now: the authority and
    /// the address say only that some node had them when it was issued.
    fn is_node(&self, node: &str, leaf: Option<&CertificateDer<'_>>) -> Result<(), String> {
        let leaf = leaf.ok_or("the kubelet showed no certificate")?;
        let name = inspect(leaf)
            .map_err(|error| error.to_string())?
            .common_name;
        let pin = key_pin(leaf).map_err(|error| error.to_string())?;
        let named = name
            .as_deref()
            .and_then(|n| n.strip_prefix(NODE_USER_PREFIX))
            == Some(node);
        if named
            && self
                .nodes
                .serves(node, &pin)
                .map_err(|error| error.to_string())?
        {
            return Ok(());
        }
        Err(format!(
            "what answers at the address of node {node:?} does not have the node's identity"
        ))
    }

    /// Sends `request` on a connection of its own and returns the response once its
    /// head arrived. The connection lives until the response is read or abandoned.
    pub(super) async fn send(
        &self,
        backend: &Backend,
        request: Request<Body>,
        response_timeout: Duration,
    ) -> Result<Response<Incoming>, String> {
        let stream = match timeout(DIAL_TIMEOUT, self.connect(backend)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => return Err(format!("dial {}: {error}", backend.authority())),
            Err(_) => return Err(format!("dial {}: timed out", backend.authority())),
        };
        let exchange = async {
            let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
            let withdrawals = [self.kubelet_withdrawal(backend), None];
            super::spawn_session("connection to a backend", withdrawals, async move {
                let _ = connection.with_upgrades().await;
            });
            sender.send_request(request).await
        };
        match timeout(response_timeout, exchange).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err(format!("{}: no response in time", backend.authority())),
        }
    }

    /// Passes the client's request on as `forward` says and returns what the client
    /// gets back.
    ///
    /// `remote` is the client's address. `hold` is kept for as long as an upgraded
    /// connection lives: what makes the connection count against the server's limit.
    pub(super) async fn forward(
        &self,
        forward: Forward<'_>,
        parts: &Parts,
        body: Incoming,
        remote: IpAddr,
        hold: impl Send + 'static,
    ) -> Result<Response<Body>, Status> {
        if is_upgrade(&parts.headers) {
            return self.upgrade(&forward, parts, remote, hold).await;
        }
        if forward.upgrade_required {
            return Err(Status::bad_request("Upgrade request required"));
        }
        if forward.path.is_empty() && matches!(parts.method, Method::GET | Method::HEAD) {
            // Relative links of the backend's root page resolve only below a slash.
            let mut location = format!("{}/", parts.uri.path());
            if let Some(query) = parts.uri.query().filter(|query| !query.is_empty()) {
                location.push('?');
                location.push_str(query);
            }
            let mut response = Response::new(empty());
            *response.status_mut() = StatusCode::MOVED_PERMANENTLY;
            if let Ok(location) = HeaderValue::from_str(&location) {
                response.headers_mut().insert(LOCATION, location);
            }
            return Ok(response);
        }

        let mut headers = request_headers(parts, remote, false);
        let client_host = headers
            .get(HOST)
            .and_then(|host| host.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        if let Some(prepend) = forward.rewrite {
            let uri = format!("{prepend}{}", forward.path);
            if let Ok(uri) = HeaderValue::from_str(&uri) {
                headers.insert(&FORWARDED_URI, uri);
            }
        }
        let request = backend_request(parts, &forward, headers, streamed(body))?;
        let response = self
            .send(&forward.backend, request, forward.response_timeout)
            .await
            .map_err(unreachable)?;

        let (mut head, body) = response.into_parts();
        remove_hop_by_hop(&mut head.headers);
        let Some(prepend) = forward.rewrite else {
            return Ok(Response::from_parts(head, streamed(body)));
        };
        for name in [
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            ACCESS_CONTROL_ALLOW_HEADERS,
            ACCESS_CONTROL_ALLOW_METHODS,
            ACCESS_CONTROL_ALLOW_ORIGIN,
        ] {
            head.headers.remove(name);
        }
        let authority = forward.backend.authority();
        let rewriter = Rewriter {
            prepend,
            backend_host: &authority,
            request_host: &client_host,
        };
        // A redirect is the client's to follow, back through the server.
        let location = head.headers.get(LOCATION).and_then(|l| l.to_str().ok());
        if let Some(location) = location.filter(|location| !location.is_empty()) {
            if let Some(rewritten) = rewriter.url(location)
                && let Ok(rewritten) = HeaderValue::from_str(&rewritten)
            {
                head.headers.insert(LOCATION, rewritten);
            }
            return Ok(Response::from_parts(head, streamed(body)));
        }
        let html = head
            .headers
            .get(CONTENT_TYPE)
            .and_then(|kind| kind.to_str().ok())
            .and_then(|kind| kind.split(';').next())
            .is_some_and(|kind| kind.trim() == "text/html");
        if !html || head.headers.contains_key(CONTENT_ENCODING) {
            return Ok(Response::from_parts(head, streamed(body)));
        }
        let body = match read_html(body).await.map_err(unreachable)? {
            Html::Whole(html) => {
                let rewritten = rewriter.html(&html);
                head.headers.insert(CONTENT_LENGTH, rewritten.len().into());
                full(rewritten)
            }
            Html::TooLong(head, rest) => Prefixed {
                head: Some(head),
                rest,
            }
            .boxed(),
        };
        Ok(Response::from_parts(head, body))
    }

    /// Asks the backend for the upgrade the client asked for and, when it agrees,
    /// joins the two connections.
    async fn upgrade(
        &self,
        forward: &Forward<'_>,
        parts: &Parts,
        remote: IpAddr,
        hold: impl Send + 'static,
    ) -> Result<Response<Body>, Status> {
        let Some(client) = parts.extensions.get::<OnUpgrade>().cloned() else {
            return Err(Status::bad_request(
                "unable to upgrade: the connection does not support it",
            ));
        };
        let mut headers = request_headers(parts, remote, true);
        headers.remove(CONTENT_LENGTH);
        headers.remove(TRANSFER_ENCODING);
        let request = backend_request(parts, forward, headers, empty())?;
        let response = self
            .send(&forward.backend, request, UPGRADE_TIMEOUT)
            .await
            .map_err(dial_failed)?;
        let status = response.status();
        if status != StatusCode::SWITCHING_PROTOCOLS {
            if status.as_u16() < 400 {
                return Err(Status::internal_error(format!(
                    "invalid upgrade response: status code {}",
                    status.as_u16()
                )));
            }
            let (mut head, body) = response.into_parts();
            remove_hop_by_hop(&mut head.headers);
            return Ok(Response::from_parts(head, streamed(body)));
        }

        let mut answer = Response::new(empty());
        *answer.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *answer.headers_mut() = response.headers().clone();
        let backend = hyper::upgrade::on(response);
        let withdrawals = [
            parts.extensions.get::<Withdrawal>().cloned(),
            self.kubelet_withdrawal(&forward.backend),
        ];
        super::spawn_session(parts.uri.path(), withdrawals, async move {
            let _hold = hold;
            let joined = timeout(UPGRADE_TIMEOUT, async { tokio::join!(client, backend) });
            if let Ok((Ok(client), Ok(backend))) = joined.await {
                splice(TokioIo::new(client), TokioIo::new(backend), IDLE_TIMEOUT).await;
            }
        });
        Ok(answer)
    }
}

fn backend_request(
    parts: &Parts,
    forward: &Forward<'_>,
    headers: HeaderMap,
    body: Body,
) -> Result<Request<Body>, Status> {
    let mut request = Request::new(body);
    *request.method_mut() = parts.method.clone();
    *request.uri_mut() = forward
        .target()
        .parse()
        .map_err(|_| Status::bad_request("invalid path"))?;
    *request.headers_mut() = headers;
    Ok(request)
}

enum Html {
    Whole(Bytes),
    /// What was read before the limit, and the unread rest.
    TooLong(Bytes, Incoming),
}

async fn read_html(mut body: Incoming) -> Result<Html, hyper::Error> {
    let mut html = BytesMut::new();
    while let Some(frame) = body.frame().await {
        if let Ok(data) = frame?.into_data() {
            html.extend_from_slice(&data);
        }
        if html.len() > MAX_HTML {
            return Ok(Html::TooLong(html.freeze(), body));
        }
    }
    Ok(Html::Whole(html.freeze()))
}
