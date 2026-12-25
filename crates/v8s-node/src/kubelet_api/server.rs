use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{
    ACCEPT, ALLOW, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, SEC_WEBSOCKET_ACCEPT,
    SEC_WEBSOCKET_PROTOCOL, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use k8s_openapi::jiff::{SignedDuration, Timestamp};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{MissedTickBehavior, interval, timeout};
use tokio_rustls::TlsAcceptor;
use v8s_api::client::Client;

use super::auth::{Authorizer, Decision, User, subresources, verb};
use super::exec::{self, Streams};
use super::splice::splice;
use super::tls::{Tls, peer};
use super::token::{self, Authenticator};
use super::upstream::{self, Answer};
use super::websocket::has_token;
use super::{
    ContainerInstances, LookupError, PodHost, RuntimeRoute, StreamingRuntime, logs, system_logs,
    tunnel, websocket, zpages,
};
use crate::SharedClusterDns;
use crate::cri::v1;
use crate::metrics::Endpoints;
use crate::supervision;

/// Connections served at once, handshakes included.
const MAX_CONNECTIONS: usize = 128;
/// Connections of one source address that have not finished their handshake, in
/// which the peer proves who it is.
const MAX_HANDSHAKES_PER_ADDRESS: usize = 8;

/// The handshakes in progress per source address.
#[derive(Default, Clone)]
struct Handshakes(Arc<Mutex<HashMap<IpAddr, usize>>>);

pub(crate) struct Handshake {
    address: IpAddr,
    open: Handshakes,
}

impl Handshakes {
    /// Counts one more handshake of `address`, unless it has its share already.
    fn begin(&self, address: IpAddr) -> Option<Handshake> {
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = open.entry(address).or_insert(0);
        if *count >= MAX_HANDSHAKES_PER_ADDRESS {
            return None;
        }
        *count += 1;
        Some(Handshake {
            address,
            open: self.clone(),
        })
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        let mut open = self.open.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.address);
            }
        }
    }
}

/// The other end of a connection.
pub(crate) enum Peer {
    Known(Arc<User>),
    /// Showed no certificate, so each request has to carry a token. The connection counts
    /// as one of its address's handshakes until the first token that is good.
    Unproven(Mutex<Option<Handshake>>),
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The kinds of task a panic is counted under; which connection or route it was goes
/// to the log.
pub(super) const CONNECTION_TASK: &str = "kubelet API connection";
pub(super) const REQUEST_TASK: &str = "kubelet API request";
pub(super) const STREAM_TASK: &str = "kubelet API stream";
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// How often the serving certificate's files are looked at.
const CERTIFICATE_CHECK: Duration = Duration::from_secs(30);
/// Chunks of a log waiting for the client.
const LOG_CHUNKS: usize = 2;

/// What the kubelet API is told about its node.
#[derive(Debug, Clone)]
pub struct Settings {
    pub node_name: String,
    /// Container logs are served from below this directory only.
    pub pod_logs_dir: PathBuf,
    /// A streaming session without traffic for this long is closed.
    pub stream_idle_timeout: Duration,
    pub port: u16,
    pub cluster_dns: SharedClusterDns,
    pub max_pods: u32,
    /// Checkpoints of containers are written into this directory.
    pub checkpoints_dir: PathBuf,
    /// The directory `/logs/` serves; `None` refuses the endpoint.
    pub system_logs: Option<PathBuf>,
    /// Whether a caller without a client certificate may present a bearer token, which
    /// the API server is asked about.
    pub token_auth: bool,
    /// The flags the process was started with, for `/flagz`.
    pub flags: BTreeMap<String, String>,
    pub started: SystemTime,
}

impl Settings {
    #[must_use]
    pub fn new(config: &crate::Config) -> Self {
        Self {
            node_name: config.node_name.clone(),
            pod_logs_dir: config.pod_logs_dir.clone(),
            stream_idle_timeout: Duration::from_secs(4 * 60 * 60),
            port: u16::try_from(config.kubelet_port).unwrap_or(10250),
            cluster_dns: config.cluster_dns.clone(),
            max_pods: config.max_pods,
            checkpoints_dir: config.root_dir.join("checkpoints"),
            system_logs: config
                .enable_system_log_handler
                .then(|| PathBuf::from("/var/log")),
            token_auth: false,
            flags: BTreeMap::new(),
            started: SystemTime::now(),
        }
    }
}

/// A response body: all of it at hand, or chunks as a producer sends them.
pub(crate) enum Body {
    Full(Option<Bytes>),
    Chunks(mpsc::Receiver<Bytes>),
}

impl hyper::body::Body for Body {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.get_mut() {
            Self::Full(bytes) => Poll::Ready(bytes.take().map(|bytes| Ok(Frame::data(bytes)))),
            Self::Chunks(chunks) => chunks
                .poll_recv(context)
                .map(|chunk| chunk.map(|chunk| Ok(Frame::data(chunk)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Full(None))
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(bytes) => SizeHint::with_exact(bytes.as_ref().map_or(0, |b| b.len() as u64)),
            Self::Chunks(_) => SizeHint::default(),
        }
    }
}

pub(super) fn respond(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<Body> {
    let body: Bytes = body.into();
    let mut response = Response::new(Body::Full((!body.is_empty()).then_some(body)));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    response
}

pub(super) fn text(status: StatusCode, message: impl Into<String>) -> Response<Body> {
    respond(status, "text/plain; charset=utf-8", message.into())
}

fn switching(headers: HeaderMap) -> Response<Body> {
    let mut response = Response::new(Body::Full(None));
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *response.headers_mut() = headers;
    response
}

fn websocket_accept(key: &str, protocol: Option<&str>) -> Response<Body> {
    let mut headers = HeaderMap::new();
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
    if let Ok(key) = HeaderValue::from_str(key) {
        headers.insert(SEC_WEBSOCKET_ACCEPT, key);
    }
    if let Some(Ok(protocol)) = protocol.map(HeaderValue::from_str) {
        headers.insert(SEC_WEBSOCKET_PROTOCOL, protocol);
    }
    switching(headers)
}

fn refusal(status: StatusCode, mut headers: HeaderMap, body: Bytes) -> Response<Body> {
    headers.remove(CONTENT_LENGTH);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(CONNECTION);
    let mut response = Response::new(Body::Full((!body.is_empty()).then_some(body)));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

fn percent_decode(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'+' => out.push(b' '),
            b'%' => {
                let digits = [bytes.next()?, bytes.next()?];
                let digits = std::str::from_utf8(&digits).ok()?;
                out.push(u8::from_str_radix(digits, 16).ok()?);
            }
            byte => out.push(byte),
        }
    }
    String::from_utf8(out).ok()
}

/// The pairs of a query string; `None` when it is not valid form encoding.
pub(crate) fn query_pairs(query: Option<&str>) -> Option<Vec<(String, String)>> {
    query
        .unwrap_or("")
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((percent_decode(name)?, percent_decode(value)?))
        })
        .collect()
}

/// Whether a path segment can be the name of a namespace, pod or container, or a UID.
/// Nothing else is ever looked up or joined into a path.
pub(crate) fn valid_name(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 253
        && segment
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && segment
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && segment
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && !segment.contains("..")
}

fn flag(value: &str) -> bool {
    value != "0" && !value.eq_ignore_ascii_case("false")
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LogQuery {
    pub options: logs::Options,
    pub previous: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LogQueryError {
    /// The parameters do not decode: 400.
    Undecodable,
    /// They decode to options that are not valid: 422.
    Invalid,
    /// A stream other than both was asked for, which this version does not serve: 400.
    Stream(String),
}

pub(crate) fn log_query(query: Option<&str>, now: Timestamp) -> Result<LogQuery, LogQueryError> {
    let mut options = logs::Options::default();
    let mut previous = false;
    let mut tail = None;
    let mut tail_lines = None;
    let mut since_seconds = None;
    let mut since_time = None;
    let mut limit_bytes = None;
    let mut stream = None;
    let number = |value: &str| value.parse::<i64>().map_err(|_| LogQueryError::Undecodable);
    for (name, value) in query_pairs(query).ok_or(LogQueryError::Undecodable)? {
        match name.as_str() {
            "follow" => options.follow = flag(&value),
            "previous" => previous = flag(&value),
            "timestamps" => options.timestamps = flag(&value),
            "tail" => tail = Some(value),
            "tailLines" => tail_lines = Some(number(&value)?),
            "sinceSeconds" => since_seconds = Some(number(&value)?),
            "sinceTime" => {
                since_time = Some(
                    value
                        .parse::<Timestamp>()
                        .map_err(|_| LogQueryError::Undecodable)?,
                );
            }
            "limitBytes" => limit_bytes = Some(number(&value)?),
            "stream" => stream = Some(value),
            _ => {}
        }
    }
    // The older name of the parameter wins; "all" means no tail.
    match tail.as_deref() {
        Some("all") => tail_lines = None,
        Some(tail) if !tail.is_empty() => tail_lines = Some(number(tail)?),
        _ => {}
    }
    if tail_lines.is_some_and(|n| n < 0)
        || limit_bytes.is_some_and(|n| n < 1)
        || since_seconds.is_some_and(|n| n < 1)
        || (since_seconds.is_some() && since_time.is_some())
    {
        return Err(LogQueryError::Invalid);
    }
    if let Some(stream) = stream.filter(|stream| stream != "All") {
        return Err(LogQueryError::Stream(stream));
    }
    options.tail_lines = tail_lines.map(i64::unsigned_abs);
    options.limit_bytes = limit_bytes.map(i64::unsigned_abs);
    options.since = since_time.or(since_seconds.map(|seconds| {
        now.checked_sub(SignedDuration::from_secs(seconds))
            .unwrap_or(Timestamp::MIN)
    }));
    Ok(LogQuery { options, previous })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StreamQuery {
    pub streams: Streams,
    pub command: Vec<String>,
}

pub(crate) fn stream_query(query: Option<&str>) -> Result<StreamQuery, &'static str> {
    let mut streams = Streams::default();
    let mut command = Vec::new();
    for (name, value) in query_pairs(query).ok_or("query is not form encoded")? {
        match name.as_str() {
            "input" => streams.stdin = value == "1",
            "output" => streams.stdout = value == "1",
            "error" => streams.stderr = value == "1",
            "tty" => streams.tty = value == "1",
            "command" => command.push(value),
            _ => {}
        }
    }
    // A terminal carries both outputs on one stream.
    if streams.tty {
        streams.stderr = false;
    }
    if !streams.stdin && !streams.stdout && !streams.stderr {
        return Err("you must specify at least 1 of stdin, stdout, stderr");
    }
    Ok(StreamQuery { streams, command })
}

/// The ports of a port forward over the older WebSocket protocol, which names them in
/// the request rather than per stream.
pub(crate) fn port_query(query: Option<&str>) -> Result<Vec<i32>, String> {
    let mut ports = Vec::new();
    for (name, value) in query_pairs(query).ok_or("query is not form encoded")? {
        if name != "port" {
            continue;
        }
        for port in value.split(',') {
            match port.parse::<u16>() {
                Ok(port) if port > 0 => ports.push(i32::from(port)),
                _ => return Err(format!("unable to parse {port:?} as a port")),
            }
        }
    }
    if ports.is_empty() {
        return Err("query parameter \"port\" is required".to_owned());
    }
    Ok(ports)
}

enum Route<'a> {
    Health,
    Pods,
    RunningPods,
    Configz,
    Statusz,
    Flagz,
    Metrics,
    SystemLogs(&'a str),
    Run([&'a str; 3], Option<&'a str>),
    Checkpoint([&'a str; 3]),
    Logs([&'a str; 3]),
    Exec([&'a str; 3], Option<&'a str>),
    Attach([&'a str; 3], Option<&'a str>),
    PortForward([&'a str; 2], Option<&'a str>),
}

/// The route of `path` and the methods it takes, or `None` for a path nothing serves.
fn route(path: &str) -> Option<(Route<'_>, &'static [Method])> {
    const GET: &[Method] = &[Method::GET];
    const STREAM: &[Method] = &[Method::GET, Method::POST];
    if Endpoints::serves(path) {
        return Some((Route::Metrics, GET));
    }
    const POST: &[Method] = &[Method::POST];
    if let Some(rest) = path.strip_prefix("/logs")
        && (rest.is_empty() || rest.starts_with('/'))
    {
        return Some((Route::SystemLogs(rest), GET));
    }
    let path = path.strip_prefix('/')?;
    let segments: Vec<&str> = path.strip_suffix('/').unwrap_or(path).split('/').collect();
    let names = |names: &[&str]| names.iter().all(|name| valid_name(name));
    Some(match segments[..] {
        ["healthz"] => (Route::Health, GET),
        ["pods"] => (Route::Pods, GET),
        ["runningpods"] => (Route::RunningPods, GET),
        ["configz"] => (Route::Configz, GET),
        ["statusz"] => (Route::Statusz, GET),
        ["flagz"] => (Route::Flagz, GET),
        ["run", ns, pod, container] if names(&[ns, pod, container]) => {
            (Route::Run([ns, pod, container], None), POST)
        }
        ["run", ns, pod, uid, container] if names(&[ns, pod, uid, container]) => {
            (Route::Run([ns, pod, container], Some(uid)), POST)
        }
        ["checkpoint", ns, pod, container] if names(&[ns, pod, container]) => {
            (Route::Checkpoint([ns, pod, container]), POST)
        }
        ["containerLogs", ns, pod, container] if names(&[ns, pod, container]) => {
            (Route::Logs([ns, pod, container]), GET)
        }
        ["exec", ns, pod, container] if names(&[ns, pod, container]) => {
            (Route::Exec([ns, pod, container], None), STREAM)
        }
        ["exec", ns, pod, uid, container] if names(&[ns, pod, uid, container]) => {
            (Route::Exec([ns, pod, container], Some(uid)), STREAM)
        }
        ["attach", ns, pod, container] if names(&[ns, pod, container]) => {
            (Route::Attach([ns, pod, container], None), STREAM)
        }
        ["attach", ns, pod, uid, container] if names(&[ns, pod, uid, container]) => {
            (Route::Attach([ns, pod, container], Some(uid)), STREAM)
        }
        ["portForward", ns, pod] if names(&[ns, pod]) => {
            (Route::PortForward([ns, pod], None), STREAM)
        }
        ["portForward", ns, pod, uid] if names(&[ns, pod, uid]) => {
            (Route::PortForward([ns, pod], Some(uid)), STREAM)
        }
        _ => return None,
    })
}

/// Runs what serves one connection as a task of its own. The connection's place among
/// the bounded ones is given back however the task ends: the permit lives and dies
/// with it.
pub(crate) fn connection_task(
    permit: OwnedSemaphorePermit,
    remote: SocketAddr,
    serving: impl Future<Output = ()> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    supervision::spawn_watched(CONNECTION_TASK, remote.to_string(), async move {
        let _permit = permit;
        serving.await;
    })
}

fn accept(headers: &HeaderMap) -> Option<&str> {
    headers.get(ACCEPT).and_then(|accept| accept.to_str().ok())
}

/// A `PodList` of pods that are each the JSON of one.
fn pod_list(pods: &[Bytes]) -> Response<Body> {
    let size = pods.iter().map(|pod| pod.len() + 1).sum::<usize>() + 64;
    let mut list = Vec::with_capacity(size);
    list.extend_from_slice(br#"{"kind":"PodList","apiVersion":"v1","metadata":{},"items":["#);
    for (index, pod) in pods.iter().enumerate() {
        if index > 0 {
            list.push(b',');
        }
        list.extend_from_slice(pod);
    }
    list.extend_from_slice(b"]}");
    respond(StatusCode::OK, "application/json", list)
}

/// The kubelet API of one node.
pub struct KubeletApi<H, R> {
    host: Arc<H>,
    runtime: Arc<R>,
    runtime_route: Arc<dyn RuntimeRoute>,
    authenticator: Option<Authenticator>,
    authorizer: Authorizer,
    settings: Settings,
    metrics: OnceLock<Arc<Endpoints>>,
}

impl<H: PodHost, R: StreamingRuntime> KubeletApi<H, R> {
    /// `client` is the node's own connection to the API server, which decides who may
    /// call and, where tokens are taken, whose they are.
    pub fn new(
        host: Arc<H>,
        runtime: Arc<R>,
        runtime_route: Arc<dyn RuntimeRoute>,
        client: Arc<dyn Client>,
        settings: Settings,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            runtime,
            runtime_route,
            authenticator: settings
                .token_auth
                .then(|| Authenticator::new(client.clone())),
            authorizer: Authorizer::new(client, &settings.node_name),
            settings,
            metrics: OnceLock::new(),
        })
    }

    /// Serves the metrics and stats endpoints from now on; the first call decides.
    pub fn serve_metrics(&self, endpoints: Arc<Endpoints>) {
        let _ = self.metrics.set(endpoints);
    }

    /// Serves on `listener` until `shutdown` resolves. Sessions in flight end with the
    /// task that runs them.
    pub async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Tls,
        shutdown: impl Future<Output = ()>,
    ) {
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let handshakes = Handshakes::default();
        let mut shutdown = pin!(shutdown);
        let mut certificate_check = interval(CERTIFICATE_CHECK);
        certificate_check.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let (stream, remote) = tokio::select! {
                () = &mut shutdown => return,
                _ = certificate_check.tick() => {
                    tls.reload_if_changed();
                    continue;
                }
                accepted = listener.accept() => match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(%error, "kubelet API: accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            // The loop never waits for room: a peer beyond the bounds is closed at once.
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                continue;
            };
            let Some(handshake) = handshakes.begin(remote.ip()) else {
                continue;
            };
            let acceptor = TlsAcceptor::from(tls.config());
            let api = self.clone();
            connection_task(permit, remote, async move {
                let _ = stream.set_nodelay(true);
                let accepted = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
                let Ok(Ok(stream)) = accepted else {
                    return;
                };
                let certificates = stream.get_ref().1.peer_certificates();
                let peer = match peer(certificates) {
                    Some(user) => {
                        drop(handshake);
                        Peer::Known(Arc::new(user))
                    }
                    None if certificates.is_none() && api.authenticator.is_some() => {
                        Peer::Unproven(Mutex::new(Some(handshake)))
                    }
                    None => {
                        tracing::info!(%remote, "kubelet API: no certificate that names a user");
                        return;
                    }
                };
                api.connection(stream, peer).await;
            });
        }
    }

    /// Serves HTTP/1.1 on a connection with `peer`.
    pub(crate) async fn connection<IO>(self: Arc<Self>, io: IO, peer: Peer)
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let peer = Arc::new(peer);
        let service = service_fn(move |request: Request<Incoming>| {
            let api = self.clone();
            let peer = peer.clone();
            async move {
                let route = format!("{} {}", request.method(), request.uri().path());
                // A handler that panics costs this request a 500 and nothing else.
                let handled =
                    supervision::isolated(async move { api.handle(&peer, request).await });
                Ok::<_, Infallible>(match handled.await {
                    Ok(response) => response,
                    Err(error) => {
                        if error.is_panic() {
                            supervision::crashed(REQUEST_TASK, &route, &error);
                        }
                        text(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error\n")
                    }
                })
            }
        });
        let served = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT)
            .max_buf_size(MAX_HEADER_BYTES)
            .serve_connection(TokioIo::new(io), service)
            .with_upgrades();
        if let Err(error) = served.await {
            tracing::debug!(%error, "kubelet API: connection ended with error");
        }
    }

    /// Who sends the request with these headers, which lose the token they carry.
    async fn caller(&self, peer: &Peer, headers: &mut HeaderMap) -> Option<Arc<User>> {
        let handshake = match peer {
            Peer::Known(user) => return Some(user.clone()),
            Peer::Unproven(handshake) => handshake,
        };
        let authenticator = self.authenticator.as_ref()?;
        let token = token::take(headers)?;
        let user = authenticator.user(&token).await?;
        handshake
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        Some(user)
    }

    async fn handle(&self, peer: &Peer, mut request: Request<Incoming>) -> Response<Body> {
        let Some(user) = self.caller(peer, request.headers_mut()).await else {
            let mut response = text(StatusCode::UNAUTHORIZED, "Unauthorized");
            // The place of the connection is for those who prove who they are.
            response
                .headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            return response;
        };
        let user = &*user;
        let path = request.uri().path().to_owned();
        let method = request.method().clone();
        match self.authorizer.authorize(user, &method, &path).await {
            Decision::Allowed => {}
            Decision::Denied => {
                return text(
                    StatusCode::FORBIDDEN,
                    format!(
                        "Forbidden (user={}, verb={}, resource=nodes, subresource(s)={:?})\n",
                        user.name,
                        verb(&method, &path),
                        subresources(&path)
                    ),
                );
            }
            Decision::Unknown => {
                return text(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!(
                        "Authorization error (user={}, verb={}, resource=nodes, subresource(s)={:?})",
                        user.name,
                        verb(&method, &path),
                        subresources(&path)
                    ),
                );
            }
        }
        let Some((route, methods)) = route(&path) else {
            return text(StatusCode::NOT_FOUND, "404 page not found\n");
        };
        if !methods.contains(&method) {
            let allow = methods
                .iter()
                .map(Method::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let mut response = text(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
            if let Ok(allow) = HeaderValue::from_str(&allow) {
                response.headers_mut().insert(ALLOW, allow);
            }
            return response;
        }
        let streaming = matches!(
            route,
            Route::Exec(..) | Route::Attach(..) | Route::PortForward(..)
        );
        if streaming && !has_token(request.headers(), &CONNECTION, "upgrade") {
            return text(StatusCode::BAD_REQUEST, "Upgrade request required");
        }
        match route {
            Route::Health => match self.host.health() {
                Ok(()) => text(StatusCode::OK, "ok"),
                Err(reason) => text(StatusCode::INTERNAL_SERVER_ERROR, reason),
            },
            Route::Pods => pod_list(&self.host.pods()),
            Route::RunningPods => pod_list(&self.host.running_pods()),
            Route::Configz => self.configz(),
            Route::Statusz => {
                let started = self.settings.started;
                zpages::answer(zpages::KUBELET.statusz(started, accept(request.headers())))
            }
            Route::Flagz => {
                let flags = &self.settings.flags;
                zpages::answer(zpages::KUBELET.flagz(flags, accept(request.headers())))
            }
            Route::SystemLogs(target) => match &self.settings.system_logs {
                Some(root) => system_logs::serve(root, target).await,
                None => text(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "logs endpoint is disabled.\n",
                ),
            },
            Route::Run(names, uid) => self.run(names, uid, request.uri().query()).await,
            Route::Checkpoint(names) => self.checkpoint(names, request.uri().query()).await,
            Route::Metrics => self.metrics(&path, request.headers()).await,
            Route::Logs(names) => self.logs(names, request.uri().query()).await,
            Route::Exec(names, uid) => self.exec(names, uid, request).await,
            Route::Attach(names, uid) => self.attach(names, uid, request).await,
            Route::PortForward(names, uid) => self.port_forward(names, uid, request).await,
        }
    }

    /// Runs a command in a container and answers with what it wrote.
    async fn run(
        &self,
        names: [&str; 3],
        uid: Option<&str>,
        query: Option<&str>,
    ) -> Response<Body> {
        let container_id = match self.running_container(names, uid) {
            Ok(id) => id,
            Err(response) => return response,
        };
        let command = query_pairs(query)
            .unwrap_or_default()
            .into_iter()
            .find(|(name, _)| name == "cmd")
            .map(|(_, command)| command)
            .unwrap_or_default();
        let command: Vec<String> = command.split(' ').map(str::to_owned).collect();
        let limit = self.settings.stream_idle_timeout;
        match self
            .runtime
            .run(&container_id, command.clone(), limit)
            .await
        {
            Ok(done) if done.exit_code == 0 => {
                let mut output = done.stdout.to_vec();
                output.extend_from_slice(&done.stderr);
                respond(StatusCode::OK, "application/json", output)
            }
            Ok(done) => text(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "command '{}' exited with {}: {}",
                    command.join(" "),
                    done.exit_code,
                    String::from_utf8_lossy(&done.stderr)
                ),
            ),
            Err(error) => text(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
        }
    }

    /// Has the runtime write a checkpoint of a container and answers with its place.
    async fn checkpoint(
        &self,
        [namespace, pod, container]: [&str; 3],
        query: Option<&str>,
    ) -> Response<Body> {
        let instances = match self.host.container(namespace, pod, container) {
            Ok(instances) => instances,
            Err(LookupError::NoSuchPod) => {
                return text(StatusCode::NOT_FOUND, "pod does not exist");
            }
            Err(LookupError::NoSuchContainer) => {
                return text(
                    StatusCode::NOT_FOUND,
                    format!("container {container} does not exist"),
                );
            }
        };
        let timeout = query_pairs(query)
            .unwrap_or_default()
            .into_iter()
            .rev()
            .find(|(name, _)| name == "timeout")
            .map(|(_, timeout)| timeout.parse::<i64>());
        let timeout = match timeout {
            None => 0,
            Some(Ok(timeout)) => timeout,
            Some(Err(_)) => {
                return text(
                    StatusCode::NOT_FOUND,
                    "cannot parse value of timeout parameter",
                );
            }
        };
        let failed = |reason: String| {
            text(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("checkpointing of {namespace}/{pod}/{container} failed ({reason})"),
            )
        };
        if timeout < 0 {
            return failed("CheckpointContainer requires non-negative timeout".to_owned());
        }
        let Some(container_id) = instances.id else {
            return failed(format!("container {container} not found"));
        };
        let dir = &self.settings.checkpoints_dir;
        let made = tokio::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .await;
        if let Err(error) = made {
            return failed(error.to_string());
        }
        let file = format!(
            "checkpoint-{pod}_{namespace}-{container}-{}.tar",
            now().strftime("%Y-%m-%dT%H:%M:%SZ")
        );
        let location = dir.join(file).to_string_lossy().into_owned();
        let call = v1::CheckpointContainerRequest {
            container_id,
            location: location.clone(),
            timeout,
        };
        match self.runtime.checkpoint(call).await {
            Ok(()) => respond(
                StatusCode::OK,
                "application/json",
                json!({"items": [location]}).to_string(),
            ),
            Err(error) => failed(error.to_string()),
        }
    }

    async fn metrics(&self, path: &str, headers: &HeaderMap) -> Response<Body> {
        let Some(endpoints) = self.metrics.get() else {
            return text(StatusCode::NOT_FOUND, "404 page not found\n");
        };
        let accept = headers.get(ACCEPT).and_then(|accept| accept.to_str().ok());
        let answer = endpoints.respond(path, accept, &self.host.pods()).await;
        let status = if answer.ok {
            StatusCode::OK
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        };
        respond(status, answer.content_type, answer.body)
    }

    fn configz(&self) -> Response<Body> {
        let settings = &self.settings;
        let cluster_dns = settings.cluster_dns.get();
        let config = json!({"kubeletconfig": {
            "port": settings.port,
            "readOnlyPort": 0,
            "authentication": {
                "anonymous": {"enabled": false},
                "webhook": {"enabled": settings.token_auth},
            },
            "authorization": {"mode": "Webhook"},
            "clusterDomain": cluster_dns.domain,
            "clusterDNS": cluster_dns.servers,
            "maxPods": settings.max_pods,
            "streamingConnectionIdleTimeout":
                format!("{}s", settings.stream_idle_timeout.as_secs()),
        }});
        respond(StatusCode::OK, "application/json", config.to_string())
    }

    fn container(
        &self,
        [namespace, pod, container]: [&str; 3],
    ) -> Result<ContainerInstances, Response<Body>> {
        self.host
            .container(namespace, pod, container)
            .map_err(|error| match error {
                LookupError::NoSuchPod => {
                    text(StatusCode::NOT_FOUND, format!("pod {pod:?} does not exist"))
                }
                LookupError::NoSuchContainer => text(
                    StatusCode::NOT_FOUND,
                    format!("container {container:?} not found in pod {pod:?}"),
                ),
            })
    }

    async fn logs(&self, names: [&str; 3], query: Option<&str>) -> Response<Body> {
        let [_, pod, container] = names;
        let query = match log_query(query, now()) {
            Ok(query) => query,
            Err(LogQueryError::Undecodable) => {
                return text(
                    StatusCode::BAD_REQUEST,
                    r#"{"message": "Unable to decode query."}"#,
                );
            }
            Err(LogQueryError::Invalid) => {
                return text(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    r#"{"message": "Invalid request."}"#,
                );
            }
            Err(LogQueryError::Stream(stream)) => {
                return text(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "unable to return the given log stream: {stream:?}. Please enable PodLogsQuerySplitStreams feature gate in kubelet"
                    ),
                );
            }
        };
        let instances = match self.container(names) {
            Ok(instances) => instances,
            Err(response) => return response,
        };
        let instance = if query.previous {
            instances.previous
        } else {
            instances.id.zip(instances.log_path)
        };
        let Some((id, path)) = instance else {
            let message = if query.previous {
                format!("previous terminated container {container:?} in pod {pod:?} not found")
            } else {
                format!("container {container:?} in pod {pod:?} is waiting to start")
            };
            return text(StatusCode::BAD_REQUEST, message);
        };
        let file = match open_log(&self.settings.pod_logs_dir, &path).await {
            Ok(file) => file,
            Err(message) => return text(StatusCode::INTERNAL_SERVER_ERROR, message),
        };
        let (chunks, body) = mpsc::channel(LOG_CHUNKS);
        let runtime = self.runtime.clone();
        let detail = format!("log of {}", path.display());
        supervision::spawn_watched(STREAM_TASK, detail, async move {
            let running = || runtime.container_running(&id);
            if let Err(error) = logs::read(file, &path, &query.options, running, &chunks).await {
                tracing::warn!(%error, path = %path.display(), "reading container log");
            }
        });
        let mut response = Response::new(Body::Chunks(body));
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        response
    }

    /// Resolves the container a streaming request names to its runtime id.
    fn running_container(
        &self,
        names: [&str; 3],
        uid: Option<&str>,
    ) -> Result<String, Response<Body>> {
        let [namespace, pod, container] = names;
        let Some(pod_uid) = self.host.pod_uid(namespace, pod) else {
            return Err(text(StatusCode::NOT_FOUND, "pod does not exist"));
        };
        if uid.is_some_and(|uid| uid != pod_uid) {
            return Err(text(StatusCode::NOT_FOUND, "pod not found"));
        }
        self.container(names)?.id.ok_or_else(|| {
            text(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("container not found ({container:?})"),
            )
        })
    }

    async fn exec(
        &self,
        names: [&str; 3],
        uid: Option<&str>,
        request: Request<Incoming>,
    ) -> Response<Body> {
        let query = match stream_query(request.uri().query()) {
            Ok(query) => query,
            Err(message) => return text(StatusCode::BAD_REQUEST, message),
        };
        let container_id = match self.running_container(names, uid) {
            Ok(id) => id,
            Err(response) => return response,
        };
        let streams = query.streams;
        let call = v1::ExecRequest {
            container_id,
            cmd: query.command,
            tty: streams.tty,
            stdin: streams.stdin,
            stdout: streams.stdout,
            stderr: streams.stderr,
        };
        match self.runtime.exec(call).await {
            Ok(url) => self.remote_command(request, url, streams).await,
            Err(error) => text(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
        }
    }

    async fn attach(
        &self,
        names: [&str; 3],
        uid: Option<&str>,
        request: Request<Incoming>,
    ) -> Response<Body> {
        let query = match stream_query(request.uri().query()) {
            Ok(query) => query,
            Err(message) => return text(StatusCode::BAD_REQUEST, message),
        };
        let container_id = match self.running_container(names, uid) {
            Ok(id) => id,
            Err(response) => return response,
        };
        let streams = query.streams;
        let call = v1::AttachRequest {
            container_id,
            stdin: streams.stdin,
            tty: streams.tty,
            stdout: streams.stdout,
            stderr: streams.stderr,
        };
        match self.runtime.attach(call).await {
            Ok(url) => self.remote_command(request, url, streams).await,
            Err(error) => text(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
        }
    }

    /// Serves an exec or attach session from the runtime's `url`.
    async fn remote_command(
        &self,
        mut request: Request<Incoming>,
        url: String,
        streams: Streams,
    ) -> Response<Body> {
        let headers = request.headers();
        let translated = websocket::is_upgrade(headers, "websocket")
            && websocket::offered_protocols(headers).any(|p| p == exec::PROTOCOL_V5);
        if !translated {
            return self.pass_through(request, &url).await;
        }
        let key = match websocket::accept_key(headers) {
            Ok(key) => key,
            Err(message) => return text(StatusCode::BAD_REQUEST, message),
        };
        let route = request.uri().path().to_owned();
        let client = hyper::upgrade::on(&mut request);
        let idle = self.settings.stream_idle_timeout;
        let runtime_route = Arc::clone(&self.runtime_route);
        // The connection to the runtime belongs to the task and closes with it.
        supervision::spawn_watched(STREAM_TASK, route, async move {
            let Ok(client) = client.await else {
                return;
            };
            let runtime = upstream::spdy(&*runtime_route, &url, exec::SPDY_PROTOCOL_V4);
            exec::translate(TokioIo::new(client), runtime, streams, idle).await;
        });
        websocket_accept(&key, Some(exec::PROTOCOL_V5))
    }

    /// Hands an upgrade request to the runtime's streaming server as it is and, once
    /// that switched protocols, copies bytes between the two connections.
    async fn pass_through(&self, mut request: Request<Incoming>, url: &str) -> Response<Body> {
        let mut headers = request.headers().clone();
        headers.remove(CONTENT_LENGTH);
        headers.remove(TRANSFER_ENCODING);
        match upstream::request(&*self.runtime_route, url, request.method().clone(), headers).await
        {
            Ok(Answer::Upgraded(headers, runtime)) => {
                let route = request.uri().path().to_owned();
                let client = hyper::upgrade::on(&mut request);
                let idle = self.settings.stream_idle_timeout;
                supervision::spawn_watched(STREAM_TASK, route, async move {
                    if let Ok(client) = client.await {
                        splice(TokioIo::new(client), runtime, idle).await;
                    }
                });
                switching(headers)
            }
            Ok(Answer::Refused(status, headers, body)) => refusal(status, headers, body),
            Err(error) => text(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
        }
    }

    async fn port_forward(
        &self,
        [namespace, pod]: [&str; 2],
        uid: Option<&str>,
        mut request: Request<Incoming>,
    ) -> Response<Body> {
        let headers = request.headers();
        let over_websocket = websocket::is_upgrade(headers, "websocket");
        let tunnelled: Vec<String> = if over_websocket {
            tunnel::offered(websocket::offered_protocols(headers))
                .into_iter()
                .map(str::to_owned)
                .collect()
        } else {
            Vec::new()
        };
        let ports = if over_websocket && tunnelled.is_empty() {
            match port_query(request.uri().query()) {
                Ok(ports) => ports,
                Err(message) => return text(StatusCode::BAD_REQUEST, message),
            }
        } else {
            Vec::new()
        };
        let Some(pod_uid) = self.host.pod_uid(namespace, pod) else {
            return text(StatusCode::NOT_FOUND, "pod does not exist");
        };
        if uid.is_some_and(|uid| uid != pod_uid) {
            return text(StatusCode::NOT_FOUND, "pod not found");
        }
        let Some(pod_sandbox_id) = self.host.sandbox(namespace, pod) else {
            return text(
                StatusCode::INTERNAL_SERVER_ERROR,
                "pod has no running sandbox",
            );
        };
        let call = v1::PortForwardRequest {
            pod_sandbox_id,
            port: ports,
        };
        let url = match self.runtime.port_forward(call).await {
            Ok(url) => url,
            Err(error) => return text(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
        };
        if tunnelled.is_empty() {
            return self.pass_through(request, &url).await;
        }
        let key = match websocket::accept_key(headers) {
            Ok(key) => key,
            Err(message) => return text(StatusCode::BAD_REQUEST, message),
        };
        let offered: Vec<&str> = tunnelled.iter().map(String::as_str).collect();
        let ask = upstream::spdy_headers(&offered);
        match upstream::request(&*self.runtime_route, &url, Method::POST, ask).await {
            Ok(Answer::Upgraded(answer, runtime)) => {
                if !websocket::is_upgrade(&answer, upstream::SPDY_31) {
                    return text(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "unable to upgrade: missing upgrade headers in response",
                    );
                }
                let protocol = answer
                    .get(upstream::STREAM_PROTOCOL)
                    .and_then(|protocol| protocol.to_str().ok())
                    .map(|protocol| format!("{}{}", tunnel::PROTOCOL_PREFIX, protocol.trim()));
                let route = request.uri().path().to_owned();
                let client = hyper::upgrade::on(&mut request);
                let idle = self.settings.stream_idle_timeout;
                supervision::spawn_watched(STREAM_TASK, route, async move {
                    if let Ok(client) = client.await {
                        tunnel::tunnel(TokioIo::new(client), runtime, idle).await;
                    }
                });
                websocket_accept(&key, protocol.as_deref())
            }
            Ok(Answer::Refused(status, headers, body)) => refusal(status, headers, body),
            Err(error) => text(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
        }
    }
}

fn now() -> Timestamp {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX);
    Timestamp::from_second(seconds).unwrap_or(Timestamp::MAX)
}

/// Opens a container log after making sure that it lies below `logs_dir` once every
/// symbolic link is resolved.
async fn open_log(logs_dir: &Path, path: &Path) -> Result<tokio::fs::File, String> {
    let resolved = tokio::fs::canonicalize(path)
        .await
        .map_err(|e| format!("failed to resolve log path {}: {e}", path.display()))?;
    let root = tokio::fs::canonicalize(logs_dir).await.map_err(|e| {
        format!(
            "failed to resolve log directory {}: {e}",
            logs_dir.display()
        )
    })?;
    if !resolved.starts_with(&root) {
        return Err(format!(
            "log path {} is outside {}",
            path.display(),
            root.display()
        ));
    }
    tokio::fs::File::open(&resolved)
        .await
        .map_err(|e| format!("failed to open log file {}: {e}", path.display()))
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    #[test]
    fn one_address_holds_only_its_share_of_handshakes() {
        let handshakes = Handshakes::default();
        let (noisy, other) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let mut held: Vec<_> = (0..MAX_HANDSHAKES_PER_ADDRESS)
            .map(|_| handshakes.begin(noisy).unwrap())
            .collect();
        assert!(handshakes.begin(noisy).is_none());
        assert!(handshakes.begin(other).is_some());
        held.pop();
        assert!(handshakes.begin(noisy).is_some());
        drop(held);
        assert!(handshakes.0.lock().unwrap().is_empty());
    }
}
