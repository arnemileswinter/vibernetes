//! The HTTPS listener: accepts connections, sheds those beyond its bounds, terminates TLS,
//! and hands HTTP/2 and HTTP/1.1 requests to a [`Handler`].

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr};
use std::os::fd::AsFd;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, LengthLimitError, Limited};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::server::Acceptor;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use v8s_api::connections::{Bounds, Crowded, Gate, Place, party};

use crate::authn::{UNAUTHENTICATED_GROUP, UserInfo};
use crate::metrics::{Closed, connection_closed};
use crate::tls::{ClientAuthority, PeerCertificate, Tls};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;

pub use v8s_api::value::MAX_REQUEST_BODY;

pub fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

pub fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed()
}

/// `body`, failing when it has not ended by `deadline`: for a response somebody else
/// writes and that is not meant to stay open.
pub fn ending_by(body: Body, deadline: tokio::time::Instant) -> Body {
    Deadline {
        body,
        expiry: Box::pin(tokio::time::sleep_until(deadline)),
    }
    .boxed()
}

struct Deadline {
    body: Body,
    expiry: Pin<Box<tokio::time::Sleep>>,
}

impl hyper::body::Body for Deadline {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.expiry.as_mut().poll(context).is_ready() {
            let late = "the response did not end within the allotted timeout";
            return Poll::Ready(Some(Err(late.into())));
        }
        Pin::new(&mut self.body).poll_frame(context)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

#[derive(Debug, Error)]
pub enum BodyError {
    #[error("request body exceeds {0} bytes")]
    TooLarge(usize),
    #[error("reading request body: {0}")]
    Read(BoxError),
}

/// Collects a request body, refusing more than `limit` bytes without buffering them.
pub async fn read_body<B>(body: B, limit: usize) -> Result<Bytes, BodyError>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(e) if e.is::<LengthLimitError>() => Err(BodyError::TooLarge(limit)),
        Err(e) => Err(BodyError::Read(e)),
    }
}

/// The byte stream of a connection that left HTTP through an upgrade.
pub type Upgraded = TokioIo<hyper::upgrade::Upgraded>;

/// Takes over the connection of an HTTP/1.1 `Upgrade` request, the transport
/// client-go uses for exec, attach and port-forward (its WebSocket dialer
/// offers only `http/1.1`). Call this, then answer `101 Switching Protocols`
/// with the `Connection` and `Upgrade` headers; the future resolves once that
/// response is written. Keep the [`ConnectionInfo`] alive alongside the
/// stream so that it still counts against the connection limit.
pub fn on_upgrade(
    request: &mut Request<Incoming>,
) -> impl Future<Output = Result<Upgraded, hyper::Error>> + Send + 'static {
    let upgrade = hyper::upgrade::on(request);
    async move { upgrade.await.map(TokioIo::new) }
}

/// What is known about the connection a request arrived on.
#[derive(Debug)]
pub struct ConnectionInfo {
    pub remote_addr: SocketAddr,
    pub peer_certificate: Option<PeerCertificate>,
    phases: watch::Receiver<Phase>,
    place: Place,
    /// Whether a request was authenticated, or none needs to be: the peer is local.
    known: AtomicBool,
    /// Requests answered 401 while that was not so.
    refused: AtomicU32,
}

/// Groups of the identities of a node: of its agent, and of its service proxy and pod
/// network.
const NODE_GROUPS: [&str; 2] = ["system:nodes", "system:node-networks"];

/// Has a connection count for a user of these groups.
pub(crate) fn count(place: &Place, user: &str, groups: &[String]) -> Result<(), Crowded> {
    let is_node = groups.iter().any(|group| NODE_GROUPS.contains(&&**group));
    place.prove(party(user), is_node)
}

/// Has a connection count for whom the certificate of its peer names. Whether that is
/// still so, its first request shows.
fn certify(place: &Place, certificate: &PeerCertificate) {
    if certificate.authority != ClientAuthority::Cluster {
        return;
    }
    if let Some(name) = certificate.common_name.as_deref()
        && !name.is_empty()
        && let Err(error) = count(place, name, &certificate.organizations)
    {
        tracing::debug!(name, %error, "no place for a client with a certificate yet");
    }
}

impl ConnectionInfo {
    /// Has the connection count for `user`, whom a request on it was authenticated as. The
    /// first one decides. The anonymous user proves nothing.
    ///
    /// # Errors
    /// There is no place for one more connection of this user.
    pub fn prove(&self, user: &UserInfo) -> Result<(), Crowded> {
        let is_anonymous = user
            .groups
            .iter()
            .any(|group| group == UNAUTHENTICATED_GROUP);
        if is_anonymous || self.known.swap(true, Ordering::Relaxed) {
            return Ok(());
        }
        let counted = count(&self.place, &user.name, &user.groups);
        if counted.is_err() {
            self.known.store(false, Ordering::Relaxed);
        }
        counted
    }

    /// Whether the client has had its chance: one that has yet to fetch its token learns
    /// that from a 401 and may come back with it on the same connection. One whose
    /// certificate is refused has nothing better.
    fn is_refused(&self, status: http::StatusCode) -> bool {
        status == http::StatusCode::UNAUTHORIZED
            && !self.known.load(Ordering::Relaxed)
            && (self.place.is_proven() || self.refused.fetch_add(1, Ordering::Relaxed) > 0)
    }

    /// Ends the connection, whatever is still being sent on it.
    pub fn end(&self) {
        self.place.end();
    }

    /// Resolves when the server stops serving. A response without an end of its own, a
    /// watch, finishes on it, so that the client sees a complete stream and not a reset.
    pub async fn draining(&self) {
        let mut phases = self.phases.clone();
        // A sender that is gone means the same: nobody serves any more.
        let _ = phases.wait_for(|phase| *phase >= Phase::Draining).await;
    }
}

pub trait Handler: Send + Sync + 'static {
    fn handle(
        &self,
        request: Request<Incoming>,
        connection: Arc<ConnectionInfo>,
    ) -> impl Future<Output = Response<Body>> + Send;

    /// How long the client of `request` waits for its answer, when the request is one
    /// that must not be dropped half way: at that time the client is answered 504, the
    /// handler is told so through the [`Answered`] among the request's extensions, and
    /// it goes on to its end without a client. `None` for a request that is dropped
    /// with its client or bounds itself.
    fn deadline(&self, _request: &Request<Incoming>) -> Option<Duration> {
        None
    }

    /// Whether `request` stays open by design, so that a server that stops does not wait
    /// for its end.
    fn is_long_running(&self, _request: &Request<Incoming>) -> bool {
        false
    }
}

/// Tells a handler that its client has been answered in its place, or has gone.
#[derive(Debug, Clone, Default)]
pub struct Answered(Arc<Notify>);

impl Answered {
    /// Resolves once the client waits no longer.
    pub async fn wait(&self) {
        self.0.notified().await;
    }

    /// What `work` gives, unless the client stops waiting or `limit` passes before: then
    /// the work ends there.
    pub async fn while_waited<F: Future>(&self, limit: Duration, work: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            done = timeout(limit, work) => done.ok(),
            () = self.wait() => None,
        }
    }

    fn tell(&self) {
        self.0.notify_one();
    }
}

/// Bounds of the listener. Everything a peer can make the server hold
/// before it is authenticated is limited here.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Open connections, handshakes included. The local peers are the components on this
    /// machine, which still reach the server when it is full.
    pub connections: Bounds,
    /// A connection without a request in flight for this long is closed.
    pub idle_timeout: Duration,
    /// The same for one on which no request was authenticated yet.
    pub unproven_idle_timeout: Duration,
    pub handshake_timeout: Duration,
    /// Time allowed for the header block of an HTTP/1.1 request.
    pub header_read_timeout: Duration,
    /// Header block size, both protocols.
    pub max_header_bytes: u32,
    pub max_concurrent_streams: u32,
    /// HTTP/2 streams a peer reset before they were handed to the handler; more
    /// close the connection (rapid reset).
    pub max_pending_reset_streams: usize,
    /// HTTP/2 streams this server reset for a peer's protocol errors; more close
    /// the connection.
    pub max_error_reset_streams: usize,
    /// HTTP/2 flow-control window per stream: unread request body the server buffers.
    pub stream_window: u32,
    pub connection_window: u32,
    /// Response bytes buffered per HTTP/2 stream before the producer is paused.
    pub max_send_buffer: usize,
    /// Idle HTTP/2 connections are pinged at this interval and dropped
    /// when the answer takes longer than `keep_alive_timeout`.
    pub keep_alive_interval: Duration,
    pub keep_alive_timeout: Duration,
    /// How long in-flight requests may finish after shutdown is requested, except for
    /// those that are long-running.
    pub shutdown_grace: Duration,
    /// How long connections get to end by themselves when no other request is in flight
    /// after shutdown is requested: the streams that end then are written out.
    pub farewell: Duration,
}

/// A node has three connections: two places of `proven` and one of `reserved`.
const PROVEN_PER_NODE: usize = 2;
const RESERVED_PER_NODE: usize = 1;
/// The nodes there are places for on any machine, other clients aside.
pub const LEAST_NODES: usize = 256;
/// Memory to have for each node, so that the least fit in 2 GiB. An idle connection takes
/// about 50 KiB, one that sends a body up to [`Limits::connection_window`] besides.
const MEMORY_PER_NODE: usize = 8 * 1024 * 1024;
/// Open files for each node: for a connection its socket, the duplicate that ends it, and
/// the socket to a kubelet or a backend that an upgraded one is relayed to.
const FILES_PER_NODE: usize = 3 * (PROVEN_PER_NODE + RESERVED_PER_NODE);

/// The nodes a server that may use `memory` has places for.
#[must_use]
pub fn nodes(memory: usize) -> usize {
    (memory / MEMORY_PER_NODE).max(LEAST_NODES)
}

impl Limits {
    /// The defaults, with places for clients that proved who they are in proportion to the
    /// `memory` the server may use, but for no more of them than it has `spare_files` for:
    /// those it may open beside what a server with the default places needs.
    #[must_use]
    pub fn sized(memory: usize, spare_files: usize) -> Self {
        let more = nodes(memory)
            .saturating_sub(LEAST_NODES)
            .min(spare_files / FILES_PER_NODE);
        let mut limits = Self::default();
        limits.connections.proven += more * PROVEN_PER_NODE;
        limits.connections.reserved += more * RESERVED_PER_NODE;
        limits
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: Bounds {
                unproven: 512,
                // Behind one address there may be a load balancer, or all pods of a node,
                // whose connections come at once when the server starts.
                unproven_per_source: 256,
                proven: LEAST_NODES * PROVEN_PER_NODE,
                reserved: LEAST_NODES * RESERVED_PER_NODE,
                local: 64,
                is_local: is_loopback,
            },
            idle_timeout: Duration::from_secs(300),
            unproven_idle_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(32),
            max_header_bytes: 64 * 1024,
            max_concurrent_streams: 100,
            max_pending_reset_streams: 20,
            max_error_reset_streams: 128,
            stream_window: 64 * 1024,
            connection_window: 1024 * 1024,
            max_send_buffer: 64 * 1024,
            keep_alive_interval: Duration::from_secs(30),
            keep_alive_timeout: Duration::from_secs(20),
            shutdown_grace: Duration::from_secs(30),
            farewell: Duration::from_secs(1),
        }
    }
}

/// Serves until `shutdown` resolves, then stops accepting, lets in-flight
/// requests finish within the grace period and closes what remains.
pub async fn serve<H: Handler>(
    listener: TcpListener,
    tls: Arc<Tls>,
    limits: Limits,
    handler: Arc<H>,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    let gate = Gate::new(limits.connections.clone());
    let (phase, phases) = watch::channel(Phase::Serving);
    let limits = Arc::new(limits);
    let (ordinary, in_flight) = watch::channel(0);
    let ordinary = Activity(ordinary);
    let mut shutdown = pin!(shutdown);

    loop {
        let (stream, remote_addr) = tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Out of descriptors or a peer that left the queue: back off, keep serving.
                    tracing::warn!(%error, "accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        // The loop never waits for room: the connection that makes it is closed at once.
        let Some(place) = admit(&gate, &stream, remote_addr.ip()) else {
            tracing::debug!(%remote_addr, "closing connection: too many connections");
            continue;
        };
        let connection = Connection {
            tls: tls.clone(),
            limits: limits.clone(),
            handler: handler.clone(),
            phases: phases.clone(),
            ordinary: ordinary.clone(),
        };
        tokio::spawn(connection.run(stream, remote_addr, place));
    }

    drop(listener);
    let _ = phase.send(Phase::Draining);
    // Every connection holds its place until its last user is gone.
    tokio::select! {
        () = gate.emptied() => return Ok(()),
        () = idle(in_flight, || limits.farewell) => {}
        () = tokio::time::sleep(limits.shutdown_grace) => {}
    }
    let _ = phase.send(Phase::Closed);
    gate.close();
    Ok(())
}

fn admit(gate: &Gate, stream: &TcpStream, peer: IpAddr) -> Option<Place> {
    // Shut down from here, the socket ends whatever has become of the connection: a
    // handshake, HTTP, or the stream of an upgrade.
    let socket = stream.as_fd().try_clone_to_owned().ok()?;
    let socket = std::net::TcpStream::from(socket);
    gate.admit(peer, move || {
        let _ = socket.shutdown(Shutdown::Both);
    })
}

fn is_loopback(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Counts the requests of a connection that are not finished: the handler has
/// not answered, or the response body is not written out.
#[derive(Debug, Clone)]
struct Activity(watch::Sender<usize>);

#[derive(Debug)]
struct Busy(watch::Sender<usize>);

impl Activity {
    fn begin(&self) -> Busy {
        self.0.send_modify(|open| *open += 1);
        Busy(self.0.clone())
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.send_modify(|open| *open = open.saturating_sub(1));
    }
}

/// Resolves once no request was in flight for `limit`, which is asked when the last ended.
async fn idle(mut open: watch::Receiver<usize>, limit: impl Fn() -> Duration) {
    loop {
        let quiet = *open.borrow_and_update() == 0;
        let changed = if quiet {
            match timeout(limit(), open.changed()).await {
                Ok(changed) => changed,
                Err(_) => return,
            }
        } else {
            open.changed().await
        };
        if changed.is_err() {
            return std::future::pending().await;
        }
    }
}

/// A response body that keeps its request counted until it is written out.
struct Counted {
    inner: Body,
    _busy: [Option<Busy>; 2],
}

impl hyper::body::Body for Counted {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        hyper::body::Body::poll_frame(Pin::new(&mut self.inner), cx)
    }

    fn is_end_stream(&self) -> bool {
        hyper::body::Body::is_end_stream(&self.inner)
    }

    fn size_hint(&self) -> SizeHint {
        hyper::body::Body::size_hint(&self.inner)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    Serving,
    /// Finish requests in flight, accept no new ones.
    Draining,
    /// Drop connections.
    Closed,
}

struct Connection<H> {
    tls: Arc<Tls>,
    limits: Arc<Limits>,
    handler: Arc<H>,
    phases: watch::Receiver<Phase>,
    /// The requests of all connections that a server that stops waits for.
    ordinary: Activity,
}

/// Drives a hyper connection; `drain` is its `graceful_shutdown`, called when
/// the server drains or `ends` says that the connection is to end.
async fn drive<C: Future<Output = hyper::Result<()>>>(
    connection: C,
    drain: impl FnOnce(Pin<&mut C>),
    mut phases: watch::Receiver<Phase>,
    ends: impl Future<Output = ()>,
) -> hyper::Result<()> {
    let mut connection = pin!(connection);
    tokio::select! {
        result = connection.as_mut() => return result,
        _ = phases.wait_for(|phase| *phase >= Phase::Draining) => {}
        () = ends => {}
    }
    drain(connection.as_mut());
    tokio::select! {
        result = connection.as_mut() => result,
        _ = phases.wait_for(|phase| *phase == Phase::Closed) => Ok(()),
    }
}

/// Ends the task of a read with the future that waits for it, as an inline call would.
/// A write goes on when its client has gone: stopping it between two of its steps
/// would leave them half done.
struct AbortOnDrop<T> {
    task: tokio::task::JoinHandle<T>,
    read: bool,
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if self.read {
            self.task.abort();
        }
    }
}

struct TellOnDrop(Answered);

impl Drop for TellOnDrop {
    fn drop(&mut self) {
        self.0.tell();
    }
}

/// Runs the handler in a task of its own, so that a panic in it costs this request a
/// 500 and nothing else: the connection, the listener and the process go on.
async fn contained<H: Handler>(
    handler: Arc<H>,
    mut request: Request<Incoming>,
    info: Arc<ConnectionInfo>,
    busy: Option<Busy>,
) -> Response<Body> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let read = method == http::Method::GET || method == http::Method::HEAD;
    let deadline = handler.deadline(&request);
    // Told when this future ends, by its answer or with a client that went away: a
    // handler that goes on from there does so on its own account.
    let answered = Answered::default();
    request.extensions_mut().insert(answered.clone());
    let _answered = TellOnDrop(answered);
    let mut task = AbortOnDrop {
        task: tokio::spawn(async move {
            let _busy = busy;
            handler.handle(request, info).await
        }),
        read,
    };
    let joined = match deadline {
        None => (&mut task.task).await,
        Some(deadline) => match timeout(deadline, &mut task.task).await {
            Ok(joined) => joined,
            Err(_) => return failure(http::StatusCode::GATEWAY_TIMEOUT, TIMED_OUT),
        },
    };
    match joined {
        Ok(response) => response,
        Err(error) => {
            if error.is_panic() {
                crate::metrics::panicked("request");
                tracing::error!(%method, %path, %error, "request handler panicked");
            }
            failure(http::StatusCode::INTERNAL_SERVER_ERROR, HANDLER_FAILED)
        }
    }
}

const HANDLER_FAILED: &str = r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Internal error occurred: the request handler failed","reason":"InternalError","code":500}"#;
const TIMED_OUT: &str = r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Timeout: request did not complete within the allotted timeout","reason":"Timeout","details":{},"code":504}"#;

fn failure(code: http::StatusCode, status: &'static str) -> Response<Body> {
    let mut response = Response::new(full(status));
    *response.status_mut() = code;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    response
}

impl<H: Handler> Connection<H> {
    async fn run(self, stream: TcpStream, remote_addr: SocketAddr, place: Place) {
        let _ = stream.set_nodelay(true);
        let handshake = async {
            let hello = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
            place.greeted();
            hello.into_stream(self.tls.config()).await
        };
        let stream = match timeout(self.limits.handshake_timeout, handshake).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                tracing::debug!(%remote_addr, %error, "TLS handshake failed");
                return;
            }
            Err(_) => {
                connection_closed(Closed::Handshake);
                tracing::debug!(%remote_addr, "closing connection: no TLS handshake in time");
                return;
            }
        };
        let (_, session) = stream.get_ref();
        let is_h2 = session.alpn_protocol() == Some(b"h2");
        let chain = session.peer_certificates().unwrap_or_default();
        let peer_certificate = match self.tls.identify(chain, SystemTime::now()) {
            Ok(peer) => peer,
            Err(error) => {
                tracing::info!(%remote_addr, %error, "closing connection: unreadable client certificate");
                return;
            }
        };
        let is_local = place.is_proven();
        if let Some(certificate) = &peer_certificate {
            certify(&place, certificate);
        }
        let info = Arc::new(ConnectionInfo {
            remote_addr,
            peer_certificate,
            phases: self.phases.clone(),
            place,
            known: AtomicBool::new(is_local),
            refused: AtomicU32::new(0),
        });
        let (activity, open) = watch::channel(0);
        let activity = Activity(activity);
        let refused = Arc::new(Notify::new());
        let ends = {
            let (info, limits, refused) = (info.clone(), self.limits.clone(), refused.clone());
            async move {
                let limit = || {
                    if info.known.load(Ordering::Relaxed) {
                        limits.idle_timeout
                    } else {
                        limits.unproven_idle_timeout
                    }
                };
                tokio::select! {
                    () = idle(open, limit) => {
                        if !info.known.load(Ordering::Relaxed) {
                            connection_closed(Closed::Unproven);
                            tracing::debug!(%remote_addr, "closing connection: silent, and no request on it was authenticated");
                        }
                    }
                    () = refused.notified() => {}
                }
            }
        };
        let (handler, ordinary) = (self.handler, self.ordinary);
        let service = service_fn(move |request: Request<Incoming>| {
            let handler = handler.clone();
            let (info, refused) = (info.clone(), refused.clone());
            let is_ordinary = !handler.is_long_running(&request);
            let waited_for = || is_ordinary.then(|| ordinary.begin());
            // The work on a write may outlast its answer.
            let (working, busy) = (waited_for(), [Some(activity.begin()), waited_for()]);
            async move {
                let response = contained(handler, request, info.clone(), working).await;
                if info.is_refused(response.status()) {
                    refused.notify_one();
                }
                let response = response.map(|inner| {
                    let counted = Counted { inner, _busy: busy };
                    BoxBody::new(counted)
                });
                Ok::<_, Infallible>(response)
            }
        });
        let io = TokioIo::new(stream);
        let limits = &self.limits;
        let max_header_bytes = usize::try_from(limits.max_header_bytes).unwrap_or(usize::MAX);
        let result = if is_h2 {
            let connection = http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .max_concurrent_streams(limits.max_concurrent_streams)
                .max_pending_accept_reset_streams(limits.max_pending_reset_streams)
                .max_local_error_reset_streams(limits.max_error_reset_streams)
                .initial_stream_window_size(limits.stream_window)
                .initial_connection_window_size(limits.connection_window)
                .adaptive_window(false)
                .max_header_list_size(limits.max_header_bytes)
                .max_send_buf_size(limits.max_send_buffer)
                .keep_alive_interval(limits.keep_alive_interval)
                .keep_alive_timeout(limits.keep_alive_timeout)
                .serve_connection(io, service);
            drive(
                connection,
                http2::Connection::graceful_shutdown,
                self.phases,
                ends,
            )
            .await
        } else {
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_read_timeout)
                .max_header_size(max_header_bytes)
                .max_buf_size(max_header_bytes.max(8192))
                .serve_connection(io, service)
                .with_upgrades();
            drive(
                connection,
                http1::UpgradeableConnection::graceful_shutdown,
                self.phases,
                ends,
            )
            .await
        };
        if let Err(error) = result {
            tracing::debug!(%remote_addr, %error, "connection ended with error");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn idle_is_measured_from_the_last_request() {
        let (sender, open) = watch::channel(0);
        let activity = Activity(sender);
        let mut idle = pin!(idle(open, || Duration::from_secs(10)));
        let busy = activity.begin();
        assert!(timeout(Duration::from_secs(60), &mut idle).await.is_err());
        drop(busy);
        assert!(timeout(Duration::from_secs(9), &mut idle).await.is_err());
        drop(activity.begin());
        assert!(timeout(Duration::from_secs(9), &mut idle).await.is_err());
        assert!(timeout(Duration::from_secs(2), &mut idle).await.is_ok());
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;

    const GIB: usize = 1024 * 1024 * 1024;
    /// What the unit's limit of open files leaves.
    const SPARE: usize = 1_048_576 - 8192;

    fn places(memory: usize, spare_files: usize) -> (usize, usize) {
        let bounds = Limits::sized(memory, spare_files).connections;
        (bounds.proven, bounds.reserved)
    }

    #[test]
    fn places_grow_with_the_memory_from_2_gib_on() {
        assert_eq!(places(0, SPARE), (512, 256));
        assert_eq!(places(GIB / 2, SPARE), (512, 256));
        assert_eq!(places(2 * GIB, SPARE), (512, 256));
        assert_eq!(places(16 * GIB, SPARE), (4096, 2048));
        assert_eq!(places(256 * GIB, SPARE), (65_536, 32_768));
    }

    #[test]
    fn places_end_with_the_open_files() {
        assert_eq!(places(256 * GIB, 0), (512, 256));
        assert_eq!(places(256 * GIB, 9000), (2512, 1256));
        let (proven, reserved) = places(usize::MAX, SPARE);
        assert!((proven + reserved - 768) * 3 <= SPARE);
        assert!((proven + reserved - 768) * 3 > SPARE - FILES_PER_NODE);
    }

    #[test]
    fn places_of_everybody_else_stay_as_they_are() {
        let default = Limits::default();
        let large = Limits::sized(256 * GIB, SPARE);
        assert_eq!(large.connections.unproven, 512);
        assert_eq!(large.connections.unproven_per_source, 256);
        assert_eq!(large.connections.local, 64);
        assert_eq!(large.unproven_idle_timeout, default.unproven_idle_timeout);
        assert_eq!(large.max_concurrent_streams, default.max_concurrent_streams);
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    /// A body nobody ever finishes.
    struct Stalled;

    impl hyper::body::Body for Stalled {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn work_ends_with_who_waits_for_it() {
        let limit = Duration::from_secs(60);
        let answered = Answered::default();
        assert_eq!(answered.while_waited(limit, async { 1 }).await, Some(1));
        let begun = tokio::time::Instant::now();
        let endless = std::future::pending::<()>;
        assert_eq!(answered.while_waited(limit, endless()).await, None);
        assert_eq!(begun.elapsed().as_secs(), 60);
        answered.tell();
        assert_eq!(answered.while_waited(limit, endless()).await, None);
        assert_eq!(begun.elapsed().as_secs(), 60);
    }

    #[tokio::test(start_paused = true)]
    async fn body_that_does_not_end_in_time_fails() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let done = ending_by(full("all of it"), deadline);
        assert_eq!(read_body(done, 64).await.unwrap(), "all of it");

        let began = tokio::time::Instant::now();
        let read = read_body(ending_by(Stalled.boxed(), deadline), 64).await;
        assert!(matches!(read, Err(BodyError::Read(_))), "{read:?}");
        assert_eq!(began.elapsed(), Duration::from_secs(60));
    }
}
