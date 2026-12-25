//! The HTTPS listener: accepts connections, sheds those beyond its bounds, terminates TLS,
//! and hands HTTP/2 and HTTP/1.1 requests to a [`Handler`].

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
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
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::tls::{PeerCertificate, Tls};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;

/// Largest request body a handler should accept, as upstream.
pub const MAX_REQUEST_BODY: usize = 3 * 1024 * 1024;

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
    _slot: Slot,
}

impl ConnectionInfo {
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
    /// Open connections, handshakes included. Further peers are closed at once.
    pub max_connections: usize,
    /// Open connections of one source address; loopback is not capped.
    pub max_connections_per_address: usize,
    /// The part of `max_connections` only loopback peers may use, so that the
    /// components on this machine still reach the server when it is full.
    pub reserved_connections: usize,
    /// A connection without a request in flight for this long is closed.
    pub idle_timeout: Duration,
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
    /// How long in-flight requests may finish after shutdown is requested.
    pub shutdown_grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 512,
            max_connections_per_address: 128,
            reserved_connections: 64,
            idle_timeout: Duration::from_secs(300),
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
    let gate = Gate::new(&limits);
    let acceptor = TlsAcceptor::from(tls.config());
    let (phase, phases) = watch::channel(Phase::Serving);
    let limits = Arc::new(limits);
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
        // The loop never waits for room: a peer beyond the bounds is closed at once.
        let Some(slot) = gate.admit(remote_addr.ip()) else {
            tracing::debug!(%remote_addr, "closing connection: too many connections");
            continue;
        };
        let connection = Connection {
            acceptor: acceptor.clone(),
            tls: tls.clone(),
            limits: limits.clone(),
            handler: handler.clone(),
            phases: phases.clone(),
        };
        tokio::spawn(connection.run(stream, remote_addr, slot));
    }

    drop(listener);
    let _ = phase.send(Phase::Draining);
    // Every connection holds one permit until its last user is gone.
    if timeout(limits.shutdown_grace, gate.emptied())
        .await
        .is_err()
    {
        let _ = phase.send(Phase::Closed);
    }
    Ok(())
}

/// Decides which connections are kept: a bound on all of them, with a part held
/// back for loopback peers, and a bound per source address.
#[derive(Debug)]
struct Gate {
    permits: Arc<Semaphore>,
    capacity: u32,
    reserved: usize,
    per_address: usize,
    addresses: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// One admitted connection; dropping it makes room.
#[derive(Debug)]
struct Slot {
    _permit: OwnedSemaphorePermit,
    _address: Option<AddressSlot>,
}

#[derive(Debug)]
struct AddressSlot {
    address: IpAddr,
    addresses: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        let mut addresses = self
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(open) = addresses.get_mut(&self.address) {
            *open -= 1;
            if *open == 0 {
                addresses.remove(&self.address);
            }
        }
    }
}

impl Gate {
    fn new(limits: &Limits) -> Self {
        let capacity =
            u32::try_from(limits.max_connections).unwrap_or(Semaphore::MAX_PERMITS as u32);
        Self {
            permits: Arc::new(Semaphore::new(capacity as usize)),
            capacity,
            reserved: limits.reserved_connections.min(capacity as usize),
            per_address: limits.max_connections_per_address,
            addresses: Arc::default(),
        }
    }

    fn admit(&self, peer: IpAddr) -> Option<Slot> {
        let local = is_loopback(peer);
        if !local && self.permits.available_permits() <= self.reserved {
            return None;
        }
        let permit = self.permits.clone().try_acquire_owned().ok()?;
        let address = if local {
            None
        } else {
            let mut addresses = self
                .addresses
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let open = addresses.entry(peer).or_insert(0);
            if *open >= self.per_address {
                if *open == 0 {
                    addresses.remove(&peer);
                }
                return None;
            }
            *open += 1;
            Some(AddressSlot {
                address: peer,
                addresses: self.addresses.clone(),
            })
        };
        Some(Slot {
            _permit: permit,
            _address: address,
        })
    }

    /// Resolves once no admitted connection is left.
    async fn emptied(&self) {
        let _ = self.permits.acquire_many(self.capacity).await;
    }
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

/// Resolves once no request was in flight for `limit`.
async fn idle(mut open: watch::Receiver<usize>, limit: Duration) {
    loop {
        let quiet = *open.borrow_and_update() == 0;
        let changed = if quiet {
            match timeout(limit, open.changed()).await {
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
    _busy: Busy,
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
    acceptor: TlsAcceptor,
    tls: Arc<Tls>,
    limits: Arc<Limits>,
    handler: Arc<H>,
    phases: watch::Receiver<Phase>,
}

/// Drives a hyper connection; `drain` is its `graceful_shutdown`, called when
/// the server drains or the connection went `idle`.
async fn drive<C: Future<Output = hyper::Result<()>>>(
    connection: C,
    drain: impl FnOnce(Pin<&mut C>),
    mut phases: watch::Receiver<Phase>,
    idle: impl Future<Output = ()>,
) -> hyper::Result<()> {
    let mut connection = pin!(connection);
    tokio::select! {
        result = connection.as_mut() => return result,
        _ = phases.wait_for(|phase| *phase >= Phase::Draining) => {}
        () = idle => {}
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
        task: tokio::spawn(async move { handler.handle(request, info).await }),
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
    async fn run(self, stream: TcpStream, remote_addr: SocketAddr, slot: Slot) {
        let _ = stream.set_nodelay(true);
        let Ok(Ok(stream)) =
            timeout(self.limits.handshake_timeout, self.acceptor.accept(stream)).await
        else {
            return;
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
        let info = Arc::new(ConnectionInfo {
            remote_addr,
            peer_certificate,
            phases: self.phases.clone(),
            _slot: slot,
        });
        let (activity, open) = watch::channel(0);
        let activity = Activity(activity);
        let idle = idle(open, self.limits.idle_timeout);
        let handler = self.handler;
        let service = service_fn(move |request: Request<Incoming>| {
            let handler = handler.clone();
            let info = info.clone();
            let busy = activity.begin();
            async move {
                let response = contained(handler, request, info).await;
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
                idle,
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
                idle,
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

    fn gate(max: usize, per_address: usize, reserved: usize) -> Gate {
        Gate::new(&Limits {
            max_connections: max,
            max_connections_per_address: per_address,
            reserved_connections: reserved,
            ..Limits::default()
        })
    }

    #[test]
    fn one_address_cannot_take_more_than_its_share() {
        let gate = gate(8, 2, 0);
        let (noisy, other) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        let first = gate.admit(noisy).unwrap();
        let _second = gate.admit(noisy).unwrap();
        assert!(gate.admit(noisy).is_none());
        assert!(gate.admit(other).is_some());
        drop(first);
        assert!(gate.admit(noisy).is_some());
    }

    #[test]
    fn the_reserve_is_left_to_loopback_peers() {
        let gate = gate(3, 8, 2);
        let (remote, local) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([127, 0, 0, 1]));
        let _held = gate.admit(remote).unwrap();
        assert!(gate.admit(remote).is_none());
        let _a = gate.admit(local).unwrap();
        let _b = gate.admit(local).unwrap();
        assert!(gate.admit(local).is_none());
        assert!(gate.addresses.lock().unwrap().contains_key(&remote));
    }

    #[test]
    fn a_closed_connection_leaves_no_trace_of_its_address() {
        let gate = gate(2, 1, 0);
        let remote = IpAddr::from([10, 0, 0, 1]);
        drop(gate.admit(remote));
        assert!(gate.addresses.lock().unwrap().is_empty());
        assert_eq!(gate.permits.available_permits(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_is_measured_from_the_last_request() {
        let (sender, open) = watch::channel(0);
        let activity = Activity(sender);
        let mut idle = pin!(idle(open, Duration::from_secs(10)));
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
