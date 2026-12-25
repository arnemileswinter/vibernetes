//! The HTTPS listener: accepts connections up to a bound, terminates TLS,
//! and hands HTTP/2 and HTTP/1.1 requests to a [`Handler`].

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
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
    _permit: OwnedSemaphorePermit,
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
}

/// Bounds of the listener. Everything a peer can make the server hold
/// before it is authenticated is limited here.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Open connections, handshakes included. Further peers wait in the accept queue.
    pub max_connections: usize,
    pub handshake_timeout: Duration,
    /// Time allowed for the header block of an HTTP/1.1 request.
    pub header_read_timeout: Duration,
    /// Header block size, both protocols.
    pub max_header_bytes: u32,
    pub max_concurrent_streams: u32,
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
            handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(32),
            max_header_bytes: 64 * 1024,
            max_concurrent_streams: 100,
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
    let max_connections =
        u32::try_from(limits.max_connections).unwrap_or(Semaphore::MAX_PERMITS as u32);
    let permits = Arc::new(Semaphore::new(max_connections as usize));
    let acceptor = TlsAcceptor::from(tls.config());
    let (phase, phases) = watch::channel(Phase::Serving);
    let limits = Arc::new(limits);
    let mut shutdown = pin!(shutdown);

    loop {
        let permit = tokio::select! {
            () = &mut shutdown => break,
            permit = permits.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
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
        let connection = Connection {
            acceptor: acceptor.clone(),
            tls: tls.clone(),
            limits: limits.clone(),
            handler: handler.clone(),
            phases: phases.clone(),
        };
        tokio::spawn(connection.run(stream, remote_addr, permit));
    }

    drop(listener);
    let _ = phase.send(Phase::Draining);
    // Every connection holds one permit until its last user is gone.
    if timeout(limits.shutdown_grace, permits.acquire_many(max_connections))
        .await
        .is_err()
    {
        let _ = phase.send(Phase::Closed);
    }
    Ok(())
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

/// Drives a hyper connection; `drain` is its `graceful_shutdown`.
async fn drive<C: Future<Output = hyper::Result<()>>>(
    connection: C,
    drain: impl FnOnce(Pin<&mut C>),
    mut phases: watch::Receiver<Phase>,
) -> hyper::Result<()> {
    let mut connection = pin!(connection);
    tokio::select! {
        result = connection.as_mut() => return result,
        _ = phases.wait_for(|phase| *phase >= Phase::Draining) => {}
    }
    drain(connection.as_mut());
    tokio::select! {
        result = connection.as_mut() => result,
        _ = phases.wait_for(|phase| *phase == Phase::Closed) => Ok(()),
    }
}

/// Ends the task with the future that waits for it, as an inline call would.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs the handler in a task of its own, so that a panic in it costs this request a
/// 500 and nothing else: the connection, the listener and the process go on.
async fn contained<H: Handler>(
    handler: Arc<H>,
    request: Request<Incoming>,
    info: Arc<ConnectionInfo>,
) -> Response<Body> {
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let mut task = AbortOnDrop(tokio::spawn(async move {
        handler.handle(request, info).await
    }));
    match (&mut task.0).await {
        Ok(response) => response,
        Err(error) => {
            if error.is_panic() {
                crate::metrics::panicked("request");
                tracing::error!(%method, %path, %error, "request handler panicked");
            }
            let mut response = Response::new(full(
                r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Internal error occurred: the request handler failed","reason":"InternalError","code":500}"#,
            ));
            *response.status_mut() = http::StatusCode::INTERNAL_SERVER_ERROR;
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            response
        }
    }
}

impl<H: Handler> Connection<H> {
    async fn run(self, stream: TcpStream, remote_addr: SocketAddr, permit: OwnedSemaphorePermit) {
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
            _permit: permit,
        });
        let handler = self.handler;
        let service = service_fn(move |request: Request<Incoming>| {
            let handler = handler.clone();
            let info = info.clone();
            async move { Ok::<_, Infallible>(contained(handler, request, info).await) }
        });
        let io = TokioIo::new(stream);
        let limits = &self.limits;
        let max_header_bytes = usize::try_from(limits.max_header_bytes).unwrap_or(usize::MAX);
        let result = if is_h2 {
            let connection = http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .max_concurrent_streams(limits.max_concurrent_streams)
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
            )
            .await
        };
        if let Err(error) = result {
            tracing::debug!(%remote_addr, %error, "connection ended with error");
        }
    }
}
