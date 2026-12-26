//! One HTTP/2 connection to the API server, and the pacing of attempts to open it.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio::sync::OwnedMutexGuard;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;

use crate::config::Server;

pub(crate) type Sender = http2::SendRequest<Full<Bytes>>;

/// Time allowed for name resolution, TCP, TLS and the HTTP/2 preface together. A server
/// short of CPU needs seconds for it, and one that is gone holds up no other.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// The head start each server has over the next one in the list.
const DIAL_STAGGER: Duration = Duration::from_millis(250);

/// Response bytes the server may send on one stream before the consumer has read them.
const STREAM_WINDOW: u32 = 256 * 1024;
/// The same across all streams: the most unread response data the connection ever buffers.
const CONNECTION_WINDOW: u32 = 1024 * 1024;
const MAX_FRAME: u32 = 16 * 1024;
/// Response header block size.
const MAX_HEADER_LIST: u32 = 64 * 1024;
/// Request bytes buffered per stream while the server's window is closed.
const MAX_SEND_BUFFER: usize = 64 * 1024;
/// A silent connection is pinged at this interval and given up when the answer takes
/// longer than the timeout, so that a dead peer or path is noticed without traffic.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(15);

const BACKOFF_BASE: Duration = Duration::from_millis(250);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub(crate) enum DialError {
    #[error("connecting to {0}: {1}")]
    Connect(String, io::Error),
    #[error("connecting to {0}: timed out, {1}")]
    Timeout(String, &'static str),
    #[error("no API server is known")]
    NoServer,
    #[error("server {0} does not speak HTTP/2")]
    NoHttp2(String),
    #[error("HTTP/2 handshake with {0}: {1}")]
    Handshake(String, hyper::Error),
}

/// The addresses a client dials now. Several names may lead to one server, and one that is
/// slow to shake hands is not helped by being asked to do it more than once at a time.
#[derive(Default)]
pub(crate) struct Dials(Mutex<BTreeMap<SocketAddr, Arc<tokio::sync::Mutex<()>>>>);

impl Dials {
    /// Waits until nobody else dials the address.
    async fn turn(&self, address: SocketAddr) -> OwnedMutexGuard<()> {
        let turn = {
            let mut turns = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            turns.retain(|_, turn| Arc::strong_count(turn) > 1);
            turns.entry(address).or_default().clone()
        };
        turn.lock_owned().await
    }
}

/// An open connection, and where it leads.
pub(crate) struct Dialed {
    pub sender: Sender,
    pub address: SocketAddr,
}

/// Connects to the first of `servers` that completes the handshake. They are tried at
/// once, each a moment after the one before it, so that one that does not answer costs
/// the others nothing.
pub(crate) async fn dial_any(
    servers: Vec<Server>,
    tls: &Arc<ClientConfig>,
    dials: &Arc<Dials>,
) -> Result<(Dialed, Server), DialError> {
    let mut attempts = tokio::task::JoinSet::new();
    for (place, server) in servers.into_iter().enumerate() {
        let (tls, dials) = (tls.clone(), dials.clone());
        let head_start = DIAL_STAGGER.saturating_mul(u32::try_from(place).unwrap_or(u32::MAX));
        attempts.spawn(async move {
            tokio::time::sleep(head_start).await;
            let began = Instant::now();
            let dialed = dial(&server, tls, &dials).await;
            (server, began.elapsed(), dialed)
        });
    }
    let mut failed = DialError::NoServer;
    while let Some(attempt) = attempts.join_next().await {
        match attempt {
            // The turn ends after the attempts that wait for it.
            Ok((server, _, Ok((dialed, _turn)))) => {
                attempts.abort_all();
                return Ok((dialed, server));
            }
            Ok((_, took, Err(error))) => {
                tracing::info!(%error, ?took, "API server not reached");
                failed = error;
            }
            Err(_) => {}
        }
    }
    Err(failed)
}

async fn dial(
    server: &Server,
    tls: Arc<ClientConfig>,
    dials: &Dials,
) -> Result<(Dialed, OwnedMutexGuard<()>), DialError> {
    let step = Mutex::new("resolving its name");
    let at = |now| *step.lock().unwrap_or_else(PoisonError::into_inner) = now;
    let refused = |error| DialError::Connect(server.authority.clone(), error);
    let open = async {
        let addresses = tokio::net::lookup_host((server.host.as_str(), server.port))
            .await
            .map_err(refused)?;
        let mut last = io::Error::new(io::ErrorKind::NotFound, "its name has no address");
        for address in addresses {
            at("waiting for another attempt at its address");
            let turn = dials.turn(address).await;
            at("connecting");
            match TcpStream::connect(address).await {
                Ok(tcp) => {
                    at("in the TLS handshake");
                    let sender = shake_hands(server, tls, tcp).await?;
                    return Ok((Dialed { sender, address }, turn));
                }
                Err(error) => last = error,
            }
        }
        Err(refused(last))
    };
    let opened = tokio::time::timeout(DIAL_TIMEOUT, open).await;
    opened.unwrap_or_else(|_| {
        let step = *step.lock().unwrap_or_else(PoisonError::into_inner);
        Err(DialError::Timeout(server.authority.clone(), step))
    })
}

async fn shake_hands(
    server: &Server,
    tls: Arc<ClientConfig>,
    tcp: TcpStream,
) -> Result<Sender, DialError> {
    let authority = || server.authority.clone();
    tcp.set_nodelay(true)
        .map_err(|e| DialError::Connect(authority(), e))?;
    let stream = TlsConnector::from(tls)
        .connect(server.tls_name.clone(), tcp)
        .await
        .map_err(|e| DialError::Connect(authority(), e))?;
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(DialError::NoHttp2(authority()));
    }
    let (sender, connection) = http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .adaptive_window(false)
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_frame_size(MAX_FRAME)
        .max_header_list_size(MAX_HEADER_LIST)
        .max_send_buf_size(MAX_SEND_BUFFER)
        .keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
        .keep_alive_while_idle(true)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|e| DialError::Handshake(authority(), e))?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(%error, "API server connection closed");
        }
    });
    Ok(sender)
}

/// How long to wait before attempt number `failures + 1`: exponential, capped, and spread
/// over the upper half of the interval so that agents do not reconnect in step.
pub(crate) fn backoff(failures: u32) -> Duration {
    let ceiling = BACKOFF_BASE
        .saturating_mul(1u32 << failures.saturating_sub(1).min(16))
        .min(BACKOFF_MAX);
    jitter(ceiling / 2, ceiling)
}

/// A duration drawn uniformly from `[low, high]`.
pub(crate) fn jitter(low: Duration, high: Duration) -> Duration {
    let span = u64::try_from(high.saturating_sub(low).as_millis()).unwrap_or(u64::MAX);
    // Without randomness the result is merely not spread.
    let random = v8s_crypto::random::bytes::<8>().map_or(0, u64::from_ne_bytes);
    low + Duration::from_millis(random.checked_rem(span.saturating_add(1)).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_to_a_cap_and_is_spread() {
        for (failures, ceiling) in [
            (1, BACKOFF_BASE),
            (2, BACKOFF_BASE * 2),
            (4, BACKOFF_BASE * 8),
            (12, BACKOFF_MAX),
            (u32::MAX, BACKOFF_MAX),
        ] {
            let mut seen = std::collections::BTreeSet::new();
            for _ in 0..32 {
                let wait = backoff(failures);
                assert!(
                    wait >= ceiling / 2 && wait <= ceiling,
                    "{failures}: {wait:?}"
                );
                seen.insert(wait);
            }
            assert!(seen.len() > 1, "no jitter at {failures}");
        }
    }
}
