//! `/healthz` over plain HTTP on the loopback address, for checks on the node itself that
//! have no credentials. It tells that the process answers and nothing else.

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use super::server::{Body, connection_task, query_pairs, text};

/// Connections served at once.
const MAX_CONNECTIONS: usize = 16;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(5);

/// Serves `/healthz` on `port` of the loopback address. A port that is taken is asked for
/// again and again.
pub async fn serve_healthz(port: u16) -> Infallible {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    loop {
        match TcpListener::bind(address).await {
            Ok(listener) => accept(listener).await,
            Err(error) => {
                tracing::error!(%error, %address, "the plain health endpoint cannot start");
                tokio::time::sleep(RETRY).await;
            }
        }
    }
}

async fn accept(listener: TcpListener) {
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, remote) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                tracing::warn!(%error, "plain health endpoint: accept failed");
                tokio::time::sleep(RETRY).await;
                return;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        connection_task(permit, remote, async move {
            let service = service_fn(|request: Request<Incoming>| async move {
                Ok::<_, Infallible>(answer(&request))
            });
            let served = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service);
            if let Err(error) = served.await {
                tracing::debug!(%error, "plain health endpoint: connection ended with error");
            }
        });
    }
}

fn answer<B>(request: &Request<B>) -> Response<Body> {
    match request.uri().path() {
        "/healthz" => {
            let verbose = query_pairs(request.uri().query())
                .is_some_and(|pairs| pairs.iter().any(|(name, _)| name == "verbose"));
            let body = if verbose {
                "[+]ping ok\nhealthz check passed\n"
            } else {
                "ok"
            };
            text(StatusCode::OK, body)
        }
        "/healthz/ping" => text(StatusCode::OK, "ok"),
        _ => text(StatusCode::NOT_FOUND, "404 page not found\n"),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    #[tokio::test]
    async fn answers_without_credentials_and_tells_nothing_else() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(accept(listener));
        for (path, status, body) in [
            ("/healthz", "200", "ok"),
            ("/healthz/ping", "200", "ok"),
            (
                "/healthz?verbose",
                "200",
                "[+]ping ok\nhealthz check passed\n",
            ),
            ("/pods", "404", "404 page not found\n"),
            ("/metrics", "404", "404 page not found\n"),
        ] {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let request = format!("GET {path} HTTP/1.1\r\nHost: n\r\nConnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{path}"
            );
            assert!(
                response.ends_with(&format!("\r\n\r\n{body}")),
                "{path}: {response}"
            );
        }
    }
}
