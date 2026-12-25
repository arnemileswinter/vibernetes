//! `/healthz` over plain HTTP on the loopback address, for checks on the node itself that
//! have no credentials. It tells that the process answers and nothing else.

use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::TcpListener;
use v8s_proxy::responder::{self, Response};

use super::server::query_pairs;

const RETRY: Duration = Duration::from_secs(5);

/// Serves `/healthz` on `port` of the loopback address. A port that is taken is asked for
/// again and again.
pub async fn serve_healthz(port: u16) -> Infallible {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    loop {
        match TcpListener::bind(address).await {
            Ok(listener) => responder::serve(listener, respond).await,
            Err(error) => {
                tracing::error!(%error, %address, "the plain health endpoint cannot start");
            }
        }
        tokio::time::sleep(RETRY).await;
    }
}

fn respond(path: &str, query: &str) -> Response {
    match path {
        "/healthz" => {
            let verbose = query_pairs(Some(query))
                .is_some_and(|pairs| pairs.iter().any(|(name, _)| name == "verbose"));
            Response::text(if verbose {
                "[+]ping ok\nhealthz check passed\n"
            } else {
                "ok"
            })
        }
        "/healthz/ping" => Response::text("ok"),
        _ => Response::not_found(),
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
        tokio::spawn(responder::serve(listener, respond));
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

    #[tokio::test]
    async fn a_check_is_answered_while_a_process_holds_idle_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(responder::serve(listener, respond));
        let mut idle = Vec::new();
        for _ in 0..100 {
            idle.push(TcpStream::connect(address).await.unwrap());
        }
        let check = async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            let request = b"GET /healthz HTTP/1.1\r\nHost: n\r\n\r\n";
            stream.write_all(request).await.unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            response
        };
        let response = tokio::time::timeout(Duration::from_millis(500), check).await;
        assert!(response.unwrap().ends_with("\r\n\r\nok"));
    }
}
