//! The health endpoint of the proxy itself: a load balancer asks each node at `/healthz`
//! whether to send it connections, a probe at `/livez` whether the proxy works.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use v8s_api::time::MicroTime;

use crate::responder::{self, Response};
use crate::ruleset::Family;
use crate::status::Status;

/// The port of the endpoint where none is named.
pub const HEALTHZ_PORT: u16 = 10256;

/// Where the endpoint is for the machine itself alone, in the family of the node's
/// primary address.
#[must_use]
pub const fn local_healthz(node_ip: IpAddr) -> SocketAddr {
    let ip = match node_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    SocketAddr::new(ip, HEALTHZ_PORT)
}

/// How soon an address that cannot be listened on is tried again.
const RETRY: Duration = Duration::from_secs(5);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxyHealth {
    last_updated: String,
    current_time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_eligible: Option<bool>,
    healthy: bool,
    status: BTreeMap<&'static str, FamilyHealth>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FamilyHealth {
    last_updated: String,
    healthy: bool,
}

fn timestamp(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = i64::try_from(since.as_secs()).unwrap_or(i64::MAX);
    MicroTime::from_unix(seconds, since.subsec_nanos()).to_string()
}

fn respond(status: &Status, path: &str) -> Response {
    let node_eligible = match path {
        "/healthz" => Some(status.node_eligible()),
        "/livez" => None,
        _ => return Response::not_found(),
    };
    let health = status.health();
    let healthy = health.healthy && node_eligible.unwrap_or(true);
    status.update(|metrics| {
        let answers = if node_eligible.is_some() {
            &mut metrics.proxy_healthz_total
        } else {
            &mut metrics.proxy_livez_total
        };
        if healthy {
            answers.ok += 1;
        } else {
            answers.unavailable += 1;
        }
    });
    let now = SystemTime::now();
    let body = ProxyHealth {
        // A proxy that has nothing to do is up to date at any time.
        last_updated: timestamp(if healthy {
            now
        } else {
            health.last_updated.unwrap_or(UNIX_EPOCH)
        }),
        current_time: timestamp(now),
        node_eligible,
        healthy: health.healthy,
        status: status
            .families()
            .into_iter()
            .map(|(family, health)| {
                let name = match family {
                    Family::V4 => "IPv4",
                    Family::V6 => "IPv6",
                };
                let health = FamilyHealth {
                    last_updated: timestamp(health.last_updated.unwrap_or(UNIX_EPOCH)),
                    healthy: health.healthy,
                };
                (name, health)
            })
            .collect(),
    };
    Response::health(healthy, serde_json::to_string(&body).unwrap_or_default())
}

/// Serves the endpoint until dropped. Another process on the port is waited out: Services
/// work without the endpoint.
pub async fn serve(address: SocketAddr, status: Arc<Status>) {
    loop {
        match crate::listen::listen(address) {
            Ok(listener) => {
                let status = Arc::clone(&status);
                responder::serve(listener, move |path, _| respond(&status, path)).await;
            }
            Err(error) => {
                tracing::error!(%error, %address, "the proxy's health endpoint cannot start");
            }
        }
        tokio::time::sleep(RETRY).await;
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(60);

    fn ask(status: &Status, path: &str) -> (bool, Value) {
        let reply = respond(status, path).render(true);
        let (head, body) = reply.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("\r\nContent-Type: application/json\r\n"));
        assert!(head.contains("\r\nX-Content-Type-Options: nosniff\r\n"));
        let ok = head.starts_with("HTTP/1.1 200 OK\r\n");
        assert!(ok || head.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        (ok, serde_json::from_str(body).unwrap())
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_that_waits_too_long_fails_both_paths_and_names_the_family() {
        let status = Status::new();
        status.start(&[Family::V4, Family::V6], TIMEOUT);
        status.set_node_eligible(true);
        for path in ["/healthz", "/livez"] {
            let (ok, body) = ask(&status, path);
            assert!(ok, "{path} while the proxy starts");
            assert_eq!(body["lastUpdated"], body["currentTime"]);
        }

        status.queued();
        status.written(Family::V4);
        tokio::time::advance(TIMEOUT - Duration::from_secs(1)).await;
        assert!(ask(&status, "/healthz").0, "not late yet");
        tokio::time::advance(Duration::from_secs(1)).await;
        for path in ["/healthz", "/livez"] {
            let (ok, body) = ask(&status, path);
            assert!(!ok, "{path}");
            assert_eq!(body["healthy"], false);
            assert_eq!(body["status"]["IPv4"]["healthy"], true);
            assert_eq!(body["status"]["IPv6"]["healthy"], false);
        }

        status.written(Family::V6);
        assert!(ask(&status, "/healthz").0 && ask(&status, "/livez").0);
        let metrics = status.metrics();
        for answers in [metrics.proxy_healthz_total, metrics.proxy_livez_total] {
            assert!(answers.ok >= 2 && answers.unavailable == 1);
        }
    }

    #[test]
    fn a_node_that_goes_away_gets_no_new_connections_but_its_proxy_lives() {
        let status = Status::new();
        status.start(&[Family::V4], TIMEOUT);
        let (ok, body) = ask(&status, "/healthz");
        assert!(!ok, "the node is not known yet");
        assert_eq!(body["nodeEligible"], false);
        assert_eq!(body["healthy"], true);
        let (ok, body) = ask(&status, "/livez");
        assert!(ok);
        assert_eq!(body.get("nodeEligible"), None);

        status.set_node_eligible(true);
        let (ok, body) = ask(&status, "/healthz");
        assert!(ok);
        assert_eq!(body["nodeEligible"], true);
        let other = respond(&status, "/metrics").render(true);
        assert!(other.starts_with("HTTP/1.1 404 "));
    }

    #[tokio::test]
    async fn waits_for_a_port_that_is_taken() {
        let taken = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = taken.local_addr().unwrap();
        let status = Arc::new(Status::new());
        status.start(&[Family::V4], TIMEOUT);
        let server = tokio::spawn(serve(address, status));
        tokio::task::yield_now().await;
        drop(taken);
        tokio::time::pause();
        tokio::time::sleep(RETRY * 2).await;
        tokio::time::resume();
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET /livez HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        server.abort();
    }
}
