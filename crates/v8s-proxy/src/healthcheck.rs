//! The HTTP responders on `healthCheckNodePort`: a load balancer asks each node whether it
//! has endpoints of a service with `externalTrafficPolicy: Local`, and sends traffic only
//! where the answer is yes.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::cache::ServiceName;
use crate::plan::HealthCheck;
use crate::status::Status;

/// Requests served at once per responder; further ones wait in the accept queue.
const MAX_CONNECTIONS: usize = 16;
const REQUEST_HEAD_MAX: usize = 4096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

struct Responder {
    port: u16,
    local_endpoints: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct HealthChecks {
    bind: IpAddr,
    status: Arc<Status>,
    responders: BTreeMap<ServiceName, Responder>,
    /// Ports that could not be opened and have been reported.
    refused: BTreeMap<ServiceName, u16>,
}

fn response(service: &ServiceName, local_endpoints: usize, proxy_healthy: bool) -> String {
    let quoted = |s: &str| serde_json::Value::from(s).to_string();
    let body = format!(
        "{{\n\t\"service\": {{\n\t\t\"namespace\": {},\n\t\t\"name\": {}\n\t}},\n\t\
         \"localEndpoints\": {local_endpoints},\n\t\"serviceProxyHealthy\": {proxy_healthy}\n}}",
        quoted(&service.namespace),
        quoted(&service.name),
    );
    let status = if local_endpoints != 0 && proxy_healthy {
        "200 OK"
    } else {
        "503 Service Unavailable"
    };
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Load-Balancing-Endpoint-Weight: {local_endpoints}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

async fn answer(mut stream: TcpStream, response: String) {
    let exchange = async {
        let mut head = [0u8; REQUEST_HEAD_MAX];
        let mut filled = 0;
        while filled < head.len() && !head[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut head[filled..]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => filled += n,
            }
        }
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
    };
    let _ = tokio::time::timeout(REQUEST_TIMEOUT, exchange).await;
}

async fn serve(
    listener: TcpListener,
    service: ServiceName,
    local_endpoints: Arc<AtomicUsize>,
    status: Arc<Status>,
) {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = Arc::clone(&connections).acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let response = response(
            &service,
            local_endpoints.load(Ordering::Relaxed),
            status.health().healthy,
        );
        tokio::spawn(async move {
            answer(stream, response).await;
            drop(permit);
        });
    }
}

impl HealthChecks {
    pub const fn new(bind: IpAddr, status: Arc<Status>) -> Self {
        Self {
            bind,
            status,
            responders: BTreeMap::new(),
            refused: BTreeMap::new(),
        }
    }

    /// Opens, closes and updates responders to match `checks`. A port that cannot be
    /// opened is tried again at the next call; the result names it the first time.
    pub async fn sync(
        &mut self,
        checks: &BTreeMap<ServiceName, HealthCheck>,
    ) -> Vec<(ServiceName, u16, io::Error)> {
        let mut failures = Vec::new();
        self.responders.retain(|service, responder| {
            checks.get(service).map(|c| c.port) == Some(responder.port)
        });
        self.refused
            .retain(|service, port| checks.get(service).map(|c| c.port) == Some(*port));
        for (service, check) in checks {
            if let Some(responder) = self.responders.get(service) {
                responder
                    .local_endpoints
                    .store(check.local_endpoints, Ordering::Relaxed);
                continue;
            }
            let listener = match TcpListener::bind(SocketAddr::new(self.bind, check.port)).await {
                Ok(listener) => listener,
                Err(error) => {
                    tracing::warn!(
                        namespace = &*service.namespace,
                        service = &*service.name,
                        port = check.port,
                        %error,
                        "cannot open the health check node port"
                    );
                    if self.refused.insert(service.clone(), check.port) != Some(check.port) {
                        failures.push((service.clone(), check.port, error));
                    }
                    continue;
                }
            };
            self.refused.remove(service);
            let local_endpoints = Arc::new(AtomicUsize::new(check.local_endpoints));
            let task = tokio::spawn(serve(
                listener,
                service.clone(),
                Arc::clone(&local_endpoints),
                Arc::clone(&self.status),
            ));
            self.responders.insert(
                service.clone(),
                Responder {
                    port: check.port,
                    local_endpoints,
                    task,
                },
            );
        }
        failures
    }

    #[cfg(test)]
    pub fn ports(&self) -> Vec<u16> {
        self.responders.values().map(|r| r.port).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    async fn get(port: u16) -> String {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        out
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn answers_by_local_endpoints_and_follows_the_services() {
        let status = Arc::new(Status::new());
        status.set_health_timeout(Duration::from_secs(60));
        let mut checks = HealthChecks::new(Ipv4Addr::LOCALHOST.into(), Arc::clone(&status));
        let service = ServiceName::new("ns2", "svc\"2");
        let port = free_port();
        let mut wanted = BTreeMap::from([(
            service.clone(),
            HealthCheck {
                port,
                local_endpoints: 2,
            },
        )]);
        checks.sync(&wanted).await;

        let reply = get(port).await;
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        assert!(reply.contains("X-Load-Balancing-Endpoint-Weight: 2\r\n"));
        assert!(reply.contains("Content-Type: application/json\r\n"));
        let body = reply.split_once("\r\n\r\n").unwrap().1;
        assert_eq!(
            body,
            "{\n\t\"service\": {\n\t\t\"namespace\": \"ns2\",\n\t\t\"name\": \"svc\\\"2\"\n\t},\n\t\
             \"localEndpoints\": 2,\n\t\"serviceProxyHealthy\": true\n}"
        );

        wanted.get_mut(&service).unwrap().local_endpoints = 0;
        checks.sync(&wanted).await;
        let reply = get(port).await;
        assert!(reply.starts_with("HTTP/1.1 503 "), "{reply}");
        assert!(reply.contains("\"localEndpoints\": 0"));

        let moved = free_port();
        wanted.get_mut(&service).unwrap().port = moved;
        wanted.get_mut(&service).unwrap().local_endpoints = 1;
        checks.sync(&wanted).await;
        assert_eq!(checks.ports(), [moved]);
        assert!(get(moved).await.starts_with("HTTP/1.1 200 OK"));
        tokio::task::yield_now().await;
        assert!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .is_err()
        );

        checks.sync(&BTreeMap::new()).await;
        assert!(checks.ports().is_empty());
    }

    #[tokio::test]
    async fn a_port_that_cannot_be_opened_is_reported_once() {
        let taken = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let mut checks = HealthChecks::new(Ipv4Addr::LOCALHOST.into(), Arc::new(Status::new()));
        let service = ServiceName::new("ns", "svc");
        let wanted = BTreeMap::from([(
            service.clone(),
            HealthCheck {
                port,
                local_endpoints: 1,
            },
        )]);
        let failures = checks.sync(&wanted).await;
        assert_eq!(failures.len(), 1);
        assert_eq!((&failures[0].0, failures[0].1), (&service, port));
        assert!(checks.sync(&wanted).await.is_empty());

        drop(taken);
        assert!(checks.sync(&wanted).await.is_empty());
        assert_eq!(checks.ports(), [port]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unhealthy_proxy_fails_the_check() {
        let status = Arc::new(Status::new());
        status.set_health_timeout(Duration::from_secs(60));
        status.queued();
        assert!(
            response(&ServiceName::new("a", "b"), 1, status.health().healthy).contains("200 OK")
        );
        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(!status.health().healthy);
        assert!(
            response(&ServiceName::new("a", "b"), 1, status.health().healthy)
                .starts_with("HTTP/1.1 503")
        );
        status.synced();
        assert!(status.health().healthy);
        assert!(status.health().last_updated.is_some());
    }
}
