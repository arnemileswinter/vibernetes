//! The HTTP responders on `healthCheckNodePort`: a load balancer asks each node whether it
//! has endpoints of a service with `externalTrafficPolicy: Local`, and sends traffic only
//! where the answer is yes.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::task::JoinHandle;

use crate::cache::ServiceName;
use crate::plan::HealthCheck;
use crate::responder::{self, Response};
use crate::status::Status;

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

fn response(service: &ServiceName, local_endpoints: usize, proxy_healthy: bool) -> Response {
    let quoted = |s: &str| serde_json::Value::from(s).to_string();
    let body = format!(
        "{{\n\t\"service\": {{\n\t\t\"namespace\": {},\n\t\t\"name\": {}\n\t}},\n\t\
         \"localEndpoints\": {local_endpoints},\n\t\"serviceProxyHealthy\": {proxy_healthy}\n}}",
        quoted(&service.namespace),
        quoted(&service.name),
    );
    Response::health(local_endpoints != 0 && proxy_healthy, body).with_header(
        "X-Load-Balancing-Endpoint-Weight",
        local_endpoints.to_string(),
    )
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
            let listener = match crate::listen::listen(SocketAddr::new(self.bind, check.port)) {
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
            let respond = {
                let (service, status) = (service.clone(), Arc::clone(&self.status));
                let local_endpoints = Arc::clone(&local_endpoints);
                move |_: &str| {
                    let local_endpoints = local_endpoints.load(Ordering::Relaxed);
                    response(&service, local_endpoints, status.health().healthy)
                }
            };
            let task = tokio::spawn(responder::serve(listener, respond));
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

    /// The ports that are open.
    pub fn ports(&self) -> BTreeSet<u16> {
        self.responders.values().map(|r| r.port).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::ruleset::Family;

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
        status.start(&[Family::V4], Duration::from_secs(60));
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
        assert_eq!(checks.ports(), BTreeSet::from([moved]));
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
        assert_eq!(checks.ports(), BTreeSet::from([port]));
    }

    #[tokio::test(start_paused = true)]
    async fn an_unhealthy_proxy_fails_the_check() {
        let status = Arc::new(Status::new());
        status.start(&[Family::V4], Duration::from_secs(60));
        let reply = || response(&ServiceName::new("a", "b"), 1, status.health().healthy);
        status.queued();
        assert!(reply().render(true).contains("200 OK"));
        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(!status.health().healthy);
        assert!(reply().render(true).starts_with("HTTP/1.1 503"));
        status.written(Family::V4);
        assert!(status.health().healthy);
        assert!(status.health().last_updated.is_some());
    }
}
