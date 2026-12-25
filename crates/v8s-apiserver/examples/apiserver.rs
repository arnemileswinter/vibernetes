//! Runs the TLS endpoint with a fresh PKI: `apiserver <state-dir> <port>`.
//! Every request is authenticated, resolved, authorized against the
//! bootstrap policy and audited; the health paths, `/version` and the
//! service-account issuer documents are served. The admin kubeconfig is
//! written to `<state-dir>/admin.kubeconfig`, the audit log to
//! `<state-dir>/audit.log`.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use http::{Request, Response, StatusCode, header};
use hyper::body::Incoming;
use tokio::net::TcpListener;
use v8s_api::ident::GroupResource;
use v8s_api::status::Status;
use v8s_apiserver::audit::{self, AuditConfig, AuditLog, Event, Stage};
use v8s_apiserver::authn::{
    BearerToken, BootstrapToken, BootstrapTokenAuthenticator, BootstrapTokens, BoundKind, Chain,
    Credentials, JWKS_CONTENT_TYPE, JWKS_PATH, LiveObject, LookupError, OPENID_CONFIGURATION_PATH,
    OpenIdMetadata, RequestHeader, RequestHeaderConfig, ServiceAccountLookup, TokenVerifier,
    UserInfo, X509,
};
use v8s_apiserver::authz::bootstrap_policy::Policy;
use v8s_apiserver::authz::node::{NodeAuthorizer, NodeGraph, NodeObject};
use v8s_apiserver::authz::rbac::Rbac;
use v8s_apiserver::authz::{Attributes, Authorizer, PrivilegedGroup, Union, forbidden_message};
use v8s_apiserver::health::HealthChecks;
use v8s_apiserver::pki::{FRONT_PROXY_CLIENT, Pki, PkiConfig, write_private};
use v8s_apiserver::request_info::RequestInfo;
use v8s_apiserver::serve::{Body, ConnectionInfo, Handler, Limits, full, serve};
use v8s_apiserver::tls::Tls;
use v8s_apiserver::version;
use v8s_crypto::alg::KeyType;

/// A cluster without objects: no service account, token Secret or pod exists.
struct Empty;

impl ServiceAccountLookup for Empty {
    fn get(&self, _: BoundKind, _: &str, _: &str) -> Result<Option<LiveObject>, LookupError> {
        Ok(None)
    }
}

impl BootstrapTokens for Empty {
    fn get(&self, _: &str) -> Result<Option<BootstrapToken>, LookupError> {
        Ok(None)
    }
}

impl NodeGraph for Empty {
    fn is_related(&self, _: &str, _: NodeObject, _: &str, _: &str) -> bool {
        false
    }
}

struct Endpoints {
    health: HealthChecks,
    authn: Chain,
    authz: Union,
    openid: OpenIdMetadata,
    audit: AuditLog,
}

fn text(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<bytes::Bytes>,
) -> Response<Body> {
    let mut response = Response::new(full(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    response
}

fn failure(status: &Status) -> Response<Body> {
    let code = StatusCode::from_u16(status.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = serde_json::to_vec(status).unwrap_or_default();
    text(code, "application/json", body)
}

impl Endpoints {
    fn respond(&self, user: &UserInfo, info: &RequestInfo, query: Option<&str>) -> Response<Body> {
        const PLAIN: &str = "text/plain; charset=utf-8";
        let attributes = Attributes::new(user, info);
        let authorization = self.authz.authorize(&attributes);
        if !authorization.is_allowed() {
            let resource = GroupResource::new(info.api_group.as_str(), info.resource.as_str());
            let cause = forbidden_message(&attributes, &authorization.reason);
            return failure(&Status::forbidden(&resource, &info.name, cause));
        }
        if info.is_resource_request || info.verb != "get" {
            return text(StatusCode::NOT_FOUND, PLAIN, "404 page not found\n");
        }
        match info.path.as_str() {
            "/version" => text(StatusCode::OK, "application/json", version::document()),
            OPENID_CONFIGURATION_PATH => text(
                StatusCode::OK,
                "application/json",
                self.openid.configuration(),
            ),
            JWKS_PATH => text(StatusCode::OK, JWKS_CONTENT_TYPE, self.openid.jwks()),
            path => match self.health.respond(path, query) {
                Some(health) => {
                    let status = if health.healthy {
                        StatusCode::OK
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    };
                    text(status, PLAIN, health.body)
                }
                None => text(StatusCode::NOT_FOUND, PLAIN, "404 page not found\n"),
            },
        }
    }
}

impl Handler for Endpoints {
    async fn handle(
        &self,
        request: Request<Incoming>,
        connection: Arc<ConnectionInfo>,
    ) -> Response<Body> {
        let received = SystemTime::now();
        let uri = request.uri();
        let credentials = Credentials {
            peer_certificate: connection.peer_certificate.as_ref(),
            headers: request.headers(),
            now: received,
        };
        let user = match self.authn.authenticate(&credentials) {
            Ok(user) => user,
            Err(error) => {
                tracing::info!(%error, "authentication failed");
                return failure(&Status::unauthorized("Unauthorized"));
            }
        };
        let info = match RequestInfo::resolve(request.method(), uri.path(), uri.query()) {
            Ok(info) => info,
            Err(error) => return failure(&Status::bad_request(error.to_string())),
        };
        let response = self.respond(&user, &info, uri.query());
        if let Ok(audit_id) = audit::audit_id() {
            let user_agent = request.headers().get(header::USER_AGENT);
            self.audit.record(&Event {
                audit_id: &audit_id,
                stage: Stage::ResponseComplete,
                request_uri: uri.path_and_query().map_or(uri.path(), |p| p.as_str()),
                request: &info,
                user: &user,
                source_ips: &[connection.remote_addr.ip().to_string()],
                user_agent: user_agent.and_then(|v| v.to_str().ok()).unwrap_or_default(),
                response_code: Some(response.status().as_u16()),
                request_received: received,
                stage_time: SystemTime::now(),
                annotations: &BTreeMap::new(),
            });
        }
        response
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(dir), Some(port)) = (args.next(), args.next()) else {
        return Err("usage: apiserver <state-dir> <port>".into());
    };
    let dir = PathBuf::from(dir);
    let port: u16 = port.parse()?;
    let now = SystemTime::now();
    let pki = Pki::load_or_create(
        PkiConfig {
            dir: dir.join("pki"),
            key_type: KeyType::DEFAULT,
            cluster_domain: "cluster.local".into(),
            service_ip: Ipv4Addr::new(10, 43, 0, 1).into(),
            dns_names: Vec::new(),
            ip_addresses: Vec::new(),
        },
        now,
    )?;
    let kubeconfig = pki.admin_kubeconfig(&format!("https://127.0.0.1:{port}"), now)?;
    write_private(&dir.join("admin.kubeconfig"), kubeconfig.as_bytes())?;
    let tls = Arc::new(Tls::new(
        &pki.issue_serving(now)?,
        pki.cluster_ca().trust(),
        pki.front_proxy_ca().trust(),
    )?);
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await?;
    let issuer = format!("https://127.0.0.1:{port}");
    let keys = pki.service_account_keys();
    let openid = OpenIdMetadata::new(&issuer, &format!("{issuer}{JWKS_PATH}"), &keys)?;
    let tokens = TokenVerifier::new(issuer.clone(), keys, vec![issuer], Empty);
    let policy = Arc::new(Policy::load()?);
    let node_rules = policy
        .node_rules()
        .ok_or("bootstrap policy lacks system:node")?;
    let handler = Arc::new(Endpoints {
        health: HealthChecks::default(),
        authn: Chain::new(vec![
            Box::new(RequestHeader::new(RequestHeaderConfig::new(vec![
                FRONT_PROXY_CLIENT.to_owned(),
            ]))),
            Box::new(X509),
            Box::new(BearerToken::new(vec![
                Box::new(tokens),
                Box::new(BootstrapTokenAuthenticator::new(Empty)),
            ])),
        ]),
        authz: Union::new(vec![
            Box::new(PrivilegedGroup),
            Box::new(NodeAuthorizer::new(Empty, node_rules)),
            Box::new(Rbac::new(policy)),
        ]),
        openid,
        audit: AuditLog::open(&AuditConfig::new(dir.join("audit.log")))?,
    });
    serve(listener, tls, Limits::default(), handler, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}
