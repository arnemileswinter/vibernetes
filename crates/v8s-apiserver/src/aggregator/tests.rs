use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::header::{CONNECTION, ETAG, HOST, IF_NONE_MATCH, LOCATION, UPGRADE};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use v8s_api::client::BoxFuture;
use v8s_api::ident::{GroupVersionResource, ResourceScope};
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity, inspect};
use v8s_crypto::key::PrivateKey;
use v8s_crypto::tls::{certified_key, server_config};
use v8s_store::{Config, Memory, Store};

use super::apiservice::{AUTOMANAGED_LABEL, ApiService};
use super::authentication::{self, AuthenticationInfo};
use super::autoregister::API_SERVICES;
use super::proxy::{Proxy, Requester, Route};
use super::*;
use crate::authn::RequestHeaderConfig;
use crate::crd::CustomResources;
use crate::egress::{Destination, EndpointResolver, ResolveError, ServiceResolver};
use crate::pki::{Identity, pem_encode};
use crate::registry::{Registry, WriteOptions, system_user};
use crate::serve::{Body, BoxError, empty, full};

const GROUP: &str = "wardle.example.com";
const VERSION: &str = "v1alpha1";
const NAME: &str = "v1alpha1.wardle.example.com";

fn unix_now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(now.as_secs()).unwrap()
}

struct Authority {
    issuer: CertificateAuthority,
    trust: TrustBundle,
}

impl Authority {
    fn new(name: &str) -> Self {
        let validity = Validity {
            not_before: unix_now() - 60,
            not_after: unix_now() + 3600,
        };
        let (issuer, _) = CertificateAuthority::generate(KeyType::DEFAULT, name, validity).unwrap();
        let trust = TrustBundle::new([issuer.certificate().clone()]).unwrap();
        Self { issuer, trust }
    }

    fn issue(&self, common_name: &str, usage: Usage, dns_names: &[String]) -> Identity {
        let spec = LeafSpec {
            common_name,
            organization: None,
            usage,
            dns_names,
            ip_addresses: &[],
        };
        let private_key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let validity = Validity {
            not_before: unix_now() - 60,
            not_after: unix_now() + 3600,
        };
        let certificate = self
            .issuer
            .issue(&spec, private_key.public_key(), validity)
            .unwrap();
        Identity {
            certificate,
            private_key,
        }
    }

    fn bundle(&self) -> String {
        STANDARD.encode(pem_encode("CERTIFICATE", self.issuer.certificate()))
    }
}

#[derive(Debug)]
struct Serving(Arc<CertifiedKey>);

impl ResolvesServerCert for Serving {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// What the extension API server saw of one request.
#[derive(Debug, Clone)]
struct Seen {
    method: Method,
    target: String,
    version: Version,
    headers: HeaderMap,
    /// Common name of the client certificate, verified against the front-proxy authority.
    client: Option<String>,
}

type Log = Arc<Mutex<Vec<Seen>>>;

fn json_response(status: StatusCode, body: &Value) -> Response<Body> {
    let mut response = Response::new(full(body.to_string()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    response
}

fn resource_list() -> Value {
    json!({
        "kind": "APIResourceList", "apiVersion": "v1", "groupVersion": "wardle.example.com/v1alpha1",
        "resources": [{"name": "flunders", "singularName": "flunder", "namespaced": true,
            "kind": "Flunder", "verbs": ["get", "list", "watch"]}],
    })
}

async fn extension_handler(mut request: Request<Incoming>) -> Response<Body> {
    let path = request.uri().path().to_owned();
    match path.as_str() {
        "/apis/wardle.example.com/v1alpha1" => json_response(StatusCode::OK, &resource_list()),
        "/apis" => {
            if request
                .headers()
                .get(IF_NONE_MATCH)
                .is_some_and(|v| v == "\"d1\"")
            {
                let mut response = Response::new(empty());
                *response.status_mut() = StatusCode::NOT_MODIFIED;
                return response;
            }
            let document = json!({
                "kind": "APIGroupDiscoveryList", "apiVersion": "apidiscovery.k8s.io/v2",
                "items": [{"metadata": {"name": GROUP}, "versions": [{"version": VERSION,
                    "resources": [{"resource": "flunders", "scope": "Namespaced"}]}]}],
            });
            let mut response = json_response(StatusCode::OK, &document);
            response
                .headers_mut()
                .insert(ETAG, "\"d1\"".parse().unwrap());
            response
        }
        "/openapi/v2" => json_response(
            StatusCode::OK,
            &json!({"paths": {"/apis/wardle.example.com/v1alpha1/flunders": {"get": {}}},
                "definitions": {"com.example.wardle.Flunder": {"type": "object"}}}),
        ),
        "/openapi/v3" => json_response(
            StatusCode::OK,
            &json!({"paths": {"apis/wardle.example.com/v1alpha1": {"serverRelativeURL":
                "/openapi/v3/apis/wardle.example.com/v1alpha1?hash=F00"}}}),
        ),
        "/moved" | "/found" => {
            let mut response = Response::new(full("elsewhere"));
            *response.status_mut() = StatusCode::FOUND;
            if path == "/moved" {
                let elsewhere = "https://elsewhere.example.org/".parse().unwrap();
                response.headers_mut().insert(LOCATION, elsewhere);
            }
            response
        }
        "/echo" => Response::new(request.into_body().map_err(BoxError::from).boxed()),
        "/upgrade" => {
            let upgrade = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let mut io = TokioIo::new(upgrade.await.unwrap());
                let mut buffer = [0u8; 64];
                while let Ok(n) = io.read(&mut buffer).await {
                    if n == 0 {
                        break;
                    }
                    io.write_all(&buffer[..n].to_ascii_uppercase())
                        .await
                        .unwrap();
                }
            });
            let mut response = Response::new(empty());
            *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            response
                .headers_mut()
                .insert(CONNECTION, "Upgrade".parse().unwrap());
            response
                .headers_mut()
                .insert(UPGRADE, "echo".parse().unwrap());
            response
        }
        _ => json_response(
            StatusCode::NOT_FOUND,
            &json!({"kind": "Status", "code": 404}),
        ),
    }
}

struct Extension {
    addr: SocketAddr,
    log: Log,
    serving: Authority,
}

impl Extension {
    /// Starts an extension API server that offers `protocols` and accepts client
    /// certificates of `front_proxy`.
    async fn start(front_proxy: &TrustBundle, protocols: &[&str]) -> Self {
        let serving = Authority::new("extension-ca");
        let identity = serving.issue("api", Usage::Server, &["api.wardle.svc".to_owned()]);
        let key = certified_key(vec![identity.certificate.clone()], &identity.private_key).unwrap();
        let mut config = server_config(front_proxy, Arc::new(Serving(Arc::new(key)))).unwrap();
        config.alpn_protocols = protocols.iter().map(|p| p.as_bytes().to_vec()).collect();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log = Log::default();
        let (accept_log, front_proxy) = (log.clone(), front_proxy.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (acceptor, log, front_proxy) =
                    (acceptor.clone(), accept_log.clone(), front_proxy.clone());
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let session = stream.get_ref().1;
                    let client = session.peer_certificates().and_then(|chain| {
                        front_proxy.verify(chain, Usage::Client, unix_now()).ok()?;
                        inspect(&chain[0]).ok()?.common_name
                    });
                    let h2 = session.alpn_protocol() == Some(b"h2");
                    let service = service_fn(move |request: Request<Incoming>| {
                        let target = request
                            .uri()
                            .path_and_query()
                            .map(|p| p.as_str().to_owned())
                            .unwrap_or_default();
                        log.lock().unwrap().push(Seen {
                            method: request.method().clone(),
                            target,
                            version: request.version(),
                            headers: request.headers().clone(),
                            client: client.clone(),
                        });
                        async move { Ok::<_, Infallible>(extension_handler(request).await) }
                    });
                    let io = TokioIo::new(stream);
                    if h2 {
                        let _ = http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, service)
                            .await;
                    } else {
                        let _ = http1::Builder::new()
                            .serve_connection(io, service)
                            .with_upgrades()
                            .await;
                    }
                });
            }
        });
        Self { addr, log, serving }
    }

    fn seen(&self, target: &str) -> Seen {
        let log = self.log.lock().unwrap();
        log.iter()
            .rev()
            .find(|seen| seen.target == target)
            .unwrap_or_else(|| panic!("no request for {target} in {log:?}"))
            .clone()
    }

    fn api_service(&self, extra: &Value) -> Value {
        let mut object = json!({
            "apiVersion": "apiregistration.k8s.io/v1",
            "kind": "APIService",
            "metadata": {"name": NAME},
            "spec": {
                "group": GROUP, "version": VERSION,
                "groupPriorityMinimum": 2000, "versionPriority": 200,
                "service": {"namespace": "wardle", "name": "api"},
                "caBundle": self.serving.bundle(),
            },
        });
        for (key, value) in extra.as_object().into_iter().flatten() {
            object[key] = value.clone();
        }
        object
    }
}

/// Resolves every Service to whatever the test currently says.
struct Fixed(Mutex<Result<Destination, ResolveError>>);

impl Fixed {
    fn new(to: Result<SocketAddr, ResolveError>) -> Arc<Self> {
        Arc::new(Self(Mutex::new(to.map(Destination::from))))
    }
}

impl ServiceResolver for Fixed {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: u16,
    ) -> BoxFuture<'a, Result<Destination, ResolveError>> {
        Box::pin(std::future::ready(self.0.lock().unwrap().clone()))
    }
}

fn not_found() -> ResolveError {
    ResolveError::ServiceNotFound {
        namespace: "wardle".to_owned(),
        name: "api".to_owned(),
    }
}

struct Fixture {
    front_proxy: Authority,
    extension: Extension,
    proxy: Proxy,
}

impl Fixture {
    async fn new(protocols: &[&str], status: Value) -> Self {
        let front_proxy = Authority::new("front-proxy-ca");
        let extension = Extension::start(&front_proxy.trust, protocols).await;
        let identity = front_proxy.issue("front-proxy-client", Usage::Client, &[]);
        let proxy = Proxy::new(Fixed::new(Ok(extension.addr)), identity);
        let fixture = Self {
            front_proxy,
            extension,
            proxy,
        };
        fixture.register(&json!({"status": status}));
        fixture
    }

    fn register(&self, extra: &Value) {
        let service: ApiService =
            serde_json::from_value(self.extension.api_service(extra)).unwrap();
        self.proxy.refresh([&service].into_iter());
    }

    fn backend(&self) -> Arc<proxy::Backend> {
        match self.proxy.route(GROUP, VERSION) {
            Some(Route::Remote(backend)) => backend,
            _ => panic!("no remote route"),
        }
    }
}

fn available() -> Value {
    json!({"conditions": [{"type": "Available", "status": "True"}]})
}

fn alice() -> crate::authn::UserInfo {
    crate::authn::UserInfo {
        name: "alice".to_owned(),
        uid: "u-1".to_owned(),
        groups: vec!["dev".to_owned(), "system:authenticated".to_owned()],
        extra: BTreeMap::from([("example.org/role".to_owned(), vec!["admin".to_owned()])]),
    }
}

async fn text(response: Response<Body>) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test]
async fn requests_carry_the_identity_and_the_front_proxy_certificate() {
    for (protocols, version) in [
        (&["h2", "http/1.1"][..], Version::HTTP_2),
        (&["http/1.1"][..], Version::HTTP_11),
    ] {
        let fixture = Fixture::new(protocols, available()).await;
        let target = "/apis/wardle.example.com/v1alpha1?limit=1&watch=true";
        let mut request = Request::new(empty());
        *request.uri_mut() = target.parse().unwrap();
        for (name, value) in [
            ("authorization", "Bearer secret"),
            ("x-remote-user", "mallory"),
            ("x-remote-group", "system:masters"),
            ("x-remote-extra-scopes", "all"),
            ("accept", "application/json"),
            ("connection", "keep-alive"),
            ("host", "kubernetes.default.svc"),
        ] {
            request.headers_mut().insert(name, value.parse().unwrap());
        }
        let user = alice();
        let response = fixture
            .proxy
            .proxy(request, Requester::from(&user), &fixture.backend(), ())
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "application/json");
        let body: Value = serde_json::from_str(&text(response).await).unwrap();
        assert_eq!(body, resource_list());

        let seen = fixture.extension.seen(target);
        assert_eq!(seen.method, Method::GET);
        assert_eq!(seen.version, version);
        assert_eq!(seen.client.as_deref(), Some("front-proxy-client"));
        let all = |name: &str| -> Vec<String> {
            seen.headers
                .get_all(name)
                .iter()
                .map(|v| v.to_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(all("x-remote-user"), ["alice"]);
        assert_eq!(all("x-remote-uid"), ["u-1"]);
        assert_eq!(all("x-remote-group"), ["dev", "system:authenticated"]);
        assert_eq!(all("x-remote-extra-example.org%2frole"), ["admin"]);
        assert_eq!(all("accept"), ["application/json"]);
        for gone in ["authorization", "x-remote-extra-scopes", "connection"] {
            assert!(all(gone).is_empty(), "{gone} was forwarded");
        }
        if version == Version::HTTP_11 {
            assert_eq!(all("host"), [fixture.extension.addr.to_string()]);
        }
    }
}

#[tokio::test]
async fn requests_are_addressed_to_the_name_a_service_stands_for() {
    let fixture = Fixture::new(&["http/1.1"], available()).await;
    let resolver: Arc<dyn ServiceResolver> = Arc::new(Fixed(Mutex::new(Ok(Destination {
        addr: fixture.extension.addr,
        authority: "api.example.org:443".to_owned(),
    }))));
    let identity = fixture
        .front_proxy
        .issue("front-proxy-client", Usage::Client, &[]);
    let proxy = Proxy::new(resolver.clone(), identity);
    let service: ApiService = serde_json::from_value(
        fixture
            .extension
            .api_service(&json!({"status": available()})),
    )
    .unwrap();
    proxy.refresh([&service].into_iter());
    let Some(Route::Remote(backend)) = proxy.route(GROUP, VERSION) else {
        panic!("no remote route");
    };

    let user = alice();
    for (target, upgrade) in [("/openapi/v2", false), ("/upgrade", true)] {
        let mut request = Request::new(empty());
        *request.uri_mut() = target.parse().unwrap();
        let headers = request.headers_mut();
        headers.insert(HOST, "kubernetes.default.svc".parse().unwrap());
        if upgrade {
            headers.insert(CONNECTION, "Upgrade".parse().unwrap());
            headers.insert(UPGRADE, "echo".parse().unwrap());
        }
        proxy
            .proxy(request, Requester::from(&user), &backend, ())
            .await;
        let seen = fixture.extension.seen(target);
        assert_eq!(seen.headers[HOST], "api.example.org:443", "{target}");
    }

    let (url, _) = availability::get(&*resolver, &backend, "/openapi/v3", "*/*", None)
        .await
        .unwrap();
    assert_eq!(url, "https://api.example.org:443/openapi/v3");
    let seen = fixture.extension.seen("/openapi/v3");
    assert_eq!(seen.headers[HOST], "api.example.org:443");
}

#[tokio::test]
async fn a_backend_cannot_send_the_client_elsewhere() {
    let refused = "the backend attempted to redirect this request, which is not permitted\n";
    let failed = "invalid upgrade response: status code 302\n";
    for (protocols, upgrade, target, status, body) in [
        (&["h2"][..], false, "/moved", 502, refused),
        (&["http/1.1"], false, "/moved", 502, refused),
        (&["http/1.1"], true, "/moved", 502, refused),
        (&["h2"], false, "/found", 302, "elsewhere"),
        (&["http/1.1"], false, "/found", 302, "elsewhere"),
        (&["http/1.1"], true, "/found", 503, failed),
    ] {
        let fixture = Fixture::new(protocols, available()).await;
        let mut request = Request::new(empty());
        *request.uri_mut() = target.parse().unwrap();
        if upgrade {
            let headers = request.headers_mut();
            headers.insert(CONNECTION, "Upgrade".parse().unwrap());
            headers.insert(UPGRADE, "echo".parse().unwrap());
        }
        let user = alice();
        let response = fixture
            .proxy
            .proxy(request, Requester::from(&user), &fixture.backend(), ())
            .await;
        assert_eq!(response.status().as_u16(), status, "{target} {upgrade}");
        assert!(!response.headers().contains_key(LOCATION));
        assert_eq!(text(response).await, body, "{target} {upgrade}");
    }
}

/// A request body fed by the test, one chunk at a time.
struct Chunks(mpsc::Receiver<Bytes>);

impl hyper::body::Body for Chunks {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(cx)
            .map(|chunk| chunk.map(|c| Ok(Frame::data(c))))
    }
}

#[tokio::test]
async fn bodies_stream_in_both_directions() {
    for protocols in [&["h2"][..], &["http/1.1"][..]] {
        let fixture = Fixture::new(protocols, available()).await;
        let (sender, receiver) = mpsc::channel(1);
        let mut request = Request::new(Chunks(receiver));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = "/echo".parse().unwrap();
        let user = alice();
        let response = fixture
            .proxy
            .proxy(request, Requester::from(&user), &fixture.backend(), ())
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        // Each chunk comes back while the request is still open.
        for chunk in ["first", "second", "third"] {
            sender.send(Bytes::from(chunk)).await.unwrap();
            let mut received = Vec::new();
            while received.len() < chunk.len() {
                let frame = body.frame().await.unwrap().unwrap();
                received.extend_from_slice(&frame.into_data().unwrap());
            }
            assert_eq!(received, chunk.as_bytes());
        }
        drop(sender);
        while let Some(frame) = body.frame().await {
            assert!(frame.unwrap().into_data().is_ok_and(|data| data.is_empty()));
        }
    }
}

#[tokio::test]
async fn upgrades_become_a_byte_pipe() {
    let fixture = Arc::new(Fixture::new(&["h2", "http/1.1"], available()).await);
    let guard = Arc::new(());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = listener.local_addr().unwrap();
    let (serving, held) = (fixture.clone(), Arc::new(Mutex::new(Some(guard.clone()))));
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let service = service_fn(move |request: Request<Incoming>| {
            let (fixture, guard) = (serving.clone(), held.lock().unwrap().take());
            async move {
                let user = alice();
                let backend = fixture.backend();
                let requester = Requester::from(&user);
                Ok::<_, Infallible>(
                    fixture
                        .proxy
                        .proxy(request, requester, &backend, guard)
                        .await,
                )
            }
        });
        let _ = http1::Builder::new()
            .serve_connection(TokioIo::new(tcp), service)
            .with_upgrades()
            .await;
    });

    let tcp = TcpStream::connect(front).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(connection.with_upgrades());
    let request = Request::builder()
        .uri("/upgrade")
        .header("host", "front")
        .header(CONNECTION, "Upgrade")
        .header(UPGRADE, "echo")
        .header("x-remote-user", "mallory")
        .body(empty())
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(response.headers()[UPGRADE], "echo");
    let mut io = TokioIo::new(hyper::upgrade::on(response).await.unwrap());
    for message in ["hello", "again"] {
        io.write_all(message.as_bytes()).await.unwrap();
        let mut answer = vec![0u8; message.len()];
        io.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, message.to_ascii_uppercase().as_bytes());
    }
    let seen = fixture.extension.seen("/upgrade");
    assert_eq!(seen.version, Version::HTTP_11);
    assert_eq!(seen.headers["x-remote-user"], "alice");
    assert_eq!(seen.headers[UPGRADE], "echo");
    assert_eq!(seen.client.as_deref(), Some("front-proxy-client"));

    assert_eq!(Arc::strong_count(&guard), 2);
    drop(io);
    eventually("the pipe lets go of the connection", || {
        Arc::strong_count(&guard) == 1
    })
    .await;
}

#[tokio::test]
async fn unreachable_or_untrusted_backends_answer_service_unavailable() {
    let user = alice();
    let request = || {
        let mut request = Request::new(empty());
        *request.uri_mut() = "/apis/wardle.example.com/v1alpha1".parse().unwrap();
        request
    };

    let fixture = Fixture::new(&["h2"], json!({})).await;
    let response = fixture
        .proxy
        .proxy(request(), Requester::from(&user), &fixture.backend(), ())
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(text(response).await, "service unavailable\n");
    assert!(fixture.extension.log.lock().unwrap().is_empty());

    // The serving certificate does not chain to the caBundle.
    let other = Authority::new("other-ca");
    fixture.register(&json!({"status": available(), "spec": {
        "group": GROUP, "version": VERSION, "groupPriorityMinimum": 2000, "versionPriority": 200,
        "service": {"namespace": "wardle", "name": "api"}, "caBundle": other.bundle()}}));
    let response = fixture
        .proxy
        .proxy(request(), Requester::from(&user), &fixture.backend(), ())
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        text(response)
            .await
            .starts_with("error trying to reach service: tls: ")
    );
    assert!(fixture.extension.log.lock().unwrap().is_empty());

    // The API allows skipping verification, and then the same server is reached.
    fixture.register(&json!({"status": available(), "spec": {
        "group": GROUP, "version": VERSION, "groupPriorityMinimum": 2000, "versionPriority": 200,
        "service": {"namespace": "wardle", "name": "api"}, "insecureSkipTLSVerify": true}}));
    let response = fixture
        .proxy
        .proxy(request(), Requester::from(&user), &fixture.backend(), ())
        .await;
    assert_eq!(response.status(), StatusCode::OK);

    // A client certificate of another authority is not an identity the server knows.
    let stranger = Authority::new("stranger-ca").issue("front-proxy-client", Usage::Client, &[]);
    fixture.proxy.rotate(stranger);
    fixture.register(&json!({"status": available()}));
    let response = fixture
        .proxy
        .proxy(request(), Requester::from(&user), &fixture.backend(), ())
        .await;
    let last = fixture.extension.log.lock().unwrap().last().cloned();
    assert!(response.status() != StatusCode::OK || last.unwrap().client.is_none());

    let nowhere = Proxy::new(
        Fixed::new(Err(not_found())),
        fixture
            .front_proxy
            .issue("front-proxy-client", Usage::Client, &[]),
    );
    let service: ApiService = serde_json::from_value(
        fixture
            .extension
            .api_service(&json!({"status": available()})),
    )
    .unwrap();
    nowhere.refresh([&service].into_iter());
    let Some(Route::Remote(backend)) = nowhere.route(GROUP, VERSION) else {
        panic!("no remote route");
    };
    let response = nowhere
        .proxy(request(), Requester::from(&user), &backend, ())
        .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(text(response).await, "service unavailable\n");
}

fn store() -> Store {
    Store::open(
        Box::new(Memory::new()),
        Registry::store_config(Config::default()),
    )
    .unwrap()
}

async fn registry() -> Arc<Registry> {
    let registry = Registry::new(store());
    registry.bootstrap().await.unwrap();
    Arc::new(registry)
}

fn stored(registry: &Registry, name: &str) -> Option<Value> {
    let target = ResourceScope::all(API_SERVICES.clone()).object(name);
    let bytes = registry.get(&target).ok()?;
    Some(serde_json::from_slice(&bytes).unwrap())
}

fn condition(registry: &Registry, name: &str) -> (String, String, String) {
    let object = stored(registry, name).unwrap_or_default();
    let field = |key: &str| {
        object["status"]["conditions"][0][key]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    (field("status"), field("reason"), field("message"))
}

/// A server's start over what is stored: its custom resources, not loaded yet, and its
/// aggregator, running.
fn started(store: &Store) -> (Arc<Registry>, CustomResources, Arc<Aggregator>) {
    let registry = Arc::new(Registry::new(store.clone()));
    let custom = CustomResources::new(Registry::clone(&registry));
    let front_proxy = Authority::new("front-proxy-ca");
    let aggregator = Arc::new(Aggregator::new(
        registry.clone(),
        Fixed::new(Err(not_found())),
        front_proxy.issue("front-proxy-client", Usage::Client, &[]),
        custom.loaded(),
    ));
    let custom = custom.on_served_change({
        let aggregator = aggregator.clone();
        move || aggregator.served_changed()
    });
    let running = aggregator.clone();
    tokio::spawn(async move { running.run().await });
    (registry, custom, aggregator)
}

#[tokio::test]
async fn a_start_keeps_the_apiservices_of_custom_resources_it_has_yet_to_load() {
    const KEPT: &str = "v1.example.com";
    const ORPHAN: &str = "v1.gone.example.com";
    let store = store();
    let registry = Registry::new(store.clone());
    registry.bootstrap().await.unwrap();
    let user = system_user("test");
    let create = async |scope: &ResourceScope, object: Value| {
        let body = object.to_string();
        let options = WriteOptions::default();
        let created = registry.create(&user, scope, body.as_bytes(), &options);
        created.await.unwrap();
    };
    let api_services = ResourceScope::all(API_SERVICES.clone());
    let definitions = ResourceScope::all(GroupVersionResource::from_static(
        "apiextensions.k8s.io",
        "v1",
        "customresourcedefinitions",
    ));
    let definition = json!({
        "metadata": {"name": "widgets.example.com"},
        "spec": {
            "group": "example.com",
            "scope": "Cluster",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object"}}}],
        },
    });
    create(&definitions, definition).await;
    for (name, group) in [(KEPT, "example.com"), (ORPHAN, "gone.example.com")] {
        let service = json!({
            "metadata": {"name": name, "labels": {AUTOMANAGED_LABEL: "true"}},
            "spec": {"group": group, "version": "v1", "groupPriorityMinimum": 1000,
                "versionPriority": 100},
        });
        create(&api_services, service).await;
    }
    let identity = |registry: &Registry| {
        let metadata = stored(registry, KEPT).unwrap()["metadata"].clone();
        (
            metadata["uid"].clone(),
            metadata["creationTimestamp"].clone(),
        )
    };
    let before = identity(&registry);

    let (registry, custom, aggregator) = started(&store);
    // The second round begins when the first is over.
    eventually("two rounds without the definitions", || {
        aggregator.served_changed();
        aggregator.generation() >= 2
    })
    .await;
    assert_eq!(identity(&registry), before);
    assert!(stored(&registry, ORPHAN).is_some());
    assert!(aggregator.registered().check().is_err());

    custom.sync().await.unwrap();
    eventually("the orphan goes", || stored(&registry, ORPHAN).is_none()).await;
    eventually("the start is over", || {
        aggregator.registered().check().is_ok()
    })
    .await;
    assert_eq!(identity(&registry), before);
}

#[tokio::test]
async fn the_controller_registers_local_group_versions_and_checks_remote_ones() {
    let registry = registry().await;
    let front_proxy = Authority::new("front-proxy-ca");
    let extension = Extension::start(&front_proxy.trust, &["h2", "http/1.1"]).await;
    let resolver = Fixed::new(Err(not_found()));
    let aggregator = Arc::new(Aggregator::new(
        registry.clone(),
        resolver.clone(),
        front_proxy.issue("front-proxy-client", Usage::Client, &[]),
        StartHook::finished(),
    ));
    let running = aggregator.clone();
    let controller = tokio::spawn(async move { running.run().await });
    let user = system_user("test");
    let scope = ResourceScope::all(API_SERVICES.clone());
    let options = WriteOptions::default();

    eventually("local APIServices exist", || {
        stored(&registry, "v1.").is_some() && stored(&registry, "v1.apps").is_some()
    })
    .await;
    let core = stored(&registry, "v1.").unwrap();
    assert_eq!(core["metadata"]["labels"][AUTOMANAGED_LABEL], "onstart");
    assert_eq!(core["spec"]["groupPriorityMinimum"], 18000);
    assert_eq!(
        condition(&registry, "v1."),
        (
            "True".to_owned(),
            "Local".to_owned(),
            "Local APIServices are always available".to_owned()
        )
    );
    assert!(stored(&registry, "v1.apiregistration.k8s.io").is_none());
    eventually("local group-versions are routed", || {
        matches!(aggregator.proxy().route("apps", "v1"), Some(Route::Local))
    })
    .await;
    assert!(aggregator.proxy().route(GROUP, VERSION).is_none());

    let misnamed = json!({"metadata": {"name": "wardle"}, "spec": {"group": GROUP,
        "version": VERSION, "groupPriorityMinimum": 2000, "versionPriority": 200}});
    let refused = registry
        .create(&user, &scope, misnamed.to_string().as_bytes(), &options)
        .await
        .unwrap_err();
    assert_eq!(refused.code, 422);
    assert!(
        refused
            .message
            .contains("must be `spec.version+\".\"+spec.group`"),
        "{}",
        refused.message
    );

    let object = extension.api_service(&json!({}));
    registry
        .create(&user, &scope, object.to_string().as_bytes(), &options)
        .await
        .unwrap();
    assert_eq!(
        stored(&registry, NAME).unwrap()["spec"]["service"]["port"],
        443
    );
    eventually("the missing service is reported", || {
        condition(&registry, NAME).1 == "ServiceNotFound"
    })
    .await;
    assert_eq!(
        condition(&registry, NAME),
        (
            "False".to_owned(),
            "ServiceNotFound".to_owned(),
            "service/api in \"wardle\" is not present".to_owned()
        )
    );
    let local = json!({"kind": "APIGroupDiscoveryList", "items": [
        {"metadata": {"name": "apps"}, "versions": [{"version": "v1", "freshness": "Current"}]}]});
    let stale = aggregator.discovery(&local);
    assert_eq!(stale["items"][1]["metadata"]["name"], GROUP);
    assert_eq!(stale["items"][1]["versions"][0]["freshness"], "Stale");

    // The service appears; a change of the APIService has it checked at once.
    *resolver.0.lock().unwrap() = Ok(extension.addr.into());
    let mut changed = stored(&registry, NAME).unwrap();
    changed["spec"]["versionPriority"] = 201.into();
    registry
        .update(
            &user,
            &scope.object(NAME),
            changed.to_string().as_bytes(),
            &options,
        )
        .await
        .unwrap();
    eventually("the APIService becomes available", || {
        condition(&registry, NAME).0 == "True"
    })
    .await;
    assert_eq!(
        condition(&registry, NAME),
        (
            "True".to_owned(),
            "Passed".to_owned(),
            "all checks passed".to_owned()
        )
    );
    let probe = extension.seen("/apis/wardle.example.com/v1alpha1");
    assert_eq!(probe.headers["x-remote-user"], "system:kube-aggregator");
    assert_eq!(probe.headers["x-remote-group"], "system:masters");
    assert_eq!(probe.client.as_deref(), Some("front-proxy-client"));

    eventually("the route is available", || {
        matches!(aggregator.proxy().route(GROUP, VERSION), Some(Route::Remote(b)) if b.available)
    })
    .await;
    eventually("discovery is fresh", || {
        aggregator.discovery(&local)["items"][1]["versions"][0]["freshness"] == "Current"
    })
    .await;
    let merged = aggregator.discovery(&local);
    assert_eq!(merged["items"][0]["metadata"]["name"], "apps");
    assert_eq!(
        merged["items"][1]["versions"][0]["resources"][0]["resource"],
        "flunders"
    );
    let groups = aggregator.api_group_list();
    assert!(
        groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["name"] == GROUP)
    );

    let openapi = crate::openapi::OpenApi::new();
    let described = async || {
        let request = http::HeaderMap::new();
        let answer = openapi.respond("/openapi/v2", None, &request, Some(&*aggregator));
        let body = answer.await.unwrap().unwrap().into_body();
        let body = crate::serve::read_body(body, 64 << 20).await.unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()
    };
    let merged_v2 = described().await;
    assert!(merged_v2["paths"]["/api/v1/pods"].is_object());
    assert!(merged_v2["definitions"]["com.example.wardle.Flunder"].is_object());
    let requests = extension.log.lock().unwrap().len();
    described().await;
    assert_eq!(extension.log.lock().unwrap().len(), requests);
    let mut index = json!({"paths": {}});
    aggregator.openapi_v3_index(&mut index).await;
    assert_eq!(
        index["paths"]["apis/wardle.example.com/v1alpha1"]["serverRelativeURL"],
        "/openapi/v3/apis/wardle.example.com/v1alpha1?hash=F00"
    );

    registry
        .delete(
            &user,
            &scope.object(NAME),
            &v8s_api::client::DeleteOptions::default(),
        )
        .await
        .unwrap();
    eventually("the route is gone", || {
        aggregator.proxy().route(GROUP, VERSION).is_none()
    })
    .await;
    assert_eq!(
        aggregator.discovery(&local)["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    controller.abort();
}

#[tokio::test]
async fn services_resolve_through_their_endpoint_slices() {
    let registry = registry().await;
    let user = system_user("test");
    let options = WriteOptions::default();
    let resolver = EndpointResolver::new(registry.clone());
    assert_eq!(
        resolver.resolve("default", "api", 443).await,
        Err(ResolveError::ServiceNotFound {
            namespace: "default".to_owned(),
            name: "api".to_owned(),
        })
    );

    let services = GroupVersionResource::from_static("", "v1", "services");
    let service = json!({"metadata": {"name": "api"}, "spec": {"clusterIP": "10.0.0.9",
        "ports": [{"name": "https", "port": 443, "protocol": "TCP", "targetPort": 8443}]}});
    registry
        .create(
            &user,
            &ResourceScope::namespaced(services.clone(), "default"),
            service.to_string().as_bytes(),
            &options,
        )
        .await
        .unwrap();
    assert!(matches!(
        resolver.resolve("default", "api", 443).await,
        Err(ResolveError::NoEndpointSlices { .. })
    ));

    let slices = GroupVersionResource::from_static("discovery.k8s.io", "v1", "endpointslices");
    for (name, owner, address) in [
        ("api-1", "api", "10.42.0.7"),
        ("other-1", "other", "10.42.0.8"),
    ] {
        let slice = json!({
            "metadata": {"name": name, "labels": {"kubernetes.io/service-name": owner}},
            "addressType": "IPv4",
            "endpoints": [{"addresses": [address], "conditions": {"ready": true}}],
            "ports": [{"name": "https", "port": 8443, "protocol": "TCP"}],
        });
        registry
            .create(
                &user,
                &ResourceScope::namespaced(slices.clone(), "default"),
                slice.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
    }
    assert_eq!(
        resolver.resolve("default", "api", 443).await,
        Ok(Destination {
            addr: "10.42.0.7:8443".parse().unwrap(),
            authority: "10.42.0.7:8443".to_owned(),
        })
    );
    assert!(matches!(
        resolver.resolve("default", "api", 80).await,
        Err(ResolveError::NoServicePort { port: 80, .. })
    ));

    for (name, stands_for) in [("away", "192.0.2.7"), ("inside", "169.254.169.254")] {
        let service = json!({"metadata": {"name": name},
            "spec": {"type": "ExternalName", "externalName": stands_for}});
        registry
            .create(
                &user,
                &ResourceScope::namespaced(services.clone(), "default"),
                service.to_string().as_bytes(),
                &options,
            )
            .await
            .unwrap();
    }
    // The port is the one asked for: such a Service lists none.
    assert_eq!(
        resolver.resolve("default", "away", 8443).await,
        Ok(Destination {
            addr: "192.0.2.7:8443".parse().unwrap(),
            authority: "192.0.2.7:8443".to_owned(),
        })
    );
    assert_eq!(
        resolver.resolve("default", "inside", 443).await,
        Err(ResolveError::ExternalName(
            "lookup 169.254.169.254: address not allowed".to_owned()
        ))
    );
}

#[tokio::test]
async fn the_authentication_configmap_is_reconciled() {
    const CA: &str = "-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----\n";
    let registry = registry().await;
    let info = AuthenticationInfo {
        client_ca: CA.to_owned(),
        request_header_ca: CA.to_owned(),
        request_header: RequestHeaderConfig::new(vec!["front-proxy-client".to_owned()]),
    };
    let config_maps = GroupVersionResource::from_static("", "v1", "configmaps");
    let target = ResourceScope::namespaced(config_maps, "kube-system")
        .object("extension-apiserver-authentication");
    let read = || -> Value { serde_json::from_slice(&registry.get(&target).unwrap()).unwrap() };

    authentication::reconcile(&registry, &info).await.unwrap();
    let first = read();
    assert_eq!(first["data"]["client-ca-file"], CA);
    assert_eq!(first["data"]["requestheader-client-ca-file"], CA);
    assert_eq!(
        first["data"]["requestheader-allowed-names"],
        r#"["front-proxy-client"]"#
    );
    assert_eq!(
        first["data"]["requestheader-username-headers"],
        r#"["X-Remote-User"]"#
    );
    assert_eq!(first["data"].as_object().unwrap().len(), 7);

    authentication::reconcile(&registry, &info).await.unwrap();
    assert_eq!(
        read()["metadata"]["resourceVersion"],
        first["metadata"]["resourceVersion"]
    );

    let rotated = AuthenticationInfo {
        client_ca: CA.replace("QQ==", "Qg=="),
        ..info
    };
    authentication::reconcile(&registry, &rotated)
        .await
        .unwrap();
    let data = read()["data"].clone();
    assert_eq!(data["client-ca-file"], format!("{CA}{}", rotated.client_ca));
    assert_eq!(data["requestheader-client-ca-file"], CA);
}
