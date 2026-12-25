use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::sign::SingleCertAndKey;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use v8s_api::client::BoxFuture;
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::inspect;
use v8s_crypto::tls::{certified_key, mutual_server_config, server_config};

use super::location::{self, Security};
use super::proxy::ServingKeys;
use super::rewrite::{Rewriter, clean};
use super::*;
use crate::authn::LookupError;
use crate::authz::Authorization;
use crate::egress::{Connection, Direct};
use crate::pki::{KUBELET_CLIENT, LEAF_LIFETIME, Pki, PkiConfig, node_serving};
use crate::serve::full;

// ---- fixtures ----

/// The address the node and the pods of these tests claim; a dialer sends everything
/// to the loopback listener with the port that was asked for.
const NODE_IP: &str = "192.0.2.10";
const POD_IP: &str = "10.42.0.7";

#[derive(Default)]
struct Fake {
    objects: HashMap<(&'static str, String, String), Value>,
    slices: Vec<Value>,
    /// What admission makes of the options; without it they stay as they are.
    admission: Option<fn(Value) -> Result<Value, Status>>,
}

impl Fake {
    fn with(mut self, resource: &'static str, object: Value) -> Self {
        let namespace = object["metadata"]["namespace"].as_str().unwrap_or("");
        let name = object["metadata"]["name"].as_str().unwrap();
        self.objects
            .insert((resource, namespace.to_owned(), name.to_owned()), object);
        self
    }
}

impl Objects for Fake {
    fn get(
        &self,
        resource: &'static str,
        namespace: Option<&str>,
        name: &str,
    ) -> Result<Value, Status> {
        let key = (
            resource,
            namespace.unwrap_or("").to_owned(),
            name.to_owned(),
        );
        self.objects
            .get(&key)
            .cloned()
            .ok_or_else(|| Status::not_found(&GroupResource::new("", resource), name))
    }

    fn endpoint_slices(&self, namespace: &str, service: &str) -> Result<Vec<Value>, Status> {
        Ok(self
            .slices
            .iter()
            .filter(|slice| {
                slice["metadata"]["namespace"] == namespace
                    && slice["metadata"]["labels"][SERVICE_LABEL] == service
            })
            .cloned()
            .collect())
    }

    fn admit_connect<'a>(
        &'a self,
        _: &'a UserInfo,
        _: &'a RequestInfo,
        _: &'a str,
        options: Value,
    ) -> BoxFuture<'a, Result<Value, Status>> {
        let admitted = match self.admission {
            Some(admission) => admission(options),
            None => Ok(options),
        };
        Box::pin(std::future::ready(admitted))
    }
}

fn node(port: u16) -> Value {
    json!({
        "metadata": {"name": "n1"},
        "status": {
            "addresses": [
                {"type": "Hostname", "address": "n1.example"},
                {"type": "InternalIP", "address": NODE_IP},
            ],
            "daemonEndpoints": {"kubeletEndpoint": {"Port": port}},
        },
    })
}

fn pod(name: &str, containers: &[&str], port: u16) -> Value {
    let containers: Vec<_> = containers
        .iter()
        .map(|name| json!({"name": name, "ports": [{"containerPort": port}]}))
        .collect();
    json!({
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"nodeName": "n1", "containers": containers},
        "status": {"podIP": POD_IP, "podIPs": [{"ip": POD_IP}]},
    })
}

fn cluster(kubelet_port: u16, pod_port: u16) -> Fake {
    Fake::default()
        .with("nodes", node(kubelet_port))
        .with("pods", pod("web", &["app"], pod_port))
        .with("pods", pod("pair", &["app", "sidecar"], pod_port))
}

/// Connects to the loopback, whatever host is asked for, and remembers the hosts.
#[derive(Default)]
struct Loopback(Mutex<Vec<String>>);

impl Dialer for Loopback {
    fn dial<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<Box<dyn Connection>>> {
        self.0.lock().unwrap().push(host.to_owned());
        Direct.dial("127.0.0.1", port)
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "v8s-streaming-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        Self(std::env::temp_dir().join(name))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pki() -> (Pki, TempDir) {
    let dir = TempDir::new();
    let config = PkiConfig {
        dir: dir.0.clone(),
        key_type: KeyType::DEFAULT,
        cluster_domain: "cluster.local".to_owned(),
        service_ip: IpAddr::from([10, 43, 0, 1]),
        dns_names: Vec::new(),
        ip_addresses: Vec::new(),
    };
    (Pki::load_or_create(config, SystemTime::now()).unwrap(), dir)
}

/// What a backend saw of a request.
#[derive(Debug, Clone)]
struct Seen {
    line: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    /// Common name of the client certificate, for TLS backends that ask for one.
    client: Option<String>,
}

async fn read_head<R: tokio::io::AsyncRead + Unpin>(
    io: &mut R,
) -> (String, HashMap<String, String>) {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(io.read_u8().await.unwrap());
    }
    let head = String::from_utf8(head).unwrap();
    let mut lines = head.trim_end().split("\r\n");
    let first = lines.next().unwrap().to_owned();
    let headers = lines
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    (first, headers)
}

type Answer = fn(&Seen) -> Vec<u8>;

/// A backend that answers each connection's one request with `answer`; after an answer
/// that switches protocols it echoes what it receives.
struct Backend {
    port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Backend {
    fn last(&self) -> Seen {
        self.seen.lock().unwrap().last().cloned().unwrap()
    }

    async fn start(tls: Option<TlsAcceptor>, answer: Answer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (tls, record) = (tls.clone(), record.clone());
                tokio::spawn(async move {
                    match tls {
                        None => serve_backend(stream, None, answer, record).await,
                        Some(acceptor) => {
                            // A client that refuses the certificate never gets this far.
                            let Ok(stream) = acceptor.accept(stream).await else {
                                return;
                            };
                            let client = stream
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|chain| inspect(chain.first()?).ok()?.common_name);
                            serve_backend(stream, client, answer, record).await;
                        }
                    }
                });
            }
        });
        Self { port, seen }
    }

    async fn plain(answer: Answer) -> Self {
        Self::start(None, answer).await
    }

    /// A kubelet: its certificate names the node's address and it insists on a client
    /// certificate of the cluster authority.
    async fn kubelet(pki: &Pki, answer: Answer) -> Self {
        Self::kubelet_named(pki, pki, NODE_IP, answer).await
    }

    async fn kubelet_named(issuer: &Pki, clients: &Pki, address: &str, answer: Answer) -> Self {
        let addresses = [address.parse().unwrap()];
        let spec = node_serving("system:node:n1", &[], &addresses);
        let identity = issuer
            .kubelet_ca()
            .issue_with_key(&spec, KeyType::DEFAULT, LEAF_LIFETIME, SystemTime::now())
            .unwrap();
        let key = certified_key(vec![identity.certificate.clone()], &identity.private_key).unwrap();
        let resolver = Arc::new(SingleCertAndKey::from(key));
        let config = mutual_server_config(clients.client_ca().trust(), resolver).unwrap();
        Self::start(Some(TlsAcceptor::from(Arc::new(config))), answer).await
    }

    /// A pod that serves TLS with a certificate nobody in the cluster issued.
    async fn stranger(answer: Answer) -> Self {
        let (other, _dir) = pki();
        let identity = other.issue_serving(SystemTime::now()).unwrap();
        let key = certified_key(vec![identity.certificate.clone()], &identity.private_key).unwrap();
        let resolver = Arc::new(SingleCertAndKey::from(key));
        let config = server_config(other.client_ca().trust(), resolver).unwrap();
        Self::start(Some(TlsAcceptor::from(Arc::new(config))), answer).await
    }
}

async fn serve_backend<S>(
    mut stream: S,
    client: Option<String>,
    answer: Answer,
    record: Arc<Mutex<Vec<Seen>>>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (line, headers) = read_head(&mut stream).await;
    let length = headers
        .get("content-length")
        .map_or(0, |length| length.parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    let seen = Seen {
        line,
        headers,
        body,
        client,
    };
    let response = answer(&seen);
    record.lock().unwrap().push(seen);
    stream.write_all(&response).await.unwrap();
    if response.starts_with(b"HTTP/1.1 101") {
        let mut buffer = [0; 1024];
        while let Ok(read) = stream.read(&mut buffer).await {
            if read == 0 || stream.write_all(&buffer[..read]).await.is_err() {
                break;
            }
        }
    }
    let _ = stream.shutdown().await;
}

fn ok(content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Allows the verbs it lists and nothing else.
struct Verbs(&'static [&'static str]);

impl Authorizer for Verbs {
    fn authorize(&self, attributes: &Attributes<'_>) -> Authorization {
        if self.0.contains(&attributes.verb) {
            Authorization::allow("")
        } else {
            Authorization::no_opinion("not in the test's list")
        }
    }
}

/// Node `n1` serves with the key it is made with, or with any when there is none.
struct N1(Option<[u8; 48]>);

impl ServingKeys for N1 {
    fn serves(&self, node: &str, pin: &[u8]) -> Result<bool, LookupError> {
        Ok(node == "n1" && self.0.is_none_or(|key| key == pin))
    }

    fn withdrawal(&self, _: &str) -> Option<Withdrawal> {
        None
    }
}

struct Rig {
    address: SocketAddr,
    dialed: Arc<Loopback>,
}

/// The module behind a plain HTTP/1.1 listener, for a caller allowed `verbs`.
async fn rig(pki: &Pki, objects: Fake, verbs: &'static [&'static str]) -> Rig {
    rig_trusting(pki, objects, verbs, None).await
}

/// As [`rig`], where node `n1` serves with the key of the pin `serving`.
async fn rig_trusting(
    pki: &Pki,
    objects: Fake,
    verbs: &'static [&'static str],
    serving: Option<[u8; 48]>,
) -> Rig {
    let identity = pki.issue_kubelet_client(SystemTime::now()).unwrap();
    let dialed = Arc::new(Loopback::default());
    let mut unauthenticated = insecure_client_config_without_server_verification(None).unwrap();
    unauthenticated.alpn_protocols = vec![b"http/1.1".to_vec()];
    let streaming = Arc::new(Streaming {
        objects: Box::new(objects),
        transport: Transport {
            dialer: dialed.clone(),
            nodes: Box::new(N1(serving)),
            kubelet: Arc::new(kubelet_client(pki.kubelet_ca().trust(), &identity).unwrap()),
            unauthenticated: Arc::new(unauthenticated),
        },
        rotation: AtomicUsize::new(0),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, remote) = listener.accept().await.unwrap();
            let streaming = streaming.clone();
            let service = service_fn(move |request: Request<Incoming>| {
                let streaming = streaming.clone();
                async move {
                    let (parts, body) = request.into_parts();
                    let info =
                        RequestInfo::resolve(&parts.method, parts.uri.path(), parts.uri.query())
                            .unwrap();
                    assert!(Streaming::serves(&info), "{}", parts.uri);
                    let user = UserInfo {
                        name: "jane".to_owned(),
                        ..UserInfo::default()
                    };
                    let caller = Caller {
                        info: &info,
                        user: &user,
                        authorizer: &Verbs(verbs),
                        remote: remote.ip(),
                    };
                    let response = streaming.answer(&parts, body, &caller, ()).await;
                    Ok::<_, Infallible>(response.unwrap_or_else(|status| {
                        let mut response = Response::new(full(status.message.clone()));
                        *response.status_mut() = StatusCode::from_u16(status.code).unwrap();
                        response
                    }))
                }
            });
            tokio::spawn(
                server_http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades(),
            );
        }
    });
    Rig { address, dialed }
}

struct Reply {
    status: String,
    headers: HashMap<String, String>,
    body: String,
}

/// One request on a connection of its own.
async fn request(rig: &Rig, method: &str, target: &str, extra: &str, body: &str) -> Reply {
    let mut stream = tokio::net::TcpStream::connect(rig.address).await.unwrap();
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: api.example:6443\r\nConnection: close\r\n\
         Authorization: Bearer secret\r\nImpersonate-User: root\r\n{extra}\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let (status, headers) = read_head(&mut stream).await;
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    let rest = String::from_utf8(rest).unwrap();
    let body = if headers.get("transfer-encoding").map(String::as_str) == Some("chunked") {
        let mut out = String::new();
        let mut rest = rest.as_str();
        while let Some((size, tail)) = rest.split_once("\r\n") {
            let size = usize::from_str_radix(size, 16).unwrap();
            if size == 0 {
                break;
            }
            out.push_str(&tail[..size]);
            rest = &tail[size + 2..];
        }
        out
    } else {
        rest
    };
    Reply {
        status,
        headers,
        body,
    }
}

async fn get(rig: &Rig, target: &str) -> Reply {
    request(rig, "GET", target, "", "").await
}

const PODS: &str = "/api/v1/namespaces/default/pods";

// ---- links and redirects ----

#[test]
fn urls_lead_back_through_the_proxy() {
    let rewriter = Rewriter {
        prepend: "/api/v1/namespaces/default/pods/web/proxy",
        backend_host: "10.42.0.7:8080",
        request_host: "api.example:6443",
    };
    let p = "/api/v1/namespaces/default/pods/web/proxy";
    let table: [(&str, Option<String>); 14] = [
        ("/rewriteme", Some(format!("{p}/rewriteme"))),
        ("/", Some(format!("{p}/"))),
        ("/a/b/?x=/y#z", Some(format!("{p}/a/b/?x=/y#z"))),
        ("/a/../b//c", Some(format!("{p}/b/c"))),
        // Already below the proxy.
        (&format!("{p}/there"), Some(format!("{p}/there"))),
        // The backend's own name is dropped.
        ("http://10.42.0.7:8080/x", Some(format!("{p}/x"))),
        ("//10.42.0.7:8080/x?q", Some(format!("{p}/x?q"))),
        // The server's name is kept.
        (
            "https://api.example:6443/x",
            Some(format!("https://api.example:6443{p}/x")),
        ),
        // Relative links resolve by themselves; other hosts are not ours.
        ("relative/path", None),
        ("", None),
        ("#top", None),
        ("http://elsewhere.example/x", None),
        ("mailto:someone@example.com", None),
        ("javascript:void(0)", None),
    ];
    for (url, expected) in table {
        assert_eq!(rewriter.url(url), expected, "{url}");
    }
    assert_eq!(clean("/a/./b/../../.."), "/");
}

#[test]
fn html_links_are_rewritten_and_everything_else_is_kept() {
    let rewriter = Rewriter {
        prepend: "/proxy",
        backend_host: "10.42.0.7:8080",
        request_host: "api.example:6443",
    };
    let table = [
        (
            r#"<a href="/rewriteme">test</a>"#,
            r#"<a href="/proxy/rewriteme">test</a>"#,
        ),
        (
            "<A  HREF='/x'  class=big>t</A>",
            r#"<A  HREF="/proxy/x"  class=big>t</A>"#,
        ),
        (
            "<img src=/pic.png alt=x>",
            r#"<img src="/proxy/pic.png" alt=x>"#,
        ),
        (
            r#"<form action="/post?a=1&amp;b=2"><input formaction="/f"/></form>"#,
            r#"<form action="/proxy/post?a=1&amp;b=2"><input formaction="/proxy/f"/></form>"#,
        ),
        // Not URL attributes of their elements, relative, or elsewhere.
        (
            r#"<p href="/x"><a title="/x" href="y"><a href="http://o.example/">"#,
            r#"<p href="/x"><a title="/x" href="y"><a href="http://o.example/">"#,
        ),
        // Text that looks like markup is not markup.
        (
            r#"<!-- <a href="/x"> --><script>var s = '<a href="/x">';</script><a href="/y">"#,
            r#"<!-- <a href="/x"> --><script>var s = '<a href="/x">';</script><a href="/proxy/y">"#,
        ),
        (
            r#"<script src="/app.js"></script><style>a < b</style>1 < 2 <a href="/z">"#,
            r#"<script src="/proxy/app.js"></script><style>a < b</style>1 < 2 <a href="/proxy/z">"#,
        ),
        // A reference that is not understood leaves the value alone.
        (r#"<a href="/x&copy;">"#, r#"<a href="/x&copy;">"#),
        // Unfinished markup passes as it came.
        (r#"<a href="/x"#, r#"<a href="/x"#),
        (r#"text <a href="/x"> <"#, r#"text <a href="/proxy/x"> <"#),
        ("<!doctype html><br/></p>", "<!doctype html><br/></p>"),
    ];
    for (html, expected) in table {
        let rewritten = rewriter.html(html.as_bytes());
        assert_eq!(String::from_utf8(rewritten).unwrap(), expected, "{html}");
    }
}

#[test]
fn arbitrary_bytes_never_panic_the_rewriter() {
    let rewriter = Rewriter {
        prepend: "/proxy",
        backend_host: "h",
        request_host: "r",
    };
    let alphabet = b"<>a/ =\"'!-&;#x.hrefscipt\n\xff";
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..20_000 {
        let mut html = Vec::new();
        for _ in 0..(state % 40) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            html.push(alphabet[(state % alphabet.len() as u64) as usize]);
        }
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let _ = rewriter.html(&html);
    }
}

// ---- locations ----

#[test]
fn scheme_name_and_port() {
    let table = [
        ("foo", Some(("", "foo", ""))),
        ("foo:bar", Some(("", "foo", "bar"))),
        ("https:foo:bar", Some(("https", "foo", "bar"))),
        ("http:foo:80", Some(("http", "foo", "80"))),
        ("https:foo:", Some(("https", "foo", ""))),
        ("", None),
        (":8080", None),
        ("ftp:foo:21", None),
        ("https::443", None),
        ("a:b:c:d", None),
    ];
    for (id, expected) in table {
        assert_eq!(location::split_scheme_name_port(id), expected, "{id}");
    }
}

#[test]
fn the_container_of_a_request() {
    let single = pod("web", &["app"], 80);
    let mut pair = pod("pair", &["app", "sidecar"], 80);
    pair["spec"]["initContainers"] = json!([{"name": "setup"}]);
    pair["spec"]["ephemeralContainers"] = json!([{"name": "debug"}]);
    let message = |result: Result<String, Status>| result.unwrap_err().message;
    assert_eq!(location::container(&single, "").unwrap(), "app");
    assert_eq!(location::container(&pair, "sidecar").unwrap(), "sidecar");
    assert_eq!(location::container(&pair, "setup").unwrap(), "setup");
    assert_eq!(location::container(&pair, "debug").unwrap(), "debug");
    assert_eq!(
        message(location::container(&pair, "")),
        "a container name must be specified for pod pair, choose one of: [setup app sidecar debug]"
    );
    assert_eq!(
        message(location::container(&pair, "nope")),
        "container nope is not valid for pod pair"
    );
    let empty = json!({"metadata": {"name": "none"}, "spec": {}});
    assert_eq!(
        message(location::container(&empty, "")),
        "a container name must be specified for pod none"
    );
}

#[test]
fn the_kubelet_of_a_node() {
    let objects = cluster(10255, 80);
    let kubelet = location::kubelet(&objects, "n1").unwrap();
    assert_eq!(
        (kubelet.security, kubelet.host.as_str(), kubelet.port),
        (Security::Kubelet, NODE_IP, 10255)
    );
    let named = Fake::default().with(
        "nodes",
        json!({"metadata": {"name": "n1"}, "status": {"addresses": [
            {"type": "ExternalIP", "address": "203.0.113.5"},
            {"type": "Hostname", "address": "n1.example"},
        ]}}),
    );
    let kubelet = location::kubelet(&named, "n1").unwrap();
    assert_eq!(
        (kubelet.host.as_str(), kubelet.port),
        ("203.0.113.5", 10250)
    );
    let bare = Fake::default().with("nodes", json!({"metadata": {"name": "n1"}}));
    let error = location::kubelet(&bare, "n1").unwrap_err();
    assert_eq!(error.code, 500);
    assert!(error.message.contains("no preferred addresses found"));
    assert_eq!(location::kubelet(&bare, "n2").unwrap_err().code, 404);
}

#[test]
fn the_pod_of_a_proxy_request() {
    let objects = cluster(10250, 8080)
        .with("pods", {
            let mut local = pod("local", &["app"], 80);
            local["status"] = json!({"podIP": "127.0.0.1"});
            local
        })
        .with("pods", {
            let mut pending = pod("pending", &["app"], 80);
            pending["status"] = json!({});
            pending
        })
        .with(
            "pods",
            json!({
                "metadata": {"name": "portless", "namespace": "default"},
                "spec": {"containers": [{"name": "app"}]},
                "status": {"podIP": "fd00::7"},
            }),
        );
    let proxy = |id| location::pod_proxy(&objects, "default", id);
    let found = |id| {
        let backend = proxy(id).unwrap();
        (backend.security, backend.authority())
    };
    assert_eq!(found("web"), (Security::Plain, "10.42.0.7:8080".to_owned()));
    assert_eq!(
        found("web:81"),
        (Security::Plain, "10.42.0.7:81".to_owned())
    );
    assert_eq!(
        found("http:web:"),
        (Security::Plain, "10.42.0.7:8080".to_owned())
    );
    assert_eq!(
        found("https:web:443"),
        (Security::Unauthenticated, "10.42.0.7:443".to_owned())
    );
    assert_eq!(
        found("portless"),
        (Security::Plain, "[fd00::7]:80".to_owned())
    );
    assert_eq!(
        found("https:portless:"),
        (Security::Unauthenticated, "[fd00::7]:443".to_owned())
    );
    for (id, code, message) in [
        ("local", 400, "address not allowed"),
        ("pending", 400, "address not allowed"),
        ("web:http", 400, "invalid pod request \"web:http\""),
        ("web:70000", 400, "invalid pod request \"web:70000\""),
        ("ftp:web:21", 400, "invalid pod request \"ftp:web:21\""),
        ("gone", 404, "pods \"gone\" not found"),
    ] {
        let error = proxy(id).unwrap_err();
        assert_eq!(
            (error.code, error.message.as_str()),
            (code, message),
            "{id}"
        );
    }
}

#[test]
fn addresses_the_server_does_not_proxy_to() {
    for allowed in [
        "10.42.0.7",
        "192.168.1.1",
        "8.8.8.8",
        "fd00::1",
        "2001:db8::1",
    ] {
        assert!(
            crate::egress::is_global_unicast(allowed.parse().unwrap()),
            "{allowed}"
        );
    }
    for refused in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(
            !crate::egress::is_global_unicast(refused.parse().unwrap()),
            "{refused}"
        );
    }
}

fn slice(name: &str, family: &str, ports: &Value, endpoints: &Value) -> Value {
    json!({
        "metadata": {"name": name, "namespace": "default", "labels": {SERVICE_LABEL: "svc"}},
        "addressType": family,
        "ports": ports,
        "endpoints": endpoints,
    })
}

fn endpoint(ip: &str, pod: &str, ready: Option<bool>) -> Value {
    let mut endpoint = json!({
        "addresses": [ip],
        "targetRef": {"kind": "Pod", "namespace": "default", "name": pod},
    });
    if let Some(ready) = ready {
        endpoint["conditions"] = json!({"ready": ready});
    }
    endpoint
}

fn pod_at(name: &str, ip: &str) -> Value {
    let mut pod = pod(name, &["app"], 80);
    pod["status"] = json!({"podIPs": [{"ip": ip}]});
    pod
}

#[test]
fn the_endpoint_of_a_service_proxy_request() {
    let mut objects = Fake::default()
        .with(
            "services",
            json!({
                "metadata": {"name": "svc", "namespace": "default"},
                "spec": {"clusterIP": "10.43.0.9", "ports": [
                    {"name": "web", "port": 80},
                    {"name": "", "port": 81},
                ]},
            }),
        )
        .with("pods", pod_at("a", "10.42.0.1"))
        .with("pods", pod_at("b", "10.42.0.2"))
        .with("pods", pod_at("c", "10.42.0.3"))
        .with("pods", pod_at("six", "fd00::6"));
    objects.slices = vec![
        slice(
            "v6",
            "IPv6",
            &json!([{"name": "web", "port": 8080}]),
            &json!([endpoint("fd00::6", "six", Some(true))]),
        ),
        slice(
            "v4",
            "IPv4",
            &json!([{"name": "web", "port": 8080}, {"name": "", "port": 8081}, {"name": "tls", "port": 8443}]),
            &json!([
                endpoint("10.42.0.1", "a", Some(true)),
                endpoint("10.42.0.2", "b", Some(false)),
                endpoint("10.42.0.3", "c", None),
                // Claims an address that is not its pod's.
                endpoint("10.42.0.99", "a", Some(true)),
                // Names no pod at all.
                json!({"addresses": ["169.254.169.254"]}),
            ]),
        ),
    ];
    let proxy = |id, rotation| {
        location::service_proxy(&objects, "default", id, rotation)
            .map(|backend| (backend.security, backend.authority()))
    };
    let plain = |authority: &str| Ok((Security::Plain, authority.to_owned()));
    // The family of the Service goes first, and only ready pods of the namespace count.
    assert_eq!(proxy("svc:web", 0), plain("10.42.0.1:8080"));
    assert_eq!(proxy("svc:web", 1), plain("10.42.0.3:8080"));
    assert_eq!(proxy("svc:web", 2), plain("10.42.0.3:8080"));
    assert_eq!(proxy("svc:web", 3), plain("10.42.0.1:8080"));
    assert_eq!(proxy("svc:80", 0), plain("10.42.0.1:8080"));
    assert_eq!(proxy("svc:81", 0), plain("10.42.0.1:8081"));
    assert_eq!(proxy("svc", 0), plain("10.42.0.1:8081"));
    assert_eq!(
        proxy("https:svc:tls", 0),
        Ok((Security::Unauthenticated, "10.42.0.1:8443".to_owned()))
    );
    for (id, code, message) in [
        (
            "svc:82",
            503,
            "no service port 82 found for service \"svc\"",
        ),
        (
            "svc:nope",
            503,
            "no endpoints available for service \"svc\"",
        ),
        (
            "other:web",
            503,
            "no endpoints available for service \"other\"",
        ),
        ("other:80", 404, "services \"other\" not found"),
        ("a:b:c:d", 400, "invalid service request \"a:b:c:d\""),
    ] {
        let error = proxy(id, 0).unwrap_err();
        assert_eq!(
            (error.code, error.message.as_str()),
            (code, message),
            "{id}"
        );
    }
}

#[tokio::test]
async fn the_node_of_a_proxy_request() {
    let addressed = |name: &str, kind: &str, address: &str| {
        json!({"metadata": {"name": name}, "status": {"addresses": [
            {"type": kind, "address": address},
        ]}})
    };
    let objects = cluster(10250, 80)
        .with("nodes", addressed("here", "InternalIP", "127.0.0.1"))
        .with(
            "nodes",
            addressed("mapped", "InternalIP", "::ffff:127.0.0.1"),
        )
        .with("nodes", addressed("named", "Hostname", "localhost"))
        .with("nodes", addressed("six", "InternalIP", "::ffff:192.0.2.10"));
    let found = |backend: location::Backend| (backend.security, backend.authority());
    let kubelet = (Security::Kubelet, format!("{NODE_IP}:10250"));
    assert_eq!(
        found(location::node_proxy(&objects, "n1").await.unwrap()),
        kubelet
    );
    assert_eq!(
        found(location::node_proxy(&objects, "n1:10250").await.unwrap()),
        kubelet
    );
    // The kubelet's port is the kubelet, whatever scheme is asked for.
    assert_eq!(
        found(
            location::node_proxy(&objects, "http:n1:10250")
                .await
                .unwrap()
        ),
        kubelet
    );
    assert_eq!(
        found(location::node_proxy(&objects, "n1:9100").await.unwrap()),
        (Security::Plain, format!("{NODE_IP}:9100"))
    );
    assert_eq!(
        found(
            location::node_proxy(&objects, "https:n1:9100")
                .await
                .unwrap()
        ),
        (Security::Unauthenticated, format!("{NODE_IP}:9100"))
    );
    // What is dialled on another port is the address that was checked, as it was read.
    assert_eq!(
        location::node_proxy(&objects, "six:9100").await.unwrap(),
        location::Backend {
            security: Security::Plain,
            kubelet_of: None,
            host: "::ffff:192.0.2.10".to_owned(),
            port: 9100,
        }
    );
    for (id, code, message) in [
        ("here", 400, "address not allowed"),
        ("here:9100", 400, "address not allowed"),
        // An IPv4 address written as IPv6 is judged as the IPv4 address it is.
        ("mapped:9100", 400, "address not allowed"),
        // A name is judged by what it resolves to.
        ("named:9100", 400, "address not allowed"),
        ("n1:metrics", 400, "invalid node request \"n1:metrics\""),
        ("gone", 404, "nodes \"gone\" not found"),
    ] {
        let error = location::node_proxy(&objects, id).await.unwrap_err();
        assert_eq!(
            (error.code, error.message.as_str()),
            (code, message),
            "{id}"
        );
    }
}

// ---- requests ----

#[test]
fn requests_the_module_answers() {
    let serves = |method: Method, path: &str| {
        Streaming::serves(&RequestInfo::resolve(&method, path, None).unwrap())
    };
    for path in [
        "/api/v1/namespaces/default/pods/web/log",
        "/api/v1/namespaces/default/pods/web/exec",
        "/api/v1/namespaces/default/pods/web/attach",
        "/api/v1/namespaces/default/pods/web/portforward",
        "/api/v1/namespaces/default/pods/web/proxy",
        "/api/v1/namespaces/default/pods/https:web:443/proxy/a/b",
        "/api/v1/namespaces/default/services/svc:web/proxy/",
        "/api/v1/nodes/n1/proxy/metrics",
    ] {
        assert!(serves(Method::GET, path), "{path}");
        assert!(serves(Method::POST, path), "{path}");
    }
    for path in [
        "/api/v1/namespaces/default/pods/web",
        "/api/v1/namespaces/default/pods/web/status",
        "/api/v1/namespaces/default/pods/web/ephemeralcontainers",
        "/api/v1/namespaces/default/pods",
        "/api/v1/namespaces/default/services/svc/status",
        "/api/v1/namespaces/default/configmaps/proxy/proxy",
        "/api/v1/nodes/n1/status",
        "/api/v1/nodes",
        "/apis/apps/v1/namespaces/default/deployments/web/proxy",
        "/apis/example.com/v1/namespaces/default/pods/web/exec",
        "/api/v1/namespaces/default/nodes/n1/proxy/metrics",
        "/api/v1/pods/web/exec",
        "/api/v1/services/svc/proxy",
        "/healthz",
    ] {
        assert!(!serves(Method::GET, path), "{path}");
    }
}

/// The options a GET of `path` with `query` asks for.
fn asked(path: &str, query: &str) -> Result<Value, Status> {
    let info = RequestInfo::resolve(&Method::GET, path, Some(query)).unwrap();
    connect_options(&info, query).map(|(kind, mut options)| {
        assert_eq!(options["kind"], kind);
        assert_eq!(options["apiVersion"], "v1");
        let fields = options.as_object_mut().unwrap();
        fields.remove("kind");
        fields.remove("apiVersion");
        options
    })
}

#[test]
fn paths_of_proxy_requests() {
    let p = "/api/v1/namespaces/default/pods/web/proxy";
    let table = [
        ("", None, ""),
        ("/", Some("/"), "/"),
        ("/a/b", Some("/a/b"), "/a/b"),
        ("/a/b/", Some("/a/b/"), "/a/b/"),
        ("/a%20b/c%2Fd", Some("/a b/c/d"), "/a%20b/c/d"),
        ("/a%3Fb%25", Some("/a?b%"), "/a%3Fb%25"),
        ("//a/./b", Some("/a/b"), "/a/b"),
        ("/a/../../../etc/passwd", Some("/etc/passwd"), "/etc/passwd"),
        ("/%2e%2e/%2E%2e/x", Some("/x"), "/x"),
        ("/a%2F..%2Fx", Some("/x"), "/x"),
        ("/.%2e/x/", Some("/x/"), "/x/"),
        ("/../", Some("/"), "/"),
    ];
    for (below, shown, sent) in table {
        let path = format!("{p}{below}");
        let options = asked(&path, "path=/other").unwrap();
        let expected = shown.map_or_else(|| json!({}), |shown| json!({"path": shown}));
        assert_eq!(options, expected, "{below}");
        assert_eq!(escaped(text(&options, "path")), sent, "{below}");
        assert_eq!(proxy_prefix(&path, 7), p, "{below}");
    }
    let node = "/api/v1/nodes/n1/proxy/stats/summary";
    assert_eq!(asked(node, "").unwrap(), json!({"path": "/stats/summary"}));
    assert_eq!(proxy_prefix(node, 5), "/api/v1/nodes/n1/proxy");
}

#[test]
fn log_requests() {
    let parse = |query| log_options(query, "web");
    let kubelet = |query| parse(query).unwrap().query;
    assert_eq!(parse("").unwrap(), LogOptions::default());
    assert_eq!(
        parse("container=app&follow=true&previous=1&timestamps").unwrap(),
        LogOptions {
            container: "app".to_owned(),
            query: "follow=true&previous=true&timestamps=true".to_owned(),
        }
    );
    assert_eq!(kubelet("follow=false&previous=0&pretty=true"), "");
    assert_eq!(
        kubelet("tailLines=0&limitBytes=1&sinceSeconds=60"),
        "sinceSeconds=60&tailLines=0&limitBytes=1"
    );
    assert_eq!(
        kubelet("sinceTime=2024-01-02T03%3A04%3A05%2B01%3A00"),
        "sinceTime=2024-01-02T02%3A04%3A05Z"
    );
    for query in [
        "tailLines=x",
        "limitBytes=1.5",
        "sinceSeconds=",
        "sinceTime=yesterday",
    ] {
        assert_eq!(parse(query).unwrap_err().code, 400, "{query}");
    }
    for (query, message) in [
        (
            "tailLines=-1",
            "tailLines: Invalid value: -1: must be greater than or equal to 0",
        ),
        (
            "limitBytes=0",
            "limitBytes: Invalid value: 0: must be greater than 0",
        ),
        (
            "sinceSeconds=0",
            "sinceSeconds: Invalid value: 0: must be greater than 0",
        ),
        (
            "sinceSeconds=5&sinceTime=2024-01-02T03:04:05Z",
            "at most one of `sinceTime` or `sinceSeconds` may be specified",
        ),
        ("stream=Stderr", "stream: Forbidden: may not be specified"),
    ] {
        let error = parse(query).unwrap_err();
        assert_eq!(error.code, 422, "{query}");
        assert!(
            error.message.contains(message),
            "{query}: {}",
            error.message
        );
        assert!(
            error
                .message
                .starts_with("PodLogOptions \"web\" is invalid")
        );
    }
}

#[test]
fn session_requests() {
    let table = [
        (
            "exec",
            "container=app&command=sh&command=-c&command=echo+a%26b%3Dc&stdin=true&stdout=1&stderr=false&tty=true",
            json!({
                "container": "app",
                "command": ["sh", "-c", "echo a&b=c"],
                "stdin": true,
                "stdout": true,
                "tty": true,
            }),
            "input=1&output=1&tty=1&command=sh&command=-c&command=echo+a%26b%3Dc",
        ),
        (
            "attach",
            "stdout=yes&stderr=TRUE&stdin=0&tty=False&command=ls",
            json!({"stdout": true, "stderr": true}),
            "output=1&error=1",
        ),
        ("attach", "container=&tty", json!({"tty": true}), "tty=1"),
        ("exec", "", json!({"command": []}), ""),
        (
            "portforward",
            "ports=80&ports=8443,81&tty=1",
            json!({"ports": [80, 8443, 81]}),
            "port=80%2C8443%2C81",
        ),
        ("portforward", "", json!({}), ""),
    ];
    for (subresource, query, expected, sent) in table {
        let options = asked(&format!("{PODS}/web/{subresource}"), query).unwrap();
        assert_eq!(options, expected, "{subresource}?{query}");
        assert_eq!(session_query(&options), sent, "{subresource}?{query}");
    }
    for ports in ["http", "", "80,", "+80", "-1", "65536"] {
        let refused = asked(
            &format!("{PODS}/web/portforward"),
            &format!("ports={ports}"),
        );
        assert_eq!(refused.unwrap_err().code, 400, "{ports}");
    }
}

// ---- end to end ----

#[tokio::test]
async fn logs_come_from_the_kubelet_of_the_pods_node() {
    let (pki, _dir) = pki();
    let kubelet = Backend::kubelet(&pki, |seen| {
        if seen.line.contains("/sidecar") {
            return b"HTTP/1.1 400 Bad Request\r\nContent-Length: 31\r\n\r\ncontainer \"sidecar\" is waiting\n".to_vec();
        }
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nline 1\r\n7\r\n\nline 2\r\n0\r\n\r\n".to_vec()
    })
    .await;
    let objects = cluster(kubelet.port, 80).with("pods", {
        let mut pending = pod("pending", &["app"], 80);
        pending["spec"]["nodeName"] = json!("");
        pending
    });
    let rig = rig(&pki, objects, &["get"]).await;

    let reply = get(
        &rig,
        &format!("{PODS}/web/log?follow=true&tailLines=5&pretty=true"),
    )
    .await;
    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(reply.headers["content-type"], "text/plain");
    assert_eq!(reply.body, "line 1\nline 2");
    let seen = kubelet.last();
    assert_eq!(
        seen.line,
        "GET /containerLogs/default/web/app?follow=true&tailLines=5 HTTP/1.1"
    );
    assert_eq!(seen.client.as_deref(), Some(KUBELET_CLIENT));
    assert!(!seen.headers.contains_key("authorization"));
    assert_eq!(rig.dialed.0.lock().unwrap()[..], [NODE_IP]);

    // What the kubelet refuses comes back as the kubelet said it.
    let reply = get(&rig, &format!("{PODS}/pair/log?container=sidecar")).await;
    assert_eq!(reply.status, "HTTP/1.1 400 Bad Request");
    assert_eq!(reply.body, "container \"sidecar\" is waiting");

    let table = [
        (
            "pair/log",
            "400",
            "a container name must be specified for pod pair",
        ),
        (
            "web/log?container=nope",
            "400",
            "container nope is not valid for pod web",
        ),
        ("web/log?tailLines=-1", "422", "tailLines"),
        ("gone/log", "404", "pods \"gone\" not found"),
    ];
    let requests = kubelet.seen.lock().unwrap().len();
    for (target, code, message) in table {
        let reply = get(&rig, &format!("{PODS}/{target}")).await;
        assert!(reply.status.contains(code), "{target}: {}", reply.status);
        assert!(reply.body.contains(message), "{target}: {}", reply.body);
    }
    // A pod that runs nowhere has an empty log.
    let reply = get(&rig, &format!("{PODS}/pending/log")).await;
    assert_eq!(
        (reply.status.as_str(), reply.body.as_str()),
        ("HTTP/1.1 200 OK", "")
    );
    assert_eq!(kubelet.seen.lock().unwrap().len(), requests);

    let reply = request(&rig, "POST", &format!("{PODS}/web/log"), "", "").await;
    assert_eq!(reply.status, "HTTP/1.1 405 Method Not Allowed");
}

#[tokio::test]
async fn a_kubelet_that_cannot_prove_itself_gets_no_request() {
    let answer: Answer = |_| ok("text/plain", "secret log");
    // Issued by another authority.
    let (pki, _dir) = pki();
    let (other, _other_dir) = self::pki();
    let stranger = Backend::kubelet_named(&other, &pki, NODE_IP, answer).await;
    // Issued by the cluster, for another address.
    let elsewhere = Backend::kubelet_named(&pki, &pki, "192.0.2.99", answer).await;
    // Issued by the cluster for the node and its address, over a key it no longer has.
    let former = Backend::kubelet(&pki, answer).await;
    for (kubelet, serving) in [(stranger, None), (elsewhere, None), (former, Some([0; 48]))] {
        let objects = cluster(kubelet.port, 80);
        let rig = rig_trusting(&pki, objects, &["get", "create"], serving).await;
        let reply = get(&rig, &format!("{PODS}/web/log")).await;
        assert_eq!(reply.status, "HTTP/1.1 500 Internal Server Error");
        assert!(!reply.body.contains("secret"));
        let upgrade = "Connection: Upgrade\r\nUpgrade: SPDY/3.1\r\n";
        let reply = request(
            &rig,
            "POST",
            &format!("{PODS}/web/exec?command=id"),
            upgrade,
            "",
        )
        .await;
        assert_eq!(reply.status, "HTTP/1.1 500 Internal Server Error");
        assert!(
            reply.body.contains("error dialing backend"),
            "{}",
            reply.body
        );
        assert!(kubelet.seen.lock().unwrap().is_empty());
    }
}

const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\n\r\n";

/// Sends an upgrade request and returns the connection with the head of the answer.
async fn upgrade(
    rig: &Rig,
    method: &str,
    target: &str,
) -> (tokio::net::TcpStream, String, HashMap<String, String>) {
    let mut stream = tokio::net::TcpStream::connect(rig.address).await.unwrap();
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: api.example:6443\r\nConnection: Upgrade\r\n\
         Upgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\n\
         Authorization: Bearer secret\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let (status, headers) = read_head(&mut stream).await;
    (stream, status, headers)
}

#[tokio::test]
async fn sessions_pass_through_to_the_kubelet() {
    let (pki, _dir) = pki();
    let kubelet = Backend::kubelet(&pki, |seen| {
        if seen.line.contains("/attach/") {
            return b"HTTP/1.1 404 Not Found\r\nContent-Length: 19\r\n\r\ncontainer not found".to_vec();
        }
        if seen.line.contains("/portForward/") {
            return b"HTTP/1.1 302 Found\r\nLocation: http://elsewhere/\r\nContent-Length: 0\r\n\r\n".to_vec();
        }
        SWITCH.to_vec()
    })
    .await;
    let rig = rig(&pki, cluster(kubelet.port, 80), &["get", "create"]).await;

    let target =
        format!("{PODS}/web/exec?command=sh&command=-c&command=echo+hi&stdin=true&stdout=true");
    let (mut stream, status, headers) = upgrade(&rig, "POST", &target).await;
    assert_eq!(status, "HTTP/1.1 101 Switching Protocols");
    assert_eq!(headers["upgrade"], "SPDY/3.1");
    assert_eq!(headers["x-stream-protocol-version"], "v4.channel.k8s.io");
    stream.write_all(b"any bytes at all").await.unwrap();
    let mut echoed = [0; 16];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"any bytes at all");
    // Closing one side closes the other.
    stream.shutdown().await.unwrap();
    assert_eq!(stream.read(&mut echoed).await.unwrap(), 0);

    let seen = kubelet.last();
    assert_eq!(
        seen.line,
        "POST /exec/default/web/app?input=1&output=1&command=sh&command=-c&command=echo+hi HTTP/1.1"
    );
    assert_eq!(seen.headers["upgrade"], "SPDY/3.1");
    assert_eq!(seen.headers["connection"], "Upgrade");
    assert_eq!(
        seen.headers["x-stream-protocol-version"],
        "v4.channel.k8s.io"
    );
    assert_eq!(seen.headers["x-forwarded-for"], "127.0.0.1");
    assert_eq!(seen.client.as_deref(), Some(KUBELET_CLIENT));
    assert!(!seen.headers.contains_key("authorization"));

    // A refusal of the kubelet reaches the client as it is.
    let (mut stream, status, headers) = upgrade(
        &rig,
        "GET",
        &format!("{PODS}/pair/attach?container=sidecar&stdout=1"),
    )
    .await;
    assert_eq!(status, "HTTP/1.1 404 Not Found");
    let mut body = vec![0; headers["content-length"].parse().unwrap()];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(body, b"container not found");
    assert_eq!(
        kubelet.last().line,
        "GET /attach/default/pair/sidecar?output=1 HTTP/1.1"
    );

    // Anything else than an upgrade or a refusal is not followed.
    let (_, status, _) = upgrade(
        &rig,
        "POST",
        &format!("{PODS}/web/portforward?ports=80&ports=81"),
    )
    .await;
    assert_eq!(status, "HTTP/1.1 500 Internal Server Error");
    assert_eq!(
        kubelet.last().line,
        "POST /portForward/default/web?port=80%2C81 HTTP/1.1"
    );

    let requests = kubelet.seen.lock().unwrap().len();
    let table = [
        (
            "GET",
            "web/exec?command=id",
            "",
            "400",
            "Upgrade request required",
        ),
        (
            "PUT",
            "web/exec?command=id",
            "Connection: Upgrade\r\nUpgrade: SPDY/3.1\r\n",
            "405",
            "",
        ),
        (
            "POST",
            "pair/exec?command=id",
            "",
            "400",
            "a container name must be specified",
        ),
        (
            "POST",
            "gone/portforward",
            "",
            "404",
            "pods \"gone\" not found",
        ),
    ];
    for (method, target, extra, code, message) in table {
        let reply = request(&rig, method, &format!("{PODS}/{target}"), extra, "").await;
        assert!(reply.status.contains(code), "{target}: {}", reply.status);
        assert!(reply.body.contains(message), "{target}: {}", reply.body);
    }
    assert_eq!(kubelet.seen.lock().unwrap().len(), requests);
}

#[tokio::test]
async fn a_session_needs_create_whatever_the_method() {
    let (pki, _dir) = pki();
    let kubelet = Backend::kubelet(&pki, |_| SWITCH.to_vec()).await;
    let rig = rig(&pki, cluster(kubelet.port, 80), &["get"]).await;
    for subresource in ["exec?command=id", "attach", "portforward"] {
        let (_, status, _) = upgrade(&rig, "GET", &format!("{PODS}/web/{subresource}")).await;
        assert_eq!(status, "HTTP/1.1 403 Forbidden", "{subresource}");
    }
    let reply = get(&rig, &format!("{PODS}/web/exec?command=id")).await;
    assert_eq!(reply.status, "HTTP/1.1 403 Forbidden");
    assert!(reply.body.contains(
        "User \"jane\" cannot create resource \"pods/exec\" in API group \"\" in the namespace \"default\""
    ));
    assert!(kubelet.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn admission_judges_the_session_that_is_opened() {
    fn no_shell(options: Value) -> Result<Value, Status> {
        if options["stdin"] == true || options["tty"] == true {
            let resource = GroupResource::new("", "pods");
            return Err(Status::forbidden(&resource, "web", "no shell"));
        }
        Ok(options)
    }
    let (pki, _dir) = pki();
    let kubelet = Backend::kubelet(&pki, |_| SWITCH.to_vec()).await;
    let mut objects = cluster(kubelet.port, 80);
    objects.admission = Some(no_shell);
    let rig = rig(&pki, objects, &["get", "create"]).await;
    for subresource in ["exec?command=sh&", "attach?"] {
        for flag in [
            "stdin=yes",
            "tty=TRUE",
            "tty",
            "tty=",
            "tty=on",
            "stdin=1&stdin=0",
            "%74ty=1",
        ] {
            let target = format!("{PODS}/web/{subresource}{flag}");
            let (_, status, _) = upgrade(&rig, "POST", &target).await;
            assert_eq!(status, "HTTP/1.1 403 Forbidden", "{target}");
        }
    }
    assert!(kubelet.seen.lock().unwrap().is_empty());
    let target = format!("{PODS}/web/exec?command=ls&stdout=on&tty=False&stdin=0&tty=1");
    let (_, status, _) = upgrade(&rig, "POST", &target).await;
    assert_eq!(status, "HTTP/1.1 101 Switching Protocols");
    assert_eq!(
        kubelet.last().line,
        "POST /exec/default/web/app?output=1&command=ls HTTP/1.1"
    );
}

#[tokio::test]
async fn connections_are_made_as_admission_settled_them() {
    fn settle(mut options: Value) -> Result<Value, Status> {
        let settled = match options["kind"].as_str().unwrap() {
            "PodExecOptions" => json!({
                "container": "sidecar", "stdout": true, "command": ["ls", "-l /"],
            }),
            "PodPortForwardOptions" => json!({"ports": [81]}),
            _ => json!({"path": "/a b/../c?d"}),
        };
        options.as_object_mut().unwrap().clear();
        options
            .as_object_mut()
            .unwrap()
            .extend(settled.as_object().unwrap().clone());
        Ok(options)
    }
    let (pki, _dir) = pki();
    let kubelet = Backend::kubelet(&pki, |_| SWITCH.to_vec()).await;
    let backend = Backend::plain(|_| ok("text/plain", "ok")).await;
    let mut objects = cluster(kubelet.port, backend.port);
    objects.admission = Some(settle);
    let rig = rig(&pki, objects, &["get", "create"]).await;
    for (target, line) in [
        (
            "pair/exec?container=app&command=sh&stdin=true&tty=1",
            "POST /exec/default/pair/sidecar?output=1&command=ls&command=-l+%2F HTTP/1.1",
        ),
        (
            "pair/portforward?ports=22",
            "POST /portForward/default/pair?port=81 HTTP/1.1",
        ),
    ] {
        let (_, status, _) = upgrade(&rig, "POST", &format!("{PODS}/{target}")).await;
        assert_eq!(status, "HTTP/1.1 101 Switching Protocols", "{target}");
        assert_eq!(kubelet.last().line, line);
    }
    let reply = get(&rig, &format!("{PODS}/web/proxy/admin?x=1")).await;
    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(backend.last().line, "GET /c%3Fd?x=1 HTTP/1.1");
}

#[tokio::test]
async fn a_session_through_a_node_needs_create_however_it_is_spelled() {
    let (pki, _dir) = pki();
    let kubelet = Backend::kubelet(&pki, |_| SWITCH.to_vec()).await;
    let rig = rig(&pki, cluster(kubelet.port, 80), &["get"]).await;
    for path in [
        "exec/default/web/app",
        "/exec/default/web/app",
        "pods/../exec/default/web/app",
        "./exec/default/web/app",
        "%2e%2e/%65xec/default/web/app",
        "x%2F..%2Fexec/default/web/app",
    ] {
        let target = format!("/api/v1/nodes/n1/proxy/{path}?command=id");
        let (_, status, _) = upgrade(&rig, "GET", &target).await;
        assert_eq!(status, "HTTP/1.1 403 Forbidden", "{path}");
    }
    assert!(kubelet.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_pod_proxy_passes_requests_and_rewrites_links() {
    let backend = Backend::plain(|seen| {
        let path = seen.line.split(' ').nth(1).unwrap();
        match path.split('?').next().unwrap() {
            "/" => ok("text/html; charset=utf-8", r#"<a href="/rewriteme">test</a>"#),
            "/plain" => ok("text/plain", r#"<a href="/rewriteme">test</a>"#),
            "/moved" => b"HTTP/1.1 302 Found\r\nLocation: /target?x=1\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: 0\r\n\r\n".to_vec(),
            "/echo" => ok("application/octet-stream", &String::from_utf8_lossy(&seen.body)),
            _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nKeep-Alive: timeout=5\r\n\r\nnope".to_vec(),
        }
    })
    .await;
    let (pki, _dir) = pki();
    let rig = rig(&pki, cluster(10250, backend.port), &["get", "create"]).await;
    let proxy = format!("{PODS}/web/proxy");

    let reply = get(&rig, &format!("{proxy}/")).await;
    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(
        reply.body,
        format!(r#"<a href="{proxy}/rewriteme">test</a>"#)
    );
    assert_eq!(
        reply.headers["content-length"],
        reply.body.len().to_string()
    );
    let seen = backend.last();
    assert_eq!(seen.line, "GET / HTTP/1.1");
    assert_eq!(seen.headers["host"], "api.example:6443");
    assert_eq!(seen.headers["x-forwarded-for"], "127.0.0.1");
    assert_eq!(seen.headers["x-forwarded-uri"], format!("{proxy}/"));
    for hidden in ["authorization", "impersonate-user", "connection"] {
        assert!(!seen.headers.contains_key(hidden), "{hidden}");
    }
    assert_eq!(rig.dialed.0.lock().unwrap()[..], [POD_IP]);

    // Only HTML is rewritten.
    let reply = get(
        &rig,
        &format!("{PODS}/web:{}/proxy/plain?a=b%20c", backend.port),
    )
    .await;
    assert_eq!(reply.body, r#"<a href="/rewriteme">test</a>"#);
    assert_eq!(backend.last().line, "GET /plain?a=b%20c HTTP/1.1");

    // The root without its slash is redirected, so that relative links work.
    for target in [proxy.clone(), format!("{proxy}?method=GET")] {
        let reply = get(&rig, &target).await;
        assert_eq!(reply.status, "HTTP/1.1 301 Moved Permanently");
        assert_eq!(
            reply.headers["location"],
            target.replacen("proxy", "proxy/", 1)
        );
    }

    // A redirect of the backend is the client's to follow, through the server.
    let reply = get(&rig, &format!("{proxy}/moved")).await;
    assert_eq!(reply.status, "HTTP/1.1 302 Found");
    assert_eq!(reply.headers["location"], format!("{proxy}/target?x=1"));
    assert!(!reply.headers.contains_key("access-control-allow-origin"));

    let reply = request(
        &rig,
        "POST",
        &format!("{proxy}/echo"),
        "X-Forwarded-For: 198.51.100.1\r\n",
        "the body",
    )
    .await;
    assert_eq!(
        (reply.status.as_str(), reply.body.as_str()),
        ("HTTP/1.1 200 OK", "the body")
    );
    let seen = backend.last();
    assert_eq!(seen.line, "POST /echo HTTP/1.1");
    assert_eq!(seen.headers["x-forwarded-for"], "198.51.100.1, 127.0.0.1");

    let reply = request(&rig, "DELETE", &format!("{proxy}/a/../../../../x"), "", "").await;
    assert_eq!(reply.status, "HTTP/1.1 404 Not Found");
    assert_eq!(reply.body, "nope");
    assert!(!reply.headers.contains_key("keep-alive"));
    assert_eq!(backend.last().line, "DELETE /x HTTP/1.1");

    // Nobody listens there.
    let reply = get(&rig, &format!("{PODS}/web:1/proxy/")).await;
    assert_eq!(reply.status, "HTTP/1.1 503 Service Unavailable");
    assert!(
        reply
            .body
            .starts_with("error trying to reach service: dial 10.42.0.7:1")
    );
}

#[tokio::test]
async fn the_proxy_carries_upgrades_to_pods() {
    let backend = Backend::plain(|seen| {
        assert_eq!(seen.headers["sec-websocket-key"], "abc");
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: xyz\r\n\r\n".to_vec()
    })
    .await;
    let (pki, _dir) = pki();
    let rig = rig(&pki, cluster(10250, backend.port), &["get"]).await;
    let mut stream = tokio::net::TcpStream::connect(rig.address).await.unwrap();
    let request = format!(
        "GET {PODS}/web/proxy/ws?room=1 HTTP/1.1\r\nHost: api.example\r\nConnection: keep-alive, Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let (status, headers) = read_head(&mut stream).await;
    assert_eq!(status, "HTTP/1.1 101 Switching Protocols");
    assert_eq!(headers["sec-websocket-accept"], "xyz");
    assert_eq!(backend.last().line, "GET /ws?room=1 HTTP/1.1");
    stream.write_all(b"frame").await.unwrap();
    let mut echoed = [0; 5];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"frame");
}

#[tokio::test]
async fn the_service_proxy_reaches_an_endpoint_over_tls_without_knowing_it() {
    let backend = Backend::stranger(|_| ok("text/plain", "tls baz")).await;
    let mut objects = cluster(10250, 80).with("pods", pod_at("a", "10.42.0.1"));
    objects.slices = vec![slice(
        "v4",
        "IPv4",
        &json!([{"name": "tlsportname1", "port": backend.port}]),
        &json!([endpoint("10.42.0.1", "a", Some(true))]),
    )];
    let (pki, _dir) = pki();
    let rig = rig(&pki, objects, &["get"]).await;
    let services = "/api/v1/namespaces/default/services";
    let reply = get(&rig, &format!("{services}/https:svc:tlsportname1/proxy/")).await;
    assert_eq!(
        (reply.status.as_str(), reply.body.as_str()),
        ("HTTP/1.1 200 OK", "tls baz")
    );
    let seen = backend.last();
    assert_eq!(seen.line, "GET / HTTP/1.1");
    // The server's identity is for kubelets only.
    assert_eq!(seen.client, None);
    assert_eq!(
        seen.headers["x-forwarded-uri"],
        format!("{services}/https:svc:tlsportname1/proxy/")
    );
    assert_eq!(rig.dialed.0.lock().unwrap()[..], ["10.42.0.1"]);

    let reply = get(&rig, &format!("{services}/svc:other/proxy/")).await;
    assert_eq!(reply.status, "HTTP/1.1 503 Service Unavailable");
}

#[tokio::test]
async fn the_node_proxy_reaches_the_kubelet_as_the_server() {
    let (pki, _dir) = pki();
    let kubelet = Backend::kubelet(&pki, |_| ok("application/json", "{\"items\":[]}")).await;
    let rig = rig(&pki, cluster(kubelet.port, 80), &["get"]).await;
    let reply = get(&rig, "/api/v1/nodes/n1/proxy/pods?x=1").await;
    assert_eq!(reply.status, "HTTP/1.1 200 OK");
    assert_eq!(reply.body, "{\"items\":[]}");
    let seen = kubelet.last();
    assert_eq!(seen.line, "GET /pods?x=1 HTTP/1.1");
    assert_eq!(seen.client.as_deref(), Some(KUBELET_CLIENT));
    assert_eq!(
        seen.headers["x-forwarded-uri"],
        "/api/v1/nodes/n1/proxy/pods"
    );
    assert!(!seen.headers.contains_key("authorization"));
}

#[test]
fn websocket_handshake_for_a_byte_stream() {
    use super::websocket::{Encoding, accept_key, is_request, negotiate};

    let mut headers = http::HeaderMap::new();
    assert!(!is_request(&headers));
    headers.insert("connection", "keep-alive, Upgrade".parse().unwrap());
    headers.insert("upgrade", "WebSocket".parse().unwrap());
    assert!(is_request(&headers));
    assert!(accept_key(&headers).is_err());
    headers.insert(
        "sec-websocket-key",
        "dGhlIHNhbXBsZSBub25jZQ==".parse().unwrap(),
    );
    assert_eq!(
        accept_key(&headers).unwrap(),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    assert_eq!(negotiate(&headers).unwrap(), (None, Encoding::Binary));
    headers.insert(
        "sec-websocket-protocol",
        "other, binary.k8s.io".parse().unwrap(),
    );
    assert_eq!(
        negotiate(&headers).unwrap(),
        (Some("binary.k8s.io"), Encoding::Binary)
    );
    headers.insert(
        "sec-websocket-protocol",
        "base64.binary.k8s.io".parse().unwrap(),
    );
    assert_eq!(
        negotiate(&headers).unwrap(),
        (Some("base64.binary.k8s.io"), Encoding::Base64)
    );
    headers.insert(
        "sec-websocket-protocol",
        "v5.channel.k8s.io".parse().unwrap(),
    );
    assert!(negotiate(&headers).is_err());
}

#[test]
fn websocket_messages_of_a_byte_stream() {
    use super::websocket::{Encoding, message};

    assert_eq!(
        &message(Encoding::Binary, b"hi\n")[..],
        [0x82, 3, b'h', b'i', b'\n']
    );
    assert_eq!(&message(Encoding::Base64, b"hi\n")[..], b"\x81\x04aGkK");
    let long = message(Encoding::Binary, &[7; 300]);
    assert_eq!(long[..4], [0x82, 126, 1, 44]);
    assert_eq!(long.len(), 304);
}

#[tokio::test]
async fn a_websocket_stream_without_a_source_opens_and_closes() {
    use tokio::io::AsyncReadExt;

    let (mut client, served) = tokio::io::duplex(1024);
    let serving = tokio::spawn(super::websocket::serve(
        served,
        None,
        super::websocket::Encoding::Binary,
    ));
    let mut received = Vec::new();
    client.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, [0x82, 0, 0x88, 2, 3, 232]);
    serving.await.unwrap();
}
