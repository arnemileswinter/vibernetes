#![allow(clippy::unwrap_used, reason = "test code")]

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use common::{TempDir, client_config, connect, connect_as, pki};
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use v8s_api::connections::Bounds;
use v8s_apiserver::authn::UserInfo;
use v8s_apiserver::metrics::{Closed, connections_closed};
use v8s_apiserver::pki::{Identity, LeafSpec, Pki, Usage};
use v8s_apiserver::serve::{
    Answered, Body, BodyError, ConnectionInfo, Handler, Limits, full, on_upgrade, read_body, serve,
};
use v8s_apiserver::tls::Tls;
use v8s_crypto::alg::KeyType;
use v8s_crypto::cert::TrustBundle;

/// Echoes what the server knows about the request and its connection.
struct Echo {
    requests: AtomicUsize,
    release: Notify,
    /// Writes whose request was read to its end.
    read: AtomicUsize,
    /// Writes that went on after their client was answered, and those that ended.
    outlived: AtomicUsize,
    finished: AtomicUsize,
}

/// Takes a bearer token for the name of a user, in the group of nodes when it is one, and
/// returns how a request is refused that has no place or, on `/private`, no token.
fn identified(request: &Request<Incoming>, connection: &ConnectionInfo) -> Option<StatusCode> {
    let Some(token) = request.headers().get(header::AUTHORIZATION) else {
        let is_private = request.uri().path() == "/private";
        return is_private.then_some(StatusCode::UNAUTHORIZED);
    };
    let name = token.to_str().unwrap().strip_prefix("Bearer ").unwrap();
    let is_node = name.starts_with("system:node:");
    let user = UserInfo {
        name: name.to_owned(),
        groups: is_node
            .then(|| "system:nodes".to_owned())
            .into_iter()
            .collect(),
        ..UserInfo::default()
    };
    let refused = connection.prove(&user).is_err();
    refused.then_some(StatusCode::TOO_MANY_REQUESTS)
}

impl Handler for Echo {
    fn deadline(&self, request: &Request<Incoming>) -> Option<Duration> {
        match request.uri().path() {
            "/write" => Some(Duration::from_millis(100)),
            "/write/patient" => Some(Duration::from_secs(60)),
            _ => None,
        }
    }

    fn is_long_running(&self, request: &Request<Incoming>) -> bool {
        matches!(request.uri().path(), "/upgrade" | "/watch" | "/stream")
    }

    async fn handle(
        &self,
        mut request: Request<Incoming>,
        connection: Arc<ConnectionInfo>,
    ) -> Response<Body> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        if let Some(status) = identified(&request, &connection) {
            return Response::builder().status(status).body(full("")).unwrap();
        }
        match request.uri().path() {
            "/whoami" => {
                let peer = connection.peer_certificate.as_ref();
                let text = format!(
                    "{:?} {:?} {:?} {:?}",
                    request.version(),
                    peer.map(|p| p.authority),
                    peer.and_then(|p| p.common_name.clone()),
                    peer.map(|p| p.organizations.clone()),
                );
                Response::new(full(text))
            }
            "/body" => match read_body(request.into_body(), 16).await {
                Ok(bytes) => Response::new(full(bytes)),
                Err(BodyError::TooLarge(limit)) => Response::builder()
                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                    .body(full(limit.to_string()))
                    .unwrap(),
                Err(BodyError::Read(_)) => Response::builder().status(400).body(full("")).unwrap(),
            },
            "/slow" => {
                self.release.notified().await;
                Response::new(full("done"))
            }
            "/watch" => {
                connection.draining().await;
                Response::new(full("over"))
            }
            "/stream" => std::future::pending().await,
            // A write whose store does not answer until it is released.
            "/write" | "/write/patient" => {
                let answered = request.extensions().get::<Answered>().cloned().unwrap();
                read_body(request.into_body(), 16).await.unwrap();
                self.read.fetch_add(1, Ordering::SeqCst);
                tokio::select! {
                    () = self.release.notified() => {}
                    () = answered.wait() => {
                        self.outlived.fetch_add(1, Ordering::SeqCst);
                        self.release.notified().await;
                    }
                }
                self.finished.fetch_add(1, Ordering::SeqCst);
                Response::new(full("written"))
            }
            "/upgrade" => {
                let upgrade = on_upgrade(&mut request);
                tokio::spawn(async move {
                    let _held = connection;
                    let mut io = upgrade.await.unwrap();
                    let mut buf = [0u8; 4];
                    io.read_exact(&mut buf).await.unwrap();
                    buf.reverse();
                    io.write_all(&buf).await.unwrap();
                });
                Response::builder()
                    .status(StatusCode::SWITCHING_PROTOCOLS)
                    .header(header::CONNECTION, "Upgrade")
                    .header(header::UPGRADE, "test")
                    .body(full(""))
                    .unwrap()
            }
            _ => Response::builder().status(404).body(full("")).unwrap(),
        }
    }
}

fn client_identity(pki: &Pki, name: &str, group: Option<&str>) -> Identity {
    let spec = LeafSpec {
        common_name: name,
        organization: group,
        usage: Usage::Client,
        dns_names: &[],
        ip_addresses: &[],
    };
    pki.client_ca()
        .issue_with_key(
            &spec,
            KeyType::DEFAULT,
            Duration::from_secs(3600),
            SystemTime::now(),
        )
        .unwrap()
}

struct Server {
    _dir: TempDir,
    pki: Pki,
    tls: Arc<Tls>,
    addr: SocketAddr,
    handler: Arc<Echo>,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<std::io::Result<()>>,
}

async fn start(limits: Limits) -> Server {
    let dir = TempDir::new();
    let pki = pki(&dir);
    let serving = pki.issue_serving(SystemTime::now()).unwrap();
    let tls = Arc::new(
        Tls::new(
            &serving,
            pki.server_ca().trust(),
            pki.client_ca().trust(),
            pki.front_proxy_ca().trust(),
            &TrustBundle::new([]).unwrap(),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(Echo {
        requests: AtomicUsize::new(0),
        release: Notify::new(),
        read: AtomicUsize::new(0),
        outlived: AtomicUsize::new(0),
        finished: AtomicUsize::new(0),
    });
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(serve(
        listener,
        tls.clone(),
        limits,
        handler.clone(),
        async {
            let _ = rx.await;
        },
    ));
    Server {
        _dir: dir,
        pki,
        tls,
        addr,
        handler,
        shutdown: Some(tx),
        task,
    }
}

async fn h1(stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin), request: &str) -> String {
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        response.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&response);
        if n == 0 {
            return text.into_owned();
        }
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")?
                        .parse::<usize>()
                        .ok()
                })
                .unwrap_or(0);
            if body.len() >= length {
                return text.into_owned();
            }
        }
    }
}

#[tokio::test]
async fn http2_with_a_cluster_client_certificate() {
    let server = start(Limits::default()).await;
    let identity = client_identity(&server.pki, "jane", Some("devs"));
    let stream = connect(
        server.addr,
        client_config(&server.pki, Some(&identity), &["h2", "http/1.1"]),
    )
    .await
    .unwrap();
    {
        let (_, session) = stream.get_ref();
        assert_eq!(session.alpn_protocol(), Some(&b"h2"[..]));
        assert_eq!(
            session.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        // The client offers AES first; the server's order decides.
        assert_eq!(
            session.negotiated_cipher_suite().map(|s| s.suite()),
            Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        );
    }
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = Request::get("https://localhost/whoami")
        .body(Full::<Bytes>::default())
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body,
        r#"HTTP/2.0 Some(Cluster) Some("jane") Some(["devs"])"#
    );
}

#[tokio::test]
async fn http1_without_and_with_front_proxy_certificate() {
    let server = start(Limits::default()).await;
    let mut stream = connect(server.addr, client_config(&server.pki, None, &["http/1.1"]))
        .await
        .unwrap();
    let response = h1(&mut stream, "GET /whoami HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.ends_with("HTTP/1.1 None None None"), "{response}");

    let proxy = server
        .pki
        .issue_front_proxy_client(SystemTime::now())
        .unwrap();
    // No ALPN at all still gets HTTP/1.1.
    let mut stream = connect(server.addr, client_config(&server.pki, Some(&proxy), &[]))
        .await
        .unwrap();
    let response = h1(&mut stream, "GET /whoami HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(
        response.ends_with(r#"HTTP/1.1 Some(FrontProxy) Some("front-proxy-client") Some([])"#),
        "{response}"
    );
}

#[tokio::test]
async fn certificate_of_an_unknown_authority_is_refused() {
    let server = start(Limits::default()).await;
    let other_dir = TempDir::new();
    let other = pki(&other_dir);
    let identity = client_identity(&other, "mallory", Some("system:masters"));
    let mut stream = connect(
        server.addr,
        client_config(&server.pki, Some(&identity), &["http/1.1"]),
    )
    .await
    .unwrap();
    // TLS 1.3 reports the rejected client certificate on first use of the connection.
    let _ = stream
        .write_all(b"GET /whoami HTTP/1.1\r\nHost: x\r\n\r\n")
        .await;
    let mut buf = Vec::new();
    assert!(stream.read_to_end(&mut buf).await.is_err());
    assert!(buf.is_empty());
    assert_eq!(server.handler.requests.load(Ordering::SeqCst), 0);

    // A server certificate from another authority is not trusted by clients of this one.
    assert!(
        connect(server.addr, client_config(&other, None, &["http/1.1"]))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn oversized_headers_and_bodies_are_refused() {
    let limits = Limits {
        max_header_bytes: 8192,
        ..Limits::default()
    };
    let server = start(limits).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);

    let mut stream = connect(server.addr, config.clone()).await.unwrap();
    let request = format!(
        "GET /whoami HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n\r\n",
        "a".repeat(9000)
    );
    let response = h1(&mut stream, &request).await;
    assert!(response.starts_with("HTTP/1.1 431 "), "{response}");
    assert_eq!(server.handler.requests.load(Ordering::SeqCst), 0);

    let mut stream = connect(server.addr, config.clone()).await.unwrap();
    let response = h1(
        &mut stream,
        "POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 16\r\n\r\n0123456789abcdef",
    )
    .await;
    assert!(response.ends_with("\r\n\r\n0123456789abcdef"), "{response}");
    let response = h1(
        &mut stream,
        "POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 17\r\n\r\n0123456789abcdefg",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 413 "), "{response}");

    // Chunked bodies have no declared length; the limit still holds.
    let mut stream = connect(server.addr, config).await.unwrap();
    let chunked = "POST /body HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n\
                   a\r\n0123456789\r\na\r\n0123456789\r\n0\r\n\r\n";
    let response = h1(&mut stream, chunked).await;
    assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
}

async fn reaches(counter: &AtomicUsize, value: usize) -> bool {
    for _ in 0..200 {
        if counter.load(Ordering::SeqCst) == value {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

#[tokio::test]
async fn a_write_that_outlasts_its_deadline_is_answered_and_goes_on() {
    let server = start(Limits::default()).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let mut stream = connect(server.addr, config.clone()).await.unwrap();
    let request = "POST /write HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n";
    let response = timeout(Duration::from_secs(10), h1(&mut stream, request))
        .await
        .unwrap();
    assert!(response.starts_with("HTTP/1.1 504 "), "{response}");
    assert!(
        response.contains("Timeout: request did not complete within the allotted timeout"),
        "{response}"
    );
    // The write was not dropped: it knows its client is answered and waits on.
    assert!(reaches(&server.handler.outlived, 1).await);
    assert_eq!(server.handler.finished.load(Ordering::SeqCst), 0);
    server.handler.release.notify_one();
    assert!(reaches(&server.handler.finished, 1).await);

    // A client that goes away long before the deadline leaves its write running too.
    // It goes once the write has begun: closing earlier can reset the connection with
    // the request still unread.
    let begun = server.handler.requests.load(Ordering::SeqCst);
    let request = "POST /write/patient HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n";
    let mut stream = connect(server.addr, config).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    assert!(reaches(&server.handler.requests, begun + 1).await);
    drop(stream);
    assert!(reaches(&server.handler.outlived, 2).await);
    server.handler.release.notify_one();
    assert!(reaches(&server.handler.finished, 2).await);
}

/// The way a client leaves while its write is under way.
#[derive(Debug, Clone, Copy)]
enum Leaves {
    /// Ends the TLS session, then the connection.
    Politely,
    /// Only ends the connection.
    Abruptly,
}

#[tokio::test]
async fn a_write_is_told_when_its_http1_client_leaves_after_the_whole_request() {
    let server = start(Limits::default()).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    for (told, leaves) in [Leaves::Politely, Leaves::Abruptly].into_iter().enumerate() {
        let mut stream = connect(server.addr, config.clone()).await.unwrap();
        let request = "POST /write/patient HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbody";
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        assert!(reaches(&server.handler.read, told + 1).await);
        // As long as the client is there the write is not told anything.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(server.handler.outlived.load(Ordering::SeqCst), told);
        match leaves {
            Leaves::Politely => stream.shutdown().await.unwrap(),
            Leaves::Abruptly => drop(stream),
        }
        assert!(
            reaches(&server.handler.outlived, told + 1).await,
            "{leaves:?}"
        );
        server.handler.release.notify_one();
        assert!(reaches(&server.handler.finished, told + 1).await);
    }
}

/// Everything an HTTP/2 client sends to post `body` to `path` on a new connection.
fn http2_post(path: &str, body: &[u8]) -> Vec<u8> {
    fn frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
        let length = u8::try_from(payload.len()).unwrap();
        let mut frame = vec![0, 0, length, kind, flags, 0, 0, 0, stream];
        frame.extend_from_slice(payload);
        frame
    }
    const SETTINGS: u8 = 4;
    const HEADERS: u8 = 1;
    const DATA: u8 = 0;
    const END_STREAM: u8 = 1;
    const END_HEADERS: u8 = 4;
    // `:method: POST` and `:scheme: https` by their index, then the name by its index
    // and the value as it is.
    let mut fields = vec![0x83, 0x87];
    for (name, value) in [(1, "localhost"), (4, path)] {
        fields.extend([name, u8::try_from(value.len()).unwrap()]);
        fields.extend_from_slice(value.as_bytes());
    }
    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    request.extend(frame(SETTINGS, 0, 0, &[]));
    request.extend(frame(HEADERS, END_HEADERS, 1, &fields));
    request.extend(frame(DATA, END_STREAM, 1, body));
    request
}

#[tokio::test]
async fn a_write_is_told_when_its_http2_client_leaves_after_the_whole_request() {
    let server = start(Limits::default()).await;
    let stream = connect(server.addr, client_config(&server.pki, None, &["h2"]))
        .await
        .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    let connection = tokio::spawn(connection);

    // A request that is given up resets its stream; the connection stays.
    let request = Request::post("https://localhost/write/patient")
        .body(Full::new(Bytes::from_static(b"body")))
        .unwrap();
    let request = tokio::spawn(sender.send_request(request));
    assert!(reaches(&server.handler.read, 1).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(server.handler.outlived.load(Ordering::SeqCst), 0);
    request.abort();
    assert!(reaches(&server.handler.outlived, 1).await);
    server.handler.release.notify_one();
    assert!(reaches(&server.handler.finished, 1).await);
    assert!(!connection.is_finished());

    // A client that is gone takes its connection with it.
    let mut stream = connect(server.addr, client_config(&server.pki, None, &["h2"]))
        .await
        .unwrap();
    let request = http2_post("/write/patient", b"body");
    stream.write_all(&request).await.unwrap();
    stream.flush().await.unwrap();
    assert!(reaches(&server.handler.read, 2).await);
    drop(stream);
    assert!(reaches(&server.handler.outlived, 2).await);
    server.handler.release.notify_one();
    assert!(reaches(&server.handler.finished, 2).await);
}

#[tokio::test]
async fn http2_header_list_limit() {
    let limits = Limits {
        max_header_bytes: 8192,
        ..Limits::default()
    };
    let server = start(limits).await;
    let stream = connect(server.addr, client_config(&server.pki, None, &["h2"]))
        .await
        .unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = Request::get("https://localhost/whoami")
        .header("x-big", "a".repeat(9000))
        .body(Full::<Bytes>::default())
        .unwrap();
    // Either the stream is refused with 431 or reset; the handler never sees it.
    if let Ok(response) = sender.send_request(request).await {
        assert_eq!(
            response.status(),
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
        );
    }
    assert_eq!(server.handler.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn connections_beyond_the_limit_are_closed_at_once() {
    let limits = Limits {
        connections: Bounds {
            proven: 1,
            local: 0,
            ..Limits::default().connections
        },
        ..Limits::default()
    };
    let server = start(limits).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let mut first = connect(server.addr, config.clone()).await.unwrap();
    h1(&mut first, "GET /whoami HTTP/1.1\r\nHost: x\r\n\r\n").await;

    let refused = timeout(Duration::from_secs(5), connect(server.addr, config.clone()))
        .await
        .unwrap();
    assert!(refused.is_err());

    drop(first);
    let mut second = None;
    for _ in 0..50 {
        if let Ok(stream) = connect(server.addr, config.clone()).await {
            second = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut second = second.unwrap();
    let response = h1(&mut second, "GET /whoami HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
}

#[tokio::test]
async fn idle_connections_are_closed() {
    let limits = Limits {
        idle_timeout: Duration::from_millis(300),
        ..Limits::default()
    };
    let server = start(limits).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let mut stream = connect(server.addr, config).await.unwrap();
    let response = h1(&mut stream, "GET /whoami HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    let mut rest = Vec::new();
    let closed = timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    assert!(closed.is_ok());
}

#[tokio::test]
async fn upgrade_hands_over_the_byte_stream_and_keeps_the_connection_counted() {
    let limits = Limits {
        connections: Bounds {
            proven: 1,
            local: 0,
            ..Limits::default().connections
        },
        ..Limits::default()
    };
    let server = start(limits).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let mut stream = connect(server.addr, config.clone()).await.unwrap();
    stream
        .write_all(
            b"GET /upgrade HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n",
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    assert!(head.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));

    // The upgraded stream still occupies the only connection slot.
    let refused = timeout(Duration::from_secs(5), connect(server.addr, config.clone()))
        .await
        .unwrap();
    assert!(refused.is_err());

    stream.write_all(b"abcd").await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"dcba");
    drop(stream);
    let mut next = None;
    for _ in 0..50 {
        if let Ok(stream) = connect(server.addr, config.clone()).await {
            next = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(next.is_some());
}

#[tokio::test]
async fn graceful_shutdown_finishes_requests_in_flight() {
    let mut server = start(Limits::default()).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let mut stream = connect(server.addr, config.clone()).await.unwrap();
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    while server.handler.requests.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server.shutdown.take().unwrap().send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!server.task.is_finished());
    assert!(connect(server.addr, config).await.is_err());

    server.handler.release.notify_one();
    let response = h1(&mut stream, "").await;
    assert!(response.ends_with("done"), "{response}");
    timeout(Duration::from_secs(5), server.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// A connection on which this was asked for, once the server is at it.
async fn asking(server: &Server, path: &str) -> TlsStream<TcpStream> {
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let mut stream = connect(server.addr, config).await.unwrap();
    let before = server.handler.requests.load(Ordering::SeqCst);
    let upgrade = "Connection: Upgrade\r\nUpgrade: test\r\n";
    let upgrade = if path == "/upgrade" { upgrade } else { "" };
    let method = if path.starts_with("/write") {
        "POST"
    } else {
        "GET"
    };
    let request =
        format!("{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n{upgrade}\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    while server.handler.requests.load(Ordering::SeqCst) == before {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stream
}

#[tokio::test]
async fn shutdown_does_not_wait_for_what_stays_open_by_design() {
    // A watch ends by itself, as a complete answer, and nothing else is waited for.
    let limits = Limits {
        shutdown_grace: Duration::from_secs(60),
        farewell: Duration::from_secs(60),
        ..Limits::default()
    };
    let mut server = start(limits.clone()).await;
    let mut watch = asking(&server, "/watch").await;
    server.shutdown.take().unwrap().send(()).unwrap();
    let ended = timeout(Duration::from_secs(5), h1(&mut watch, "")).await;
    assert!(ended.unwrap().ends_with("over"));
    let served = timeout(Duration::from_secs(5), server.task).await;
    served.unwrap().unwrap().unwrap();

    // What does not end by itself is closed, but not before the last request is done.
    let limits = Limits {
        farewell: Duration::from_millis(100),
        ..limits
    };
    let mut server = start(limits).await;
    let mut slow = asking(&server, "/slow").await;
    let mut session = asking(&server, "/upgrade").await;
    let mut stream = asking(&server, "/stream").await;
    server.shutdown.take().unwrap().send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!server.task.is_finished());
    server.handler.release.notify_one();
    assert!(h1(&mut slow, "").await.ends_with("done"));
    let served = timeout(Duration::from_secs(5), server.task).await;
    served.unwrap().unwrap().unwrap();
    for open in [&mut session, &mut stream] {
        let mut rest = Vec::new();
        let closed = timeout(Duration::from_secs(5), open.read_to_end(&mut rest)).await;
        let _ = closed.unwrap();
    }
}

#[tokio::test]
async fn shutdown_waits_for_a_write_whose_client_has_left() {
    let mut server = start(Limits::default()).await;
    drop(asking(&server, "/write/patient").await);
    while server.handler.outlived.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server.shutdown.take().unwrap().send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!server.task.is_finished());
    server.handler.release.notify_one();
    let served = timeout(Duration::from_secs(5), server.task).await;
    served.unwrap().unwrap().unwrap();
    assert_eq!(server.handler.finished.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn shutdown_closes_stuck_connections_after_the_grace_period() {
    let limits = Limits {
        shutdown_grace: Duration::from_millis(200),
        ..Limits::default()
    };
    let mut server = start(limits).await;
    let mut stream = connect(server.addr, client_config(&server.pki, None, &["http/1.1"]))
        .await
        .unwrap();
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    while server.handler.requests.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    server.shutdown.take().unwrap().send(()).unwrap();
    timeout(Duration::from_secs(5), server.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut rest = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .unwrap();
    assert!(rest.is_empty());
}

#[tokio::test]
async fn slow_handshakes_are_dropped() {
    let limits = Limits {
        handshake_timeout: Duration::from_millis(100),
        ..Limits::default()
    };
    let server = start(limits).await;
    let before = connections_closed(Closed::Handshake);
    let mut tcp = tokio::net::TcpStream::connect(server.addr).await.unwrap();
    let mut buf = [0u8; 1];
    let read = timeout(Duration::from_secs(5), tcp.read(&mut buf))
        .await
        .unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
    assert!(connections_closed(Closed::Handshake) > before);
}

#[tokio::test]
async fn serving_certificate_names_the_in_cluster_service() {
    let server = start(Limits::default()).await;
    let config = client_config(&server.pki, None, &["h2"]);
    for name in [
        "kubernetes",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
        "10.43.0.1",
        "127.0.0.1",
        "::1",
    ] {
        connect_as(server.addr, config.clone(), name).await.unwrap();
    }
    assert!(
        connect_as(server.addr, config, "kubernetes.default.svc.other")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rotated_serving_certificate_is_presented_to_new_connections() {
    let server = start(Limits::default()).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let presented = |stream: &tokio_rustls::client::TlsStream<tokio::net::TcpStream>| {
        stream.get_ref().1.peer_certificates().unwrap()[0]
            .clone()
            .into_owned()
    };
    let before = presented(&connect(server.addr, config.clone()).await.unwrap());
    let renewed = server.pki.issue_serving(SystemTime::now()).unwrap();
    server.tls.rotate(&renewed).unwrap();
    let after = presented(&connect(server.addr, config).await.unwrap());
    assert_ne!(before, after);
    assert_eq!(after, renewed.certificate);
}

/// Bounds under which the loopback addresses are strangers like any other.
fn bounds() -> Bounds {
    Bounds {
        unproven: 64,
        unproven_per_source: 32,
        is_local: |_| false,
        ..Limits::default().connections
    }
}

async fn tcp_from(source: IpAddr, server: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(source, 0))?;
    socket.connect(server).await
}

async fn tls_from(
    source: IpAddr,
    server: SocketAddr,
    config: rustls::ClientConfig,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = tcp_from(source, server).await?;
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    connector.connect(name, tcp).await
}

/// The status of a request as `user`; `None` when the connection is closed.
async fn asked<S>(stream: &mut S, path: &str, user: Option<&str>) -> Option<u16>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let token = user.map_or_else(String::new, |user| {
        format!("Authorization: Bearer {user}\r\n")
    });
    let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\n{token}\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        response.push(stream.read_u8().await.ok()?);
    }
    let head = String::from_utf8(response).unwrap().to_ascii_lowercase();
    let length = head.split("content-length: ").nth(1).unwrap();
    let length = length.split("\r\n").next().unwrap().parse().unwrap();
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    head.split(' ').nth(1).unwrap().parse().ok()
}

async fn is_closed<S: AsyncReadExt + Unpin>(stream: &mut S) -> bool {
    let mut rest = Vec::new();
    let end = stream.read_to_end(&mut rest);
    timeout(Duration::from_secs(5), end).await.is_ok()
}

/// Holds as many silent connections from each address as it can, and opens more all the
/// time.
async fn flood(sources: u8, each: usize, server: SocketAddr) -> JoinHandle<()> {
    let sources = (2..2 + sources).map(|n| IpAddr::from([127, 0, 0, n]));
    let mut held = std::collections::VecDeque::new();
    for source in sources.clone() {
        for _ in 0..each {
            held.push_back(tcp_from(source, server).await.unwrap());
        }
    }
    tokio::spawn(async move {
        for source in sources.cycle() {
            tokio::time::sleep(Duration::from_millis(10)).await;
            held.pop_front();
            held.extend(tcp_from(source, server).await);
        }
    })
}

#[tokio::test]
async fn an_agent_gets_through_beside_a_flood_from_its_own_and_other_addresses() {
    for (sources, each) in [(1, 64), (4, 32), (16, 16)] {
        let limits = Limits {
            connections: bounds(),
            ..Limits::default()
        };
        let server = start(limits).await;
        let node = "system:node:n1";
        let identity = client_identity(&server.pki, node, Some("system:nodes"));
        let config = client_config(&server.pki, Some(&identity), &["http/1.1"]);
        let flood = flood(sources, each, server.addr).await;
        for from in [2, 200] {
            let from = IpAddr::from([127, 0, 0, from]);
            // An agent that is cut off tries again.
            let connecting = async {
                loop {
                    if let Ok(mut stream) = tls_from(from, server.addr, config.clone()).await
                        && let Some(status) = asked(&mut stream, "/whoami", Some(node)).await
                    {
                        break (stream, status);
                    }
                }
            };
            let connected = timeout(Duration::from_secs(1), connecting).await;
            let (mut stream, status) = connected.unwrap();
            assert_eq!(status, 200, "{sources} addresses, from {from}");
            // From here on the flood cannot touch it.
            tokio::time::sleep(Duration::from_millis(700)).await;
            let status = asked(&mut stream, "/whoami", Some(node)).await;
            assert_eq!(status, Some(200), "{sources} addresses, from {from}");
        }
        assert!(!flood.is_finished());
        flood.abort();
    }
}

#[tokio::test]
async fn two_hundred_service_accounts_connect_at_once_from_one_address() {
    let limits = Limits {
        connections: Bounds {
            is_local: |_| false,
            ..Limits::default().connections
        },
        unproven_idle_timeout: Duration::from_secs(2),
        ..Limits::default()
    };
    let server = start(limits).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let connections: Vec<_> = (0..200)
        .map(|n| {
            let (config, address) = (config.clone(), server.addr);
            tokio::spawn(async move {
                let user = format!("system:serviceaccount:ns-{}:app-{n}", n % 20);
                let mut stream = connect(address, config).await.unwrap();
                let first = asked(&mut stream, "/whoami", Some(&user)).await;
                (stream, user, first)
            })
        })
        .collect();
    let mut open = Vec::new();
    for connection in connections {
        let (stream, user, first) = connection.await.unwrap();
        assert_eq!(first, Some(200), "{user}");
        open.push((stream, user));
    }
    // They may be silent for longer than somebody unknown.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for (stream, user) in &mut open {
        let next = asked(stream, "/whoami", Some(user)).await;
        assert_eq!(next, Some(200), "{user}");
    }
}

#[tokio::test]
async fn who_proves_nothing_is_closed_after_a_silence_or_a_second_refusal() {
    let limits = Limits {
        connections: bounds(),
        unproven_idle_timeout: Duration::from_millis(500),
        ..Limits::default()
    };
    let server = start(limits).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let before = connections_closed(Closed::Unproven);
    let mut silent = connect(server.addr, config.clone()).await.unwrap();
    assert!(is_closed(&mut silent).await);
    assert!(connections_closed(Closed::Unproven) > before);

    let mut refused = connect(server.addr, config.clone()).await.unwrap();
    for _ in 0..2 {
        assert_eq!(asked(&mut refused, "/private", None).await, Some(401));
    }
    assert!(is_closed(&mut refused).await);

    // Paths that are open to everybody are answered, and prove nothing.
    let mut anonymous = connect(server.addr, config.clone()).await.unwrap();
    for _ in 0..3 {
        assert_eq!(asked(&mut anonymous, "/whoami", None).await, Some(200));
    }
    assert!(is_closed(&mut anonymous).await);

    // A client that learns from the refusal that a token is wanted. Once it has shown one,
    // a refusal ends nothing.
    let mut late = connect(server.addr, config).await.unwrap();
    assert_eq!(asked(&mut late, "/private", None).await, Some(401));
    assert_eq!(asked(&mut late, "/whoami", Some("jane")).await, Some(200));
    for _ in 0..3 {
        assert_eq!(asked(&mut late, "/private", None).await, Some(401));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(asked(&mut late, "/whoami", Some("jane")).await, Some(200));
}

#[tokio::test]
async fn who_makes_room_loses_an_upgraded_connection_too() {
    let limits = Limits {
        connections: Bounds {
            proven: 2,
            ..bounds()
        },
        ..Limits::default()
    };
    let server = start(limits).await;
    let config = client_config(&server.pki, None, &["http/1.1"]);
    let mut first = connect(server.addr, config.clone()).await.unwrap();
    assert_eq!(asked(&mut first, "/whoami", Some("jane")).await, Some(200));
    let mut upgraded = connect(server.addr, config.clone()).await.unwrap();
    upgraded
        .write_all(
            b"GET /upgrade HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer jane\r\n\
              Connection: Upgrade\r\nUpgrade: test\r\n\r\n",
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(upgraded.read_u8().await.unwrap());
    }
    let mut third = connect(server.addr, config.clone()).await.unwrap();
    assert_eq!(asked(&mut third, "/whoami", Some("jane")).await, Some(429));
    let mut other = connect(server.addr, config).await.unwrap();
    assert_eq!(asked(&mut other, "/whoami", Some("joe")).await, Some(200));
    assert!(is_closed(&mut upgraded).await);
    assert_eq!(asked(&mut first, "/whoami", Some("jane")).await, Some(200));
}

#[tokio::test]
async fn who_began_a_handshake_or_has_a_certificate_outlasts_a_flood_that_did_not() {
    let limits = Limits {
        connections: bounds(),
        unproven_idle_timeout: Duration::from_secs(60),
        ..Limits::default()
    };
    let server = start(limits).await;
    let from = |n| IpAddr::from([127, 0, 0, n]);
    let identity = client_identity(&server.pki, "jane", None);
    let certified = client_config(&server.pki, Some(&identity), &["http/1.1"]);
    let anonymous = client_config(&server.pki, None, &["http/1.1"]);
    let mut jane = tls_from(from(2), server.addr, certified).await.unwrap();
    let mut slow = tls_from(from(2), server.addr, anonymous.clone())
        .await
        .unwrap();
    // The end of the handshake is the client's to send, so the server may be behind.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut silent = Vec::new();
    for source in [2, 3, 4] {
        for _ in 0..100 {
            silent.push(tcp_from(from(source), server.addr).await.unwrap());
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(asked(&mut slow, "/whoami", None).await, Some(200));

    // Among those without a certificate it is the oldest.
    let mut greeted = Vec::new();
    for _ in 0..40 {
        greeted.extend(tls_from(from(2), server.addr, anonymous.clone()).await);
    }
    assert!(is_closed(&mut slow).await);
    assert_eq!(asked(&mut jane, "/whoami", None).await, Some(200));
}

#[tokio::test]
async fn who_has_a_certificate_that_is_refused_is_closed_at_once() {
    let limits = Limits {
        connections: bounds(),
        ..Limits::default()
    };
    let server = start(limits).await;
    let identity = client_identity(&server.pki, "system:node:n1", Some("system:nodes"));
    let config = client_config(&server.pki, Some(&identity), &["http/1.1"]);
    let mut removed = connect(server.addr, config.clone()).await.unwrap();
    assert_eq!(asked(&mut removed, "/private", None).await, Some(401));
    assert!(is_closed(&mut removed).await);

    // One that has a token besides counts for whom that names.
    let mut other = connect(server.addr, config).await.unwrap();
    for _ in 0..2 {
        assert_eq!(asked(&mut other, "/whoami", Some("jane")).await, Some(200));
        assert_eq!(asked(&mut other, "/private", None).await, Some(401));
    }
}
