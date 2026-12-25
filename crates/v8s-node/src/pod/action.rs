//! The actions probes and lifecycle hooks perform against a container: run a command in
//! it, send it an HTTP request, open a TCP connection, ask its gRPC health service.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use k8s_openapi::api::core::v1::{Container, HTTPGetAction};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::cri::Runtime;

/// Output kept from an action.
const MAX_OUTPUT_BYTES: usize = 10 * 1024;

/// A byte stream an HTTPS request runs over.
pub trait TlsStream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> TlsStream for T {}

/// Wraps a connection to a container in TLS for `scheme: HTTPS` probes and hooks and for
/// `mode: TLS` gRPC probes. The peer's certificate is not verified: the request goes to
/// the pod's own address.
pub trait TlsConnector: Send + Sync {
    fn connect<'a>(&'a self, stream: TcpStream, server_name: &'a str) -> TlsConnecting<'a>;

    /// Connects to a server that has to agree on speaking HTTP/2.
    fn connect_http2<'a>(&'a self, stream: TcpStream, server_name: &'a str) -> TlsConnecting<'a>;
}

/// The pending result of [`TlsConnector::connect`].
pub type TlsConnecting<'a> =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn TlsStream>>> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActionResult {
    pub success: bool,
    /// Whether the user is to hear of a success that may not be one.
    pub warning: bool,
    pub output: String,
}

impl ActionResult {
    fn success(output: impl Into<String>) -> Self {
        Self {
            success: true,
            warning: false,
            output: output.into(),
        }
    }

    fn warning(output: impl Into<String>) -> Self {
        Self {
            warning: true,
            ..Self::success(output)
        }
    }

    pub(crate) fn failure(output: impl Into<String>) -> Self {
        Self {
            success: false,
            warning: false,
            output: output.into(),
        }
    }
}

fn truncate(mut bytes: Vec<u8>) -> String {
    bytes.truncate(MAX_OUTPUT_BYTES);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Runs `command` in the container; success is exit code zero.
pub(crate) async fn exec<R: Runtime>(
    runtime: &R,
    container_id: &str,
    command: Vec<String>,
    timeout: Duration,
) -> ActionResult {
    match runtime.exec_sync(container_id, command, timeout).await {
        Ok(response) => {
            let mut output = response.stdout;
            output.extend_from_slice(&response.stderr);
            ActionResult {
                success: response.exit_code == 0,
                warning: false,
                output: truncate(output),
            }
        }
        Err(error) if error.kind == crate::cri::ErrorKind::DeadlineExceeded => {
            ActionResult::failure(format!(
                "command timed out after {}s: {}",
                timeout.as_secs(),
                error.message
            ))
        }
        Err(error) => ActionResult::failure(error.message),
    }
}

/// The number of a port given by number or by the name of one of the container's ports.
pub(crate) fn resolve_port(port: &IntOrString, container: &Container) -> Result<u16, String> {
    let number = match port {
        IntOrString::Int(number) => *number,
        IntOrString::String(name) => match name.parse::<i32>() {
            Ok(number) => number,
            Err(_) => container
                .ports
                .iter()
                .flatten()
                .find(|p| p.name.as_deref() == Some(name.as_str()))
                .map(|p| p.container_port)
                .ok_or_else(|| format!("couldn't find port: {name} in container"))?,
        },
    };
    u16::try_from(number)
        .ok()
        .filter(|n| *n != 0)
        .ok_or_else(|| format!("invalid port number: {number}"))
}

pub(crate) fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) async fn tcp(host: &str, port: u16, timeout: Duration) -> ActionResult {
    match tokio::time::timeout(timeout, TcpStream::connect((host, port))).await {
        Ok(Ok(_)) => ActionResult::success(""),
        Ok(Err(error)) => {
            ActionResult::failure(format!("dial tcp {}: {error}", join_host_port(host, port)))
        }
        Err(_) => ActionResult::failure(format!(
            "dial tcp {}: i/o timeout",
            join_host_port(host, port)
        )),
    }
}

struct HttpResponse {
    code: u16,
    location: Option<String>,
    body: Vec<u8>,
}

async fn http_exchange(
    stream: &mut (dyn TlsStream + '_),
    request: &[u8],
) -> io::Result<HttpResponse> {
    stream.write_all(request).await?;
    let mut response = Vec::new();
    let mut buffer = [0_u8; 4096];
    let head_end = loop {
        if let Some(end) = response.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        if response.len() > 64 * 1024 {
            return Err(io::Error::other("response headers too large"));
        }
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            break response.len();
        }
        response.extend_from_slice(&buffer[..read]);
    };
    let mut body = response.split_off(head_end.min(response.len()));
    let head = String::from_utf8_lossy(&response);
    let mut lines = head.split("\r\n");
    let code = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other("malformed HTTP response"))?;
    let location = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("location"))
        .map(|(_, value)| value.trim().to_owned());
    while body.len() < MAX_OUTPUT_BYTES {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => body.extend_from_slice(&buffer[..read]),
        }
    }
    Ok(HttpResponse {
        code,
        location,
        body,
    })
}

/// Sends the GET request to `target` in HTTP/2 over a connection without TLS, taking it
/// for granted that the server speaks it.
async fn http2_exchange(
    stream: TcpStream,
    target: &HttpTarget,
    headers: &str,
) -> io::Result<HttpResponse> {
    let request = http2_request(target, headers).map_err(io::Error::other)?;
    let failed = |error: hyper::Error| io::Error::other(root_cause(&error));
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .map_err(failed)?;
    // It ends once the sender is gone.
    tokio::spawn(connection);
    let response = sender.send_request(request).await.map_err(failed)?;
    let code = response.status().as_u16();
    let location = response
        .headers()
        .get(http::header::LOCATION)
        .and_then(|location| location.to_str().ok())
        .map(str::to_owned);
    let mut incoming = response.into_body();
    let mut body = Vec::new();
    while body.len() < MAX_OUTPUT_BYTES
        && let Some(Ok(frame)) = incoming.frame().await
    {
        if let Ok(data) = frame.into_data() {
            body.extend_from_slice(&data);
        }
    }
    Ok(HttpResponse {
        code,
        location,
        body,
    })
}

/// Where one request of a probe goes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HttpTarget {
    https: bool,
    host: String,
    port: u16,
    /// Path and query.
    path: String,
    /// The `Host` header when it is not the target's own address.
    host_header: Option<String>,
}

impl HttpTarget {
    fn url(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!(
            "{scheme}://{}{}",
            join_host_port(&self.host, self.port),
            self.path
        )
    }

    /// The target a `Location` header of a response from this target names. `None` when
    /// the location is no HTTP URL.
    fn redirected(&self, location: &str) -> Option<Self> {
        let location = location.split('#').next().unwrap_or_default();
        let (https, rest) = if let Some(rest) = location.strip_prefix("//") {
            (self.https, rest)
        } else if let Some((scheme, rest)) = location.split_once("://") {
            match scheme.to_ascii_lowercase().as_str() {
                "http" => (false, rest),
                "https" => (true, rest),
                _ => return None,
            }
        } else {
            let path = if location.starts_with('/') {
                location.to_owned()
            } else {
                let directory = self.path.split('?').next().unwrap_or_default();
                let directory = directory.rsplit_once('/').map_or("", |(dir, _)| dir);
                format!("{directory}/{location}")
            };
            return Some(Self {
                path,
                ..self.clone()
            });
        };
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) => rest.split_at(at),
            None => (rest, ""),
        };
        let authority = authority.rsplit('@').next().unwrap_or_default();
        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (host, after) = bracketed.split_once(']')?;
                (host, after.strip_prefix(':'))
            }
            None => match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let port = match port {
            Some(port) if !port.is_empty() => port.parse().ok()?,
            _ if https => 443,
            _ => 80,
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            https,
            host: host.to_owned(),
            port,
            path: if path.starts_with('/') {
                path.to_owned()
            } else {
                format!("/{path}")
            },
            host_header: None,
        })
    }
}

/// Redirects followed before a probe gives up.
const MAX_REDIRECTS: usize = 10;

/// What an HTTPS request fails with when the server answers in plain HTTP.
pub(crate) const HTTP_RESPONSE_TO_HTTPS: &str = "server gave HTTP response to HTTPS client";

/// Sends the GET request of a lifecycle hook. An HTTPS request that an HTTP server
/// answers is sent again over HTTP, without credentials; the flag tells that this is
/// how the hook succeeded.
pub(crate) async fn hook_http_get(
    action: &HTTPGetAction,
    host: &str,
    port: u16,
    tls: Option<&Arc<dyn TlsConnector>>,
    timeout: Duration,
) -> (ActionResult, bool) {
    const USER_AGENT: &str = "kube-lifecycle/1.38";
    let result = http_get(action, host, port, USER_AGENT, tls, timeout).await;
    if result.success || !result.output.contains(HTTP_RESPONSE_TO_HTTPS) {
        return (result, false);
    }
    let mut plain = action.clone();
    plain.scheme = Some("HTTP".to_owned());
    if let Some(headers) = plain.http_headers.as_mut() {
        headers.retain(|header| !header.name.eq_ignore_ascii_case("authorization"));
    }
    let retried = http_get(&plain, host, port, USER_AGENT, None, timeout).await;
    if retried.success {
        (retried, true)
    } else {
        (result, false)
    }
}

/// One header line of a request. The HTTP library decides what a header name and value
/// may be: nothing that ends the line or starts another one.
fn header_line(name: &str, value: &str) -> Result<String, String> {
    if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
        return Err(format!("net/http: invalid header field name {name:?}"));
    }
    let value = http::HeaderValue::from_str(value)
        .ok()
        .and_then(|value| value.to_str().ok().map(str::to_owned))
        .ok_or_else(|| format!("net/http: invalid header field value for {name:?}"))?;
    Ok(format!("{name}: {value}\r\n"))
}

/// The path and query as they go on the request line: a space or control byte is sent
/// percent-encoded, as upstream's URL does it, and never as itself.
fn request_path(path: &str) -> Result<String, String> {
    let mut escaped = String::with_capacity(path.len());
    for character in path.chars() {
        if character.is_ascii_control() || character == ' ' {
            escaped.push_str(&format!("%{:02X}", u32::from(character)));
        } else {
            escaped.push(character);
        }
    }
    http::uri::PathAndQuery::try_from(escaped.as_str())
        .map(|path| path.as_str().to_owned())
        .map_err(|_| format!("invalid URL path {path:?}"))
}

/// What the request to `target` names as its host.
fn request_host(target: &HttpTarget) -> Result<String, String> {
    let host = target
        .host_header
        .clone()
        .unwrap_or_else(|| join_host_port(&target.host, target.port));
    http::HeaderValue::from_str(&host)
        .ok()
        .and_then(|value| value.to_str().ok().map(str::to_owned))
        .filter(|host| !host.contains([' ', '\t']))
        .ok_or_else(|| format!("http: invalid Host header {host:?}"))
}

/// The GET request to `target` as HTTP/2 carries it; `headers` are complete lines from
/// [`header_line`].
fn http2_request(
    target: &HttpTarget,
    headers: &str,
) -> Result<http::Request<Empty<Bytes>>, String> {
    let uri = http::Uri::builder()
        .scheme("http")
        .authority(request_host(target)?)
        .path_and_query(request_path(&target.path)?)
        .build()
        .map_err(|error| error.to_string())?;
    let mut request = http::Request::get(uri).version(http::Version::HTTP_2);
    for (name, value) in headers.lines().filter_map(|line| line.split_once(": ")) {
        request = request.header(name, value);
    }
    request
        .body(Empty::new())
        .map_err(|error| error.to_string())
}

/// The request line and headers of the GET request to `target`; `headers` are complete
/// lines from [`header_line`].
fn request_head(target: &HttpTarget, headers: &str) -> Result<String, String> {
    let host = request_host(target)?;
    Ok(format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\n{headers}Connection: close\r\n\r\n",
        request_path(&target.path)?
    ))
}

/// Sends the GET request of `action` to `host` (the pod's address unless the action names
/// one), in HTTP/2 where the action asks for that. Success is a status from 200 to 399. Redirects are followed while they stay on
/// the host of the first request; one that leads elsewhere ends the probe as a success.
pub(crate) async fn http_get(
    action: &HTTPGetAction,
    host: &str,
    port: u16,
    user_agent: &str,
    tls: Option<&Arc<dyn TlsConnector>>,
    timeout: Duration,
) -> ActionResult {
    let path = match action.path.as_deref() {
        None | Some("") => "/".to_owned(),
        Some(path) if path.starts_with('/') => path.to_owned(),
        Some(path) => format!("/{path}"),
    };
    let https = action
        .scheme
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    let mut target = HttpTarget {
        https,
        host: host.to_owned(),
        port,
        path,
        host_header: None,
    };
    let mut headers = String::new();
    let (mut has_agent, mut has_accept) = (false, false);
    let (mut has_host, mut accepts) = (false, true);
    for header in action.http_headers.iter().flatten() {
        let is = |name: &str| header.name.eq_ignore_ascii_case(name);
        // Of these the first counts, and an empty one leaves the header out.
        if is("host") {
            if !std::mem::replace(&mut has_host, true) && !header.value.is_empty() {
                target.host_header = Some(header.value.clone());
            }
            continue;
        }
        if is("user-agent") && (std::mem::replace(&mut has_agent, true) || header.value.is_empty())
        {
            continue;
        }
        if is("accept") {
            if !std::mem::replace(&mut has_accept, true) {
                accepts = !header.value.is_empty();
            }
            if !accepts {
                continue;
            }
        }
        // They would announce a body, and there is none.
        if is("content-length") || is("transfer-encoding") || is("trailer") {
            continue;
        }
        match header_line(&header.name, &header.value) {
            Ok(line) => headers.push_str(&line),
            Err(error) => return ActionResult::failure(format!("Get {:?}: {error}", target.url())),
        }
    }
    if !has_agent {
        headers.push_str(&format!("User-Agent: {user_agent}\r\n"));
    }
    if !has_accept {
        headers.push_str("Accept: */*\r\n");
    }
    let http2 = action.protocol.as_deref() == Some("HTTP2");
    let exchange = async |target: &HttpTarget| {
        let request = request_head(target, &headers).map_err(io::Error::other)?;
        let tcp = TcpStream::connect((target.host.as_str(), target.port)).await?;
        if http2 && !target.https {
            http2_exchange(tcp, target, &headers).await
        } else if target.https {
            let connector = tls.ok_or_else(|| {
                io::Error::other("this agent has no TLS connector for HTTPS requests")
            })?;
            let mut stream = connector.connect(tcp, &target.host).await?;
            http_exchange(&mut *stream, request.as_bytes()).await
        } else {
            let mut stream = tcp;
            http_exchange(&mut stream, request.as_bytes()).await
        }
    };
    let first_host = target.host.clone();
    let url = target.url();
    let probe = async {
        let mut redirects = 0;
        loop {
            let response = match exchange(&target).await {
                Ok(response) => response,
                Err(error) => {
                    return ActionResult::failure(format!("Get {:?}: {error}", target.url()));
                }
            };
            let next = response
                .location
                .as_deref()
                .filter(|_| matches!(response.code, 301 | 302 | 303 | 307 | 308))
                .and_then(|location| target.redirected(location))
                .filter(|next| next.host == first_host);
            match next {
                Some(_) if redirects == MAX_REDIRECTS => {
                    return ActionResult::failure(format!(
                        "Get {:?}: stopped after {MAX_REDIRECTS} redirects",
                        target.url()
                    ));
                }
                Some(next) => {
                    redirects += 1;
                    target = next;
                }
                None if (200..300).contains(&response.code) => {
                    return ActionResult::success(truncate(response.body));
                }
                None if (300..400).contains(&response.code) => {
                    return ActionResult::warning(format!(
                        "Probe terminated redirects, Response body: {}",
                        truncate(response.body)
                    ));
                }
                None => {
                    return ActionResult::failure(format!(
                        "HTTP probe failed with statuscode: {}",
                        response.code
                    ));
                }
            }
        }
    };
    match tokio::time::timeout(timeout, probe).await {
        Ok(result) => result,
        Err(_) => ActionResult::failure(format!(
            "Get {url:?}: context deadline exceeded (Client.Timeout exceeded while awaiting headers)"
        )),
    }
}

mod health {
    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub(super) struct Request {
        #[prost(string, tag = "1")]
        pub service: String,
    }

    #[derive(Clone, PartialEq, Eq, prost::Message)]
    pub(super) struct Response {
        #[prost(int32, tag = "1")]
        pub status: i32,
    }

    pub(super) const SERVING: i32 = 1;
}

/// Dials the server of a gRPC probe and speaks TLS to it.
struct TlsDialer {
    host: String,
    port: u16,
    tls: Arc<dyn TlsConnector>,
}

impl tonic::codegen::Service<tonic::codegen::http::Uri> for TlsDialer {
    type Response = TokioIo<Box<dyn TlsStream>>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _: tonic::codegen::http::Uri) -> Self::Future {
        let (host, port, tls) = (self.host.clone(), self.port, self.tls.clone());
        Box::pin(async move {
            let tcp = TcpStream::connect((host.as_str(), port)).await?;
            Ok(TokioIo::new(tls.connect_http2(tcp, &host).await?))
        })
    }
}

/// The innermost cause of an error, which says what happened.
fn root_cause(error: &dyn std::error::Error) -> String {
    let mut cause = error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

/// Asks the gRPC health service at `host:port` about `service`, over TLS when given a
/// connector; success is `SERVING`.
pub(crate) async fn grpc(
    host: &str,
    port: u16,
    service: &str,
    tls: Option<&Arc<dyn TlsConnector>>,
    timeout: Duration,
) -> ActionResult {
    let address = join_host_port(host, port);
    let unreachable =
        |cause: String| format!("error: failed to connect service at {address:?}: {cause}");
    let check = async {
        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .map_err(|e| e.to_string())?
            .user_agent("kube-probe/1.38")
            .map_err(|e| e.to_string())?;
        let connected = match tls {
            None => endpoint.connect().await,
            Some(tls) => {
                let origin = format!("https://{address}")
                    .parse()
                    .map_err(|e: tonic::codegen::http::uri::InvalidUri| e.to_string())?;
                let dialer = TlsDialer {
                    host: host.to_owned(),
                    port,
                    tls: tls.clone(),
                };
                endpoint.origin(origin).connect_with_connector(dialer).await
            }
        };
        let channel = connected.map_err(|e| unreachable(root_cause(&e)))?;
        let mut client = tonic::client::Grpc::new(channel);
        client
            .ready()
            .await
            .map_err(|e| unreachable(root_cause(&e)))?;
        let path =
            tonic::codegen::http::uri::PathAndQuery::from_static("/grpc.health.v1.Health/Check");
        let codec = tonic_prost::ProstCodec::<health::Request, health::Response>::default();
        let request = tonic::Request::new(health::Request {
            service: service.to_owned(),
        });
        client
            .unary(request, path, codec)
            .await
            .map(|response| response.into_inner().status)
            .map_err(|status| {
                format!(
                    "rpc error: code = {:?} desc = {}",
                    status.code(),
                    status.message()
                )
            })
    };
    match tokio::time::timeout(timeout, check).await {
        Ok(Ok(health::SERVING)) => ActionResult::success("service healthy"),
        Ok(Ok(status)) => ActionResult::failure(format!(
            "service unhealthy (responded with status {status})"
        )),
        Ok(Err(error)) => ActionResult::failure(error),
        Err(_) => ActionResult::failure(format!(
            "timeout: health rpc did not complete within {timeout:?}"
        )),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn requests_cannot_be_split_by_pod_supplied_text() {
        let target = |path: &str, host_header: Option<&str>| HttpTarget {
            https: false,
            host: "127.0.0.1".to_owned(),
            port: 10248,
            path: path.to_owned(),
            host_header: host_header.map(str::to_owned),
        };
        let smuggled = "/ HTTP/1.1\r\nHost: x\r\n\r\nPOST /evil HTTP/1.1\r\nHost: y\r\n\r\n";
        assert_eq!(
            request_head(&target(smuggled, None), "").unwrap(),
            "GET /%20HTTP/1.1%0D%0AHost:%20x%0D%0A%0D%0APOST%20/evil%20HTTP/1.1%0D%0AHost:%20y%0D%0A%0D%0A \
             HTTP/1.1\r\nHost: 127.0.0.1:10248\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            request_head(&target("/", Some("x\r\n\r\nPOST /evil HTTP/1.1")), "").unwrap_err(),
            "http: invalid Host header \"x\\r\\n\\r\\nPOST /evil HTTP/1.1\""
        );
        assert_eq!(
            request_head(&target("/healthz?full=1", Some("example.com")), "").unwrap(),
            "GET /healthz?full=1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            header_line("X-A", "1\r\nX-B: 2").unwrap_err(),
            "net/http: invalid header field value for \"X-A\""
        );
        assert_eq!(
            header_line("X-A\r\nX-B", "1").unwrap_err(),
            "net/http: invalid header field name \"X-A\\r\\nX-B\""
        );
        assert_eq!(header_line("X-Custom", "a b").unwrap(), "X-Custom: a b\r\n");
    }

    use k8s_openapi::api::core::v1::{ContainerPort, HTTPHeader};
    use tokio::net::TcpListener;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    /// Serves one canned response per connection and reports each request it received.
    async fn serve(response: &'static str) -> (u16, tokio::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (requests, received) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buffer[..read]);
                }
                let _ = requests
                    .send(String::from_utf8_lossy(&request).into_owned())
                    .await;
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        (port, received)
    }

    #[tokio::test]
    async fn http_status_decides() {
        let cases = [
            ("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true, "ok"),
            (
                "HTTP/1.1 302 Found\r\n\r\n",
                true,
                "Probe terminated redirects, Response body: ",
            ),
            (
                "HTTP/1.1 500 Internal Server Error\r\n\r\nboom",
                false,
                "HTTP probe failed with statuscode: 500",
            ),
            (
                "HTTP/1.1 404 Not Found\r\n\r\n",
                false,
                "HTTP probe failed with statuscode: 404",
            ),
        ];
        for (response, success, output) in cases {
            let (port, _requests) = serve(response).await;
            let result = http_get(
                &HTTPGetAction::default(),
                "127.0.0.1",
                port,
                "kube-probe/1.38",
                None,
                TIMEOUT,
            )
            .await;
            assert_eq!(result.success, success, "{response}");
            assert_eq!(result.output, output, "{response}");
            assert_eq!(result.warning, response.contains(" 302 "), "{response}");
        }
    }

    #[tokio::test]
    async fn http_request_carries_path_and_headers() {
        let (port, mut requests) = serve("HTTP/1.1 200 OK\r\n\r\n").await;
        let action = HTTPGetAction {
            path: Some("healthz?full=1".to_owned()),
            http_headers: Some(vec![
                HTTPHeader {
                    name: "Host".to_owned(),
                    value: "example.test".to_owned(),
                },
                HTTPHeader {
                    name: "X-Probe".to_owned(),
                    value: "1".to_owned(),
                },
                HTTPHeader {
                    name: "Accept".to_owned(),
                    value: String::new(),
                },
            ]),
            ..HTTPGetAction::default()
        };
        let result = http_get(&action, "127.0.0.1", port, "kube-probe/1.38", None, TIMEOUT).await;
        assert!(result.success);
        let request = requests.recv().await.unwrap();
        assert!(request.starts_with("GET /healthz?full=1 HTTP/1.1\r\nHost: example.test\r\n"));
        assert!(request.contains("X-Probe: 1\r\n"));
        assert!(request.contains("User-Agent: kube-probe/1.38\r\n"));
        assert!(!request.contains("Accept:"));
    }

    #[tokio::test]
    async fn empty_headers_are_sent_unless_they_stand_for_a_default() {
        let sent = async |headers: &[(&str, &str)]| {
            let (port, mut requests) = serve("HTTP/1.1 200 OK\r\n\r\n").await;
            let header = |(name, value): &(&str, &str)| HTTPHeader {
                name: (*name).to_owned(),
                value: (*value).to_owned(),
            };
            let action = HTTPGetAction {
                http_headers: Some(headers.iter().map(header).collect()),
                ..HTTPGetAction::default()
            };
            let result = http_get(&action, "127.0.0.1", port, "agent", None, TIMEOUT).await;
            assert!(result.success && !result.warning, "{}", result.output);
            let request = requests.recv().await.unwrap();
            let own_address = format!("Host: 127.0.0.1:{port}\r\n");
            (
                request.replace(&own_address, ""),
                request.contains(&own_address),
            )
        };
        let (request, own_address) = sent(&[("X-Empty", ""), ("Host", "")]).await;
        assert!(own_address);
        assert_eq!(
            request,
            "GET / HTTP/1.1\r\nX-Empty: \r\nUser-Agent: agent\r\nAccept: */*\r\n\
             Connection: close\r\n\r\n"
        );
        let (request, _) = sent(&[
            ("user-agent", ""),
            ("User-Agent", "late"),
            ("accept", ""),
            ("Accept", "text/plain"),
            ("Content-Length", "5"),
            ("Transfer-Encoding", "chunked"),
        ])
        .await;
        assert_eq!(request, "GET / HTTP/1.1\r\nConnection: close\r\n\r\n");
        let (request, _) = sent(&[
            ("Host", "a.test"),
            ("Host", "b.test"),
            ("User-Agent", "mine"),
            ("Accept", "text/plain"),
            ("Accept", "text/html"),
        ])
        .await;
        assert_eq!(
            request,
            "GET / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: mine\r\nAccept: text/plain\r\n\
             Accept: text/html\r\nConnection: close\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn refused_connections_fail() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(!tcp("127.0.0.1", port, TIMEOUT).await.success);
        let result = http_get(
            &HTTPGetAction::default(),
            "127.0.0.1",
            port,
            "x",
            None,
            TIMEOUT,
        )
        .await;
        assert!(!result.success);
        let result = grpc("127.0.0.1", port, "", None, TIMEOUT).await;
        assert!(!result.success);
        let refused = format!("error: failed to connect service at \"127.0.0.1:{port}\": ");
        assert!(result.output.starts_with(&refused), "{}", result.output);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(tcp("127.0.0.1", port, TIMEOUT).await.success);
        let https = HTTPGetAction {
            scheme: Some("HTTPS".to_owned()),
            ..HTTPGetAction::default()
        };
        let result = http_get(&https, "127.0.0.1", port, "x", None, TIMEOUT).await;
        assert!(!result.success);
    }

    type Respond = Arc<dyn Fn(&str) -> String + Send + Sync>;

    async fn answer<S: AsyncRead + AsyncWrite + Unpin>(
        mut stream: S,
        respond: Respond,
        requests: tokio::sync::mpsc::Sender<String>,
    ) {
        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut buffer).await {
                Ok(read) if read > 0 => request.extend_from_slice(&buffer[..read]),
                _ => return,
            }
        }
        let request = String::from_utf8_lossy(&request).into_owned();
        let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
        let _ = requests.send(request).await;
        let _ = stream.write_all(respond(&path).as_bytes()).await;
        let _ = stream.shutdown().await;
    }

    /// Answers every request with what `respond` makes of its path, over TLS when given
    /// an acceptor, and reports the requests.
    async fn serve_paths(
        respond: Respond,
        tls: Option<tokio_rustls::TlsAcceptor>,
    ) -> (u16, tokio::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (requests, received) = tokio::sync::mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (respond, requests) = (respond.clone(), requests.clone());
                match &tls {
                    Some(acceptor) => {
                        if let Ok(stream) = acceptor.accept(stream).await {
                            answer(stream, respond, requests).await;
                        }
                    }
                    None => answer(stream, respond, requests).await,
                }
            }
        });
        (port, received)
    }

    fn redirect(location: &str) -> String {
        format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\n\r\nmoved")
    }

    const DONE: &str = "HTTP/1.1 200 OK\r\n\r\ndone";

    async fn get(
        port: u16,
        action: &HTTPGetAction,
        tls: Option<&Arc<dyn TlsConnector>>,
    ) -> ActionResult {
        http_get(action, "127.0.0.1", port, "kube-probe/1.38", tls, TIMEOUT).await
    }

    fn drain(requests: &mut tokio::sync::mpsc::Receiver<String>) -> Vec<String> {
        let mut lines = Vec::new();
        while let Ok(request) = requests.try_recv() {
            lines.push(request.lines().take(2).collect::<Vec<_>>().join(" | "));
        }
        lines
    }

    #[tokio::test]
    async fn redirects_on_the_same_host_are_followed() {
        let (other_port, mut other_requests) =
            serve_paths(Arc::new(|_| DONE.to_owned()), None).await;
        let respond: Respond = Arc::new(move |path| match path {
            "/" => redirect("/a/b?x=1"),
            "/a/b?x=1" => redirect("c"),
            "/a/c" => redirect(&format!("http://127.0.0.1:{other_port}/far#part")),
            _ => "HTTP/1.1 404 Not Found\r\n\r\n".to_owned(),
        });
        let (port, mut requests) = serve_paths(respond, None).await;
        let action = HTTPGetAction {
            http_headers: Some(vec![HTTPHeader {
                name: "Host".to_owned(),
                value: "example.test".to_owned(),
            }]),
            ..HTTPGetAction::default()
        };
        let result = get(port, &action, None).await;
        assert_eq!((result.success, result.output.as_str()), (true, "done"));
        assert_eq!(
            drain(&mut requests),
            [
                "GET / HTTP/1.1 | Host: example.test",
                "GET /a/b?x=1 HTTP/1.1 | Host: example.test",
                "GET /a/c HTTP/1.1 | Host: example.test",
            ]
        );
        assert_eq!(
            drain(&mut other_requests),
            [format!("GET /far HTTP/1.1 | Host: 127.0.0.1:{other_port}")]
        );
    }

    #[tokio::test]
    async fn redirects_to_another_host_end_the_probe_as_a_success() {
        let respond: Respond = Arc::new(|path| match path {
            "/" => redirect("http://elsewhere.invalid/health"),
            "/odd" => "HTTP/1.1 304 Not Modified\r\nLocation: /\r\n\r\n".to_owned(),
            _ => redirect("https://other.invalid:8443/x"),
        });
        let (port, mut requests) = serve_paths(respond, None).await;
        for path in ["/", "/odd", "/scheme"] {
            let action = HTTPGetAction {
                path: Some(path.to_owned()),
                ..HTTPGetAction::default()
            };
            let result = get(port, &action, None).await;
            assert!(result.success && result.warning, "{path}");
            assert!(
                result
                    .output
                    .starts_with("Probe terminated redirects, Response body: "),
                "{path}: {}",
                result.output
            );
        }
        assert_eq!(drain(&mut requests).len(), 3, "nothing was followed");
    }

    #[tokio::test]
    async fn endless_redirects_fail() {
        let (port, mut requests) = serve_paths(Arc::new(|_| redirect("/again")), None).await;
        let result = get(port, &HTTPGetAction::default(), None).await;
        assert!(!result.success);
        assert_eq!(
            result.output,
            format!("Get \"http://127.0.0.1:{port}/again\": stopped after 10 redirects")
        );
        assert_eq!(drain(&mut requests).len(), 11);
    }

    #[test]
    fn locations_resolve_against_the_request() {
        let from = HttpTarget {
            https: true,
            host: "10.0.0.5".to_owned(),
            port: 8443,
            path: "/dir/page?q=1".to_owned(),
            host_header: Some("app.test".to_owned()),
        };
        let to = |https, host: &str, port, path: &str, host_header: Option<&str>| {
            Some(HttpTarget {
                https,
                host: host.to_owned(),
                port,
                path: path.to_owned(),
                host_header: host_header.map(str::to_owned),
            })
        };
        let cases = [
            ("/x", to(true, "10.0.0.5", 8443, "/x", Some("app.test"))),
            (
                "x?y=2#frag",
                to(true, "10.0.0.5", 8443, "/dir/x?y=2", Some("app.test")),
            ),
            ("http://10.0.0.5/", to(false, "10.0.0.5", 80, "/", None)),
            ("https://10.0.0.5", to(true, "10.0.0.5", 443, "/", None)),
            (
                "HTTP://Other.test:8080/a",
                to(false, "Other.test", 8080, "/a", None),
            ),
            ("//10.0.0.5:9/z", to(true, "10.0.0.5", 9, "/z", None)),
            (
                "http://[fd00::1]:81/v6",
                to(false, "fd00::1", 81, "/v6", None),
            ),
            ("http://[fd00::1]", to(false, "fd00::1", 80, "/", None)),
            (
                "http://user@10.0.0.5?q",
                to(false, "10.0.0.5", 80, "/?q", None),
            ),
            ("ftp://10.0.0.5/", None),
            ("http://:80/", None),
            ("http://10.0.0.5:http/", None),
        ];
        for (location, want) in cases {
            assert_eq!(from.redirected(location), want, "{location}");
        }
    }

    fn tls_acceptor() -> tokio_rustls::TlsAcceptor {
        use v8s_crypto::alg::KeyType;
        use v8s_crypto::cert::{CertificateAuthority, LeafSpec, TrustBundle, Usage, Validity};
        use v8s_crypto::key::PrivateKey;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .cast_signed();
        let validity = Validity {
            not_before: now - 60,
            not_after: now + 3600,
        };
        let (authority, _) =
            CertificateAuthority::generate(KeyType::DEFAULT, "nobody trusts this", validity)
                .unwrap();
        let key = PrivateKey::generate(KeyType::DEFAULT).unwrap();
        let spec = LeafSpec {
            common_name: "some workload",
            organization: None,
            usage: Usage::Server,
            dns_names: &[],
            ip_addresses: &[],
        };
        let certificate = authority.issue(&spec, key.public_key(), validity).unwrap();
        let certified = v8s_crypto::tls::certified_key(vec![certificate], &key).unwrap();
        let trust = TrustBundle::new([authority.certificate().clone()]).unwrap();
        let resolver = tokio_rustls::rustls::sign::SingleCertAndKey::from(certified);
        let config = v8s_crypto::tls::server_config(&trust, Arc::new(resolver)).unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    #[tokio::test]
    async fn https_hooks_fall_back_to_http_for_an_http_server() {
        let tls: Arc<dyn TlsConnector> = Arc::new(crate::pod::probe_tls::ProbeTls::new().unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (requests, mut received) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buffer = [0_u8; 1024];
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
                let answer = if request.starts_with("GET /hook ") {
                    DONE
                } else {
                    "HTTP/1.1 400 Bad Request\r\n\r\n"
                };
                let _ = requests.send(request).await;
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let action = |path: &str| HTTPGetAction {
            path: Some(path.to_owned()),
            scheme: Some("HTTPS".to_owned()),
            http_headers: Some(vec![
                HTTPHeader {
                    name: "Authorization".to_owned(),
                    value: "secret".to_owned(),
                },
                HTTPHeader {
                    name: "X-Kept".to_owned(),
                    value: "yes".to_owned(),
                },
            ]),
            ..HTTPGetAction::default()
        };

        let (result, fell_back) =
            hook_http_get(&action("/hook"), "127.0.0.1", port, Some(&tls), TIMEOUT).await;
        assert!(result.success && fell_back, "{}", result.output);
        let mut plain = String::new();
        while let Ok(request) = received.try_recv() {
            plain = request;
        }
        assert!(plain.starts_with("GET /hook "), "{plain}");
        assert!(plain.contains("X-Kept: yes") && !plain.contains("secret"));

        let (result, fell_back) =
            hook_http_get(&action("/other"), "127.0.0.1", port, Some(&tls), TIMEOUT).await;
        assert!(!result.success && !fell_back);
        assert!(
            result.output.ends_with(HTTP_RESPONSE_TO_HTTPS),
            "{}",
            result.output
        );
    }

    #[tokio::test]
    async fn https_probes_accept_any_certificate() {
        let tls: Arc<dyn TlsConnector> = Arc::new(crate::pod::probe_tls::ProbeTls::new().unwrap());
        let (plain_port, mut plain_requests) =
            serve_paths(Arc::new(|_| DONE.to_owned()), None).await;
        let respond: Respond = Arc::new(move |path| match path {
            "/healthz" => "HTTP/1.1 200 OK\r\n\r\nsecure".to_owned(),
            "/down" => redirect(&format!("http://127.0.0.1:{plain_port}/plain")),
            _ => "HTTP/1.1 503 Service Unavailable\r\n\r\n".to_owned(),
        });
        let (port, mut requests) = serve_paths(respond, Some(tls_acceptor())).await;
        let action = |path: &str| HTTPGetAction {
            path: Some(path.to_owned()),
            scheme: Some("HTTPS".to_owned()),
            ..HTTPGetAction::default()
        };

        let result = get(port, &action("/healthz"), Some(&tls)).await;
        assert_eq!((result.success, result.output.as_str()), (true, "secure"));
        let result = get(port, &action("/broken"), Some(&tls)).await;
        assert_eq!(result.output, "HTTP probe failed with statuscode: 503");
        // A redirect may change the scheme as long as it stays on the host.
        let result = get(port, &action("/down"), Some(&tls)).await;
        assert_eq!((result.success, result.output.as_str()), (true, "done"));
        assert_eq!(drain(&mut requests).len(), 3);
        assert_eq!(drain(&mut plain_requests).len(), 1);

        // A server that does not speak TLS fails the probe.
        let result = get(plain_port, &action("/healthz"), Some(&tls)).await;
        assert!(!result.success);
        assert!(
            result
                .output
                .starts_with(&format!("Get \"https://127.0.0.1:{plain_port}/healthz\": "))
        );
    }

    /// A server's connection as HTTP/2, answering every health check with `SERVING`.
    async fn serve_health<S>(stream: S)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let service =
            hyper::service::service_fn(|_: hyper::Request<hyper::body::Incoming>| async {
                // One uncompressed message of two bytes: status = SERVING.
                let body =
                    http_body_util::Full::new(Bytes::from_static(&[0, 0, 0, 0, 2, 0x08, 0x01]));
                hyper::Response::builder()
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "0")
                    .body(body)
            });
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await;
    }

    /// Serves HTTP/2 without TLS and nothing else. The answer is made of the request's path,
    /// and the header fields of each request are reported.
    async fn serve_http2() -> (u16, tokio::sync::mpsc::Receiver<http::request::Parts>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (requests, received) = tokio::sync::mpsc::channel(32);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let requests = requests.clone();
                let service = hyper::service::service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| {
                        let requests = requests.clone();
                        async move {
                            let parts = request.into_parts().0;
                            let path = parts.uri.path().to_owned();
                            let _ = requests.send(parts).await;
                            if path == "/hangs" {
                                std::future::pending::<()>().await;
                            }
                            let response = match path.as_str() {
                                "/broken" => hyper::Response::builder().status(500),
                                "/moved" => hyper::Response::builder()
                                    .status(302)
                                    .header("location", "/health"),
                                _ => hyper::Response::builder(),
                            };
                            response.body(http_body_util::Full::new(Bytes::from_static(b"h2c ok")))
                        }
                    },
                );
                tokio::spawn(
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service),
                );
            }
        });
        (port, received)
    }

    fn http2_action(path: &str) -> HTTPGetAction {
        HTTPGetAction {
            path: Some(path.to_owned()),
            protocol: Some("HTTP2".to_owned()),
            ..HTTPGetAction::default()
        }
    }

    #[tokio::test]
    async fn http2_is_spoken_without_tls_when_asked_for() {
        let (port, mut requests) = serve_http2().await;
        for (path, success, output) in [
            ("/health", true, "h2c ok"),
            ("/moved", true, "h2c ok"),
            ("/broken", false, "HTTP probe failed with statuscode: 500"),
        ] {
            let result = get(port, &http2_action(path), None).await;
            assert_eq!(
                (result.success, result.output.as_str()),
                (success, output),
                "{path}"
            );
        }
        while requests.try_recv().is_ok() {}

        let mut action = http2_action("/health?full=1");
        action.http_headers = Some(vec![
            HTTPHeader {
                name: "Host".to_owned(),
                value: "example.test".to_owned(),
            },
            HTTPHeader {
                name: "X-Probe".to_owned(),
                value: "a: b".to_owned(),
            },
        ]);
        assert!(get(port, &action, None).await.success);
        let request = requests.recv().await.unwrap();
        assert_eq!(request.version, http::Version::HTTP_2);
        assert_eq!(request.uri, "http://example.test/health?full=1");
        assert_eq!(request.headers["x-probe"], "a: b");
        assert_eq!(request.headers["user-agent"], "kube-probe/1.38");
        assert_eq!(request.headers["accept"], "*/*");

        let (result, fell_back) =
            hook_http_get(&http2_action("/health"), "127.0.0.1", port, None, TIMEOUT).await;
        assert!(result.success && !fell_back, "{}", result.output);
    }

    #[tokio::test]
    async fn http2_probes_fail_where_nothing_answers_in_http2() {
        let (port, _requests) = serve_http2().await;
        let result = http_get(
            &http2_action("/hangs"),
            "127.0.0.1",
            port,
            "x",
            None,
            Duration::from_millis(300),
        )
        .await;
        assert!(!result.success);
        assert!(
            result.output.contains("context deadline exceeded"),
            "{}",
            result.output
        );
        // Neither side takes the other's protocol for its own.
        let plain = HTTPGetAction::default();
        assert!(!get(port, &plain, None).await.success);
        let (port, _requests) = serve("HTTP/1.1 200 OK\r\n\r\n").await;
        assert!(!get(port, &http2_action("/"), None).await.success);
    }

    #[tokio::test]
    async fn grpc_probes_speak_tls_when_told_to() {
        let tls: Arc<dyn TlsConnector> = Arc::new(crate::pod::probe_tls::ProbeTls::new().unwrap());
        for (offers_http2, serves_tls) in [(true, true), (false, true), (false, false)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let acceptor = serves_tls.then(|| {
                let mut config = (**tls_acceptor().config()).clone();
                config.alpn_protocols = if offers_http2 {
                    vec![b"h2".to_vec()]
                } else {
                    Vec::new()
                };
                tokio_rustls::TlsAcceptor::from(Arc::new(config))
            });
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        match acceptor {
                            Some(acceptor) => {
                                if let Ok(stream) = acceptor.accept(stream).await {
                                    serve_health(stream).await;
                                }
                            }
                            None => serve_health(stream).await,
                        }
                    });
                }
            });
            let case = format!("http2: {offers_http2}, tls: {serves_tls}");
            let result = grpc("127.0.0.1", port, "", Some(&tls), TIMEOUT).await;
            assert_eq!(result.success, offers_http2, "{case}: {}", result.output);
            let result = grpc("127.0.0.1", port, "", None, TIMEOUT).await;
            assert_eq!(result.success, !serves_tls, "{case}: {}", result.output);
        }
    }

    #[test]
    fn ports_by_number_and_name() {
        let container = Container {
            ports: Some(vec![ContainerPort {
                name: Some("web".to_owned()),
                container_port: 8080,
                ..ContainerPort::default()
            }]),
            ..Container::default()
        };
        assert_eq!(resolve_port(&IntOrString::Int(80), &container), Ok(80));
        assert_eq!(
            resolve_port(&IntOrString::String("web".to_owned()), &container),
            Ok(8080)
        );
        assert_eq!(
            resolve_port(&IntOrString::String("9090".to_owned()), &container),
            Ok(9090)
        );
        assert!(resolve_port(&IntOrString::String("nope".to_owned()), &container).is_err());
        assert!(resolve_port(&IntOrString::Int(0), &container).is_err());
        assert!(resolve_port(&IntOrString::Int(70000), &container).is_err());
    }
}
