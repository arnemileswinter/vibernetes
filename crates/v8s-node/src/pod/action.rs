//! The actions probes and lifecycle hooks perform against a container: run a command in
//! it, send it an HTTP request, open a TCP connection, ask its gRPC health service.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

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

/// Wraps a connection to a container in TLS for `scheme: HTTPS` probes and hooks. The
/// peer's certificate is not verified: the request goes to the pod's own address.
pub trait TlsConnector: Send + Sync {
    fn connect<'a>(&'a self, stream: TcpStream, server_name: &'a str) -> TlsConnecting<'a>;
}

/// The pending result of [`TlsConnector::connect`].
pub type TlsConnecting<'a> =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn TlsStream>>> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActionResult {
    pub success: bool,
    pub output: String,
}

impl ActionResult {
    fn success(output: impl Into<String>) -> Self {
        Self {
            success: true,
            output: output.into(),
        }
    }

    pub(crate) fn failure(output: impl Into<String>) -> Self {
        Self {
            success: false,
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

fn join_host_port(host: &str, port: u16) -> String {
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

async fn http_exchange(
    stream: &mut (dyn TlsStream + '_),
    request: &[u8],
) -> io::Result<(u16, Vec<u8>)> {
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
    let status_line = response.split(|b| *b == b'\r').next().unwrap_or_default();
    let code = std::str::from_utf8(status_line)
        .ok()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other("malformed HTTP response"))?;
    let mut body = response.split_off(head_end.min(response.len()));
    while body.len() < MAX_OUTPUT_BYTES {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => body.extend_from_slice(&buffer[..read]),
        }
    }
    Ok((code, body))
}

/// Sends the GET request of `action` to `host` (the pod's address unless the action names
/// one). Success is a status from 200 to 399.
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
    let mut host_header = join_host_port(host, port);
    let mut headers = String::new();
    let (mut has_agent, mut has_accept) = (false, false);
    for header in action.http_headers.iter().flatten() {
        if header.name.eq_ignore_ascii_case("host") {
            host_header.clone_from(&header.value);
            continue;
        }
        has_agent |= header.name.eq_ignore_ascii_case("user-agent");
        has_accept |= header.name.eq_ignore_ascii_case("accept");
        // An empty value removes a default header.
        if header.value.is_empty() || header.name.contains(['\r', '\n']) {
            continue;
        }
        let value = header.value.replace(['\r', '\n'], "");
        headers.push_str(&format!("{}: {value}\r\n", header.name));
    }
    if !has_agent {
        headers.push_str(&format!("User-Agent: {user_agent}\r\n"));
    }
    if !has_accept {
        headers.push_str("Accept: */*\r\n");
    }
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {host_header}\r\n{headers}Connection: close\r\n\r\n");
    let exchange = async {
        let tcp = TcpStream::connect((host, port)).await?;
        if https {
            let connector = tls.ok_or_else(|| {
                io::Error::other("this agent has no TLS connector for HTTPS requests")
            })?;
            let mut stream = connector.connect(tcp, host).await?;
            http_exchange(&mut *stream, request.as_bytes()).await
        } else {
            let mut stream = tcp;
            http_exchange(&mut stream, request.as_bytes()).await
        }
    };
    let scheme = if https { "https" } else { "http" };
    let url = format!("{scheme}://{}{path}", join_host_port(host, port));
    match tokio::time::timeout(timeout, exchange).await {
        Ok(Ok((code, body))) if (200..400).contains(&code) => ActionResult::success(truncate(body)),
        Ok(Ok((code, _))) => {
            ActionResult::failure(format!("HTTP probe failed with statuscode: {code}"))
        }
        Ok(Err(error)) => ActionResult::failure(format!("Get {url:?}: {error}")),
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

/// Asks the gRPC health service at `host:port` about `service`; success is `SERVING`.
pub(crate) async fn grpc(host: &str, port: u16, service: &str, timeout: Duration) -> ActionResult {
    let check = async {
        let endpoint = tonic::transport::Endpoint::from_shared(format!(
            "http://{}",
            join_host_port(host, port)
        ))
        .map_err(|e| e.to_string())?
        .user_agent("kube-probe/1.38")
        .map_err(|e| e.to_string())?;
        let channel = endpoint.connect().await.map_err(|e| e.to_string())?;
        let mut client = tonic::client::Grpc::new(channel);
        client.ready().await.map_err(|e| e.to_string())?;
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
            ("HTTP/1.1 302 Found\r\n\r\n", true, ""),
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
        assert!(!grpc("127.0.0.1", port, "", TIMEOUT).await.success);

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
