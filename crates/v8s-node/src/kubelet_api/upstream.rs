//! Requests to the runtime's streaming server: one HTTP/1.1 request per connection that
//! asks for an upgrade, to the one-shot URL a CRI call returned.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, HOST, UPGRADE};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::RuntimeRoute;

pub(crate) const SPDY_31: &str = "SPDY/3.1";
pub(crate) const STREAM_PROTOCOL: &str = "x-stream-protocol-version";

/// Time for connecting and for the answer to the upgrade request.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
/// Body of an answer that refuses the upgrade, as passed on to the caller.
const MAX_REFUSAL: usize = 64 * 1024;

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("streaming URL {0:?} of the runtime is not an http URL")]
    Url(String),
    #[error("connecting to the runtime's streaming server: {0}")]
    Connect(std::io::Error),
    #[error("connections to the runtime's streaming server are not safe from host ports: {0}")]
    Route(String),
    #[error("runtime's streaming server: {0}")]
    Http(#[from] hyper::Error),
    #[error("runtime's streaming server did not answer in time")]
    Timeout,
    #[error("runtime's streaming server refused the upgrade: {0}")]
    Refused(String),
}

pub(crate) type Stream = TokioIo<Upgraded>;

pub(crate) enum Answer {
    /// The connection switched protocols; these are the headers of the 101 response.
    Upgraded(HeaderMap, Stream),
    Refused(StatusCode, HeaderMap, Bytes),
}

/// Sends `method` with `headers` to `url` and takes the connection over when the server
/// switches protocols.
pub(crate) async fn request(
    route: &dyn RuntimeRoute,
    url: &str,
    method: Method,
    headers: HeaderMap,
) -> Result<Answer, Error> {
    timeout(DIAL_TIMEOUT, dial(route, url, method, headers))
        .await
        .unwrap_or(Err(Error::Timeout))
}

/// Where the runtime listens when its configuration says `host`: a name stands for one of
/// its addresses, an IPv4 one where there is one, and the wildcard includes loopback.
async fn listener(host: &str, port: u16) -> std::io::Result<SocketAddr> {
    let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    let mut address = *found
        .iter()
        .find(|address| address.is_ipv4())
        .or_else(|| found.first())
        .ok_or(std::io::ErrorKind::AddrNotAvailable)?;
    if address.ip().is_unspecified() {
        address.set_ip(match address.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    Ok(address)
}

async fn dial(
    route: &dyn RuntimeRoute,
    url: &str,
    method: Method,
    mut headers: HeaderMap,
) -> Result<Answer, Error> {
    let uri: Uri = url.parse().map_err(|_| Error::Url(url.to_owned()))?;
    let (Some("http"), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return Err(Error::Url(url.to_owned()));
    };
    let host = authority.host().trim_matches(['[', ']']);
    let address = listener(host, authority.port_u16().unwrap_or(80))
        .await
        .map_err(Error::Connect)?;
    route.keep(address).await.map_err(Error::Route)?;
    let tcp = TcpStream::connect(address).await.map_err(Error::Connect)?;
    let _ = tcp.set_nodelay(true);
    let (mut sender, connection) = http1::handshake(TokioIo::new(tcp)).await?;
    crate::supervision::spawn_watched(
        "kubelet API stream",
        "connection to the runtime",
        async move {
            let _ = connection.with_upgrades().await;
        },
    );

    let host = HeaderValue::from_str(authority.as_str()).map_err(|_| Error::Url(url.to_owned()))?;
    headers.insert(HOST, host);
    let target = uri.path_and_query().map_or("/", |target| target.as_str());
    let mut request = Request::new(Empty::<Bytes>::new());
    *request.method_mut() = method;
    *request.uri_mut() = target.parse().map_err(|_| Error::Url(url.to_owned()))?;
    *request.headers_mut() = headers;

    let response = sender.send_request(request).await?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let headers = response.headers().clone();
        let upgraded = hyper::upgrade::on(response).await?;
        return Ok(Answer::Upgraded(headers, TokioIo::new(upgraded)));
    }
    let (head, body) = response.into_parts();
    let body = Limited::new(body, MAX_REFUSAL)
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    Ok(Answer::Refused(head.status, head.headers, body))
}

/// The headers that ask for an upgrade to SPDY, offering `protocols` on top of it.
pub(crate) fn spdy_headers(protocols: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(UPGRADE, HeaderValue::from_static(SPDY_31));
    for protocol in protocols {
        if let Ok(value) = HeaderValue::from_str(protocol) {
            headers.append(STREAM_PROTOCOL, value);
        }
    }
    headers
}

/// Opens a SPDY connection that speaks `protocol`.
pub(crate) async fn spdy(
    route: &dyn RuntimeRoute,
    url: &str,
    protocol: &str,
) -> Result<Stream, Error> {
    match request(route, url, Method::POST, spdy_headers(&[protocol])).await? {
        Answer::Upgraded(headers, stream) => {
            let chosen = headers.get(STREAM_PROTOCOL).map(HeaderValue::as_bytes);
            if chosen != Some(protocol.as_bytes()) {
                return Err(Error::Refused(format!("{protocol} is not supported")));
            }
            Ok(stream)
        }
        Answer::Refused(status, _, body) => Err(Error::Refused(format!(
            "{status}: {}",
            String::from_utf8_lossy(&body).trim()
        ))),
    }
}
