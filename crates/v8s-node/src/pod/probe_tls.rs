//! TLS for `scheme: HTTPS` probes and lifecycle hooks and `mode: TLS` gRPC probes. The server is not verified: the
//! request asks a container of this node how it is.

use std::io;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{Error, InvalidMessage};

use super::action::{HTTP_RESPONSE_TO_HTTPS, TlsConnecting, TlsConnector, TlsStream};

const HTTP2: &[u8] = b"h2";

pub(crate) struct ProbeTls(tokio_rustls::TlsConnector);

impl ProbeTls {
    pub(crate) fn new() -> io::Result<Self> {
        let config = v8s_crypto::tls::probe_client_config().map_err(io::Error::other)?;
        Ok(Self(tokio_rustls::TlsConnector::from(Arc::new(config))))
    }

    /// Connects, offering HTTP/2 or no protocol by name.
    fn handshake<'a>(
        &'a self,
        stream: TcpStream,
        server_name: &'a str,
        http2: bool,
    ) -> TlsConnecting<'a> {
        Box::pin(async move {
            // A host that is no valid server name is still probed, by its address.
            let name = match ServerName::try_from(server_name.to_owned()) {
                Ok(name) => name,
                Err(_) => ServerName::IpAddress(stream.peer_addr()?.ip().into()),
            };
            let connected = if http2 {
                let http2 = self.0.with_alpn(vec![HTTP2.to_vec()]);
                http2.connect(name, stream).await
            } else {
                self.0.connect(name, stream).await
            };
            let stream = connected.map_err(|error| {
                // What comes back is no TLS record at all: the answer of an HTTP server.
                let plain = error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<Error>())
                    .is_some_and(|inner| {
                        matches!(
                            inner,
                            Error::InvalidMessage(InvalidMessage::InvalidContentType)
                        )
                    });
                if plain {
                    io::Error::other(HTTP_RESPONSE_TO_HTTPS)
                } else {
                    error
                }
            })?;
            if http2 && stream.get_ref().1.alpn_protocol() != Some(HTTP2) {
                return Err(io::Error::other(
                    "credentials: cannot check peer: missing selected ALPN property",
                ));
            }
            Ok(Box::new(stream) as Box<dyn TlsStream>)
        })
    }
}

impl TlsConnector for ProbeTls {
    fn connect<'a>(&'a self, stream: TcpStream, server_name: &'a str) -> TlsConnecting<'a> {
        self.handshake(stream, server_name, false)
    }

    fn connect_http2<'a>(&'a self, stream: TcpStream, server_name: &'a str) -> TlsConnecting<'a> {
        self.handshake(stream, server_name, true)
    }
}
