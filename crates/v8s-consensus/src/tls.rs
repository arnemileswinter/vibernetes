//! The channel servers use in production: TLS 1.3 with a certificate on
//! both ends, under the tree's TLS policy.
//!
//! A peer is let in when its certificate chains to the trust bundle given
//! here, carries the organization [`ORGANIZATION`] and names a node id as
//! [`common_name`] does. The bundle should hold an authority that signs
//! nothing but control-plane servers; where it is shared with node agents,
//! the organization alone keeps them out, so that authority must never
//! issue it to an agent. Each server holds two certificates of that shape,
//! one to listen with and one to dial with.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use rustls::sign::SingleCertAndKey;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use v8s_crypto::cert::{TrustBundle, inspect};
use v8s_crypto::key::PrivateKey;
use v8s_crypto::tls::{TlsError, certified_key, client_config, server_config};

use crate::entry::NodeId;
use crate::net::{Channel, Peer};

/// The organization in the certificate of a control-plane server.
pub const ORGANIZATION: &str = "vibernetes:control-plane";

const HANDSHAKE: Duration = Duration::from_secs(5);
const HANDSHAKES: usize = 64;

/// The common name in the certificate of the server with this node id.
pub fn common_name(node: NodeId) -> String {
    format!("server-{node:016x}")
}

fn refused(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

/// Who a verified chain belongs to, if it belongs to a control-plane server.
fn peer(chain: Option<&[CertificateDer<'_>]>) -> io::Result<Peer> {
    let leaf = chain
        .and_then(<[_]>::first)
        .ok_or_else(|| refused("no certificate"))?;
    let info = inspect(leaf).map_err(|_| refused("unreadable certificate"))?;
    if !info.organizations.iter().any(|o| o == ORGANIZATION) {
        return Err(refused("not a control-plane server's certificate"));
    }
    let node = info
        .common_name
        .as_deref()
        .and_then(|name| name.strip_prefix("server-"))
        .filter(|id| id.len() == 16)
        .and_then(|id| NodeId::from_str_radix(id, 16).ok())
        .ok_or_else(|| refused("certificate names no node id"))?;
    Ok(Peer { node })
}

pub struct Tls {
    connector: TlsConnector,
    accepted: Mutex<mpsc::Receiver<(TlsStream<TcpStream>, Peer)>>,
    accepting: JoinHandle<()>,
}

impl Tls {
    /// Listens on `listener`. `serving` and `dialling` are this server's two
    /// certificate chains, leaf first, with their keys; `trust` holds the
    /// authorities whose control-plane certificates are accepted.
    pub fn new(
        listener: TcpListener,
        serving: (Vec<CertificateDer<'static>>, &PrivateKey),
        dialling: (Vec<CertificateDer<'static>>, &PrivateKey),
        trust: &TrustBundle,
    ) -> Result<Self, TlsError> {
        let resolver = SingleCertAndKey::from(certified_key(serving.0, serving.1)?);
        let acceptor = TlsAcceptor::from(Arc::new(server_config(trust, Arc::new(resolver))?));
        let connector = TlsConnector::from(Arc::new(client_config(trust, Some(dialling))?));
        let (ready, accepted) = mpsc::channel(HANDSHAKES);
        let slots = Arc::new(Semaphore::new(HANDSHAKES));
        // Handshakes run beside the accept loop: a connection that stalls in
        // one holds a slot until the deadline and nothing else.
        let accepting = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let (acceptor, ready) = (acceptor.clone(), ready.clone());
                tokio::spawn(async move {
                    let handshake = async {
                        tcp.set_nodelay(true)?;
                        let stream = acceptor.accept(tcp).await?;
                        // The policy asks for a certificate without insisting; here it is required.
                        let peer = peer(stream.get_ref().1.peer_certificates())?;
                        Ok::<_, io::Error>((TlsStream::from(stream), peer))
                    };
                    match tokio::time::timeout(HANDSHAKE, handshake).await {
                        Ok(Ok(accepted)) => {
                            let _ = ready.send(accepted).await;
                        }
                        Ok(Err(error)) => tracing::debug!(%error, "connection refused"),
                        Err(_) => tracing::debug!("handshake took too long"),
                    }
                    drop(slot);
                });
            }
        });
        Ok(Self {
            connector,
            accepted: Mutex::new(accepted),
            accepting,
        })
    }
}

impl Drop for Tls {
    fn drop(&mut self) {
        self.accepting.abort();
    }
}

impl Channel for Tls {
    type Stream = TlsStream<TcpStream>;

    async fn dial(&self, address: &str) -> io::Result<(Self::Stream, Peer)> {
        let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let name = ServerName::try_from(host.to_owned()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "address is no server name")
        })?;
        let tcp = TcpStream::connect(address).await?;
        tcp.set_nodelay(true)?;
        let stream = self.connector.connect(name, tcp).await?;
        let peer = peer(stream.get_ref().1.peer_certificates())?;
        Ok((TlsStream::from(stream), peer))
    }

    async fn accept(&self) -> io::Result<(Self::Stream, Peer)> {
        match self.accepted.lock().await.recv().await {
            Some(accepted) => Ok(accepted),
            None => std::future::pending().await,
        }
    }
}
