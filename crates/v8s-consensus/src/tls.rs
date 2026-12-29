//! The channel servers use in production: TLS 1.3 with a certificate on
//! both ends, under the tree's TLS policy.
//!
//! A peer is let in when its certificate chains to the trust bundle given
//! here, carries the organization [`ORGANIZATION`] and names a node id as
//! [`common_name`] does; it is handed on with the pin of the key the
//! certificate is for, and [`Net`](crate::net::Net) holds that against the
//! key the configuration pins for the id. The bundle should hold an authority that signs
//! nothing but control-plane servers; where it is shared with node agents,
//! the organization alone keeps them out, so that authority must never
//! issue it to an agent. Each server holds two certificates of that shape,
//! one to listen with and one to dial with.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use v8s_crypto::cert::{TrustBundle, inspect, key_pin};
use v8s_crypto::key::PrivateKey;
use v8s_crypto::mac::tag;
use v8s_crypto::tls::{
    ClientCertificate, ServerCertificate, TlsError, client_config,
    insecure_client_config_without_server_verification, renewable_client_config, server_config,
};

use crate::entry::{KeyPin, NodeId};
use crate::net::{Channel, Peer};

/// The organization in the certificate of a control-plane server.
pub const ORGANIZATION: &str = "vibernetes:control-plane";

const ENROLLMENT: Duration = Duration::from_secs(30);
/// How long the answer to a server that asks to be let in may take here.
const ENROLL_ANSWER: Duration = Duration::from_secs(10);
const ENROLL_REQUEST: usize = 4096;
const ENROLL_REPLY: usize = 4 << 20;

/// Answers a server that has no certificate yet and asks to be let in:
/// given what it sent, returns what it is to receive, or nothing to refuse
/// it. Telling a rightful request from any other is the answerer's part;
/// the request reaches it over TLS from a client that proved nothing.
pub type Enroller =
    Arc<dyn Fn(Question) -> Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>> + Send + Sync>;

/// Begins a question asked with [`enroll_sharing`]; the proof follows, then what is asked.
const SHARING: &[u8] = b"vibernetes shared secret 1\n";
/// What each end proves the secret for, so that neither can be sent its own proof back.
const ASKS: &[u8] = b"asks";
const ANSWERS: &[u8] = b"answers";
/// A value both ends of one connection know and no other connection has, whoever is in
/// between (RFC 8446 section 7.5).
type Binding = [u8; 48];
const EXPORTER: &[u8] = b"EXPORTER-vibernetes-enrollment";

/// What a server without a certificate sent.
pub struct Question {
    body: Vec<u8>,
    binding: Binding,
}

impl Question {
    /// What was sent, as [`enroll`] was given it.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Whether it was asked with [`enroll_sharing`].
    pub fn is_sharing(&self) -> bool {
        self.body.starts_with(SHARING)
    }

    /// What was asked with [`enroll_sharing`] by a server that holds `secret`.
    pub fn asked_with(&self, secret: &[u8]) -> Option<&[u8]> {
        let (proof, asked) = self.body.strip_prefix(SHARING)?.split_at_checked(48)?;
        v8s_crypto::ct::eq(proof, &tag(secret, &[ASKS, &self.binding, asked])).then_some(asked)
    }

    /// `answer` with the proof that this server holds `secret` too, for a question
    /// [`Question::asked_with`] it.
    pub fn answer_with(&self, secret: &[u8], answer: &[u8]) -> Vec<u8> {
        let mut proven = tag(secret, &[ANSWERS, &self.binding, answer]).to_vec();
        proven.extend_from_slice(answer);
        proven
    }
}

async fn frame<S: AsyncRead + Unpin>(stream: &mut S, max: usize) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    stream.read_exact(&mut len).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await.map_err(cut_off)?;
    Ok(body)
}

/// A connection that ended where its end is no answer.
fn cut_off(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "the connection was closed before the exchange was over",
        ),
        _ => error,
    }
}

async fn send<S: AsyncWrite + Unpin>(stream: &mut S, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    stream.write_all(&len.to_le_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

/// Asks the server at `address`, which must present a certificate of
/// `trust` for one of the keys pinned in `members`, to let this one in.
/// Presents no certificate: `request` is all the server learns, and it is
/// sent only once the server proved to be one of those members. What it
/// answers is returned; a server that does not let this one in says nothing
/// and closes, which is `UnexpectedEof` and no other failure is.
pub async fn enroll(
    address: &str,
    trust: &TrustBundle,
    members: &[KeyPin],
    request: &[u8],
) -> io::Result<Vec<u8>> {
    let config = client_config(trust, None).map_err(io::Error::other)?;
    let connector = TlsConnector::from(Arc::new(config));
    let asking = async {
        let tcp = TcpStream::connect(address).await?;
        let mut stream = connector.connect(server_name(address)?, tcp).await?;
        let server = peer(stream.get_ref().1.peer_certificates())?;
        if !members.contains(&server.key) {
            return Err(refused(
                "the server that answered is not one the join token names",
            ));
        }
        send(&mut stream, request).await?;
        Ok::<_, io::Error>(stream)
    };
    let exchange = async {
        let mut stream = asking.await.map_err(cut_off)?;
        frame(&mut stream, ENROLL_REPLY).await
    };
    tokio::time::timeout(ENROLLMENT, exchange)
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}

/// Asks the server at `address` to let this one in, where both hold `secret` and know
/// nothing else of each other. Each proves it over this one connection, and neither
/// shows it: somebody else at that address, or between the two, learns nothing to use,
/// and an answer of theirs is refused. The secret is random and of full length. Being
/// turned away is told as by [`enroll`].
pub async fn enroll_sharing(address: &str, secret: &[u8], request: &[u8]) -> io::Result<Vec<u8>> {
    let config =
        insecure_client_config_without_server_verification(None).map_err(io::Error::other)?;
    let connector = TlsConnector::from(Arc::new(config));
    let asking = async {
        let tcp = TcpStream::connect(address).await?;
        let mut stream = connector.connect(server_name(address)?, tcp).await?;
        let binding: Binding = stream
            .get_ref()
            .1
            .export_keying_material([0; 48], EXPORTER, None)
            .map_err(io::Error::other)?;
        let mut question = SHARING.to_vec();
        question.extend_from_slice(&tag(secret, &[ASKS, &binding, request]));
        question.extend_from_slice(request);
        send(&mut stream, &question).await?;
        Ok::<_, io::Error>((stream, binding))
    };
    let exchange = async {
        let (mut stream, binding) = asking.await.map_err(cut_off)?;
        let mut reply = frame(&mut stream, ENROLL_REPLY).await?;
        if reply.len() < 48 {
            return Err(refused("malformed answer"));
        }
        let answer = reply.split_off(48);
        if !v8s_crypto::ct::eq(&reply, &tag(secret, &[ANSWERS, &binding, &answer])) {
            return Err(refused(
                "the server that answered does not hold the join token's secret",
            ));
        }
        Ok(answer)
    };
    tokio::time::timeout(ENROLLMENT, exchange)
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
}

fn server_name(address: &str) -> io::Result<ServerName<'static>> {
    let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    ServerName::try_from(host.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "address is no server name"))
}
/// Handshakes at once from the addresses of members. Nobody else can use
/// them up, so the servers of the control plane always reach each other.
const MEMBER_HANDSHAKES: usize = 32;
/// Handshakes at once from all other addresses, and from any one of them.
const STRANGER_HANDSHAKES: usize = 32;
const HANDSHAKES_PER_STRANGER: usize = 4;
/// How long a connection may take to prove who it is. Short: until then it
/// holds a place that anybody who reaches the port can take.
const ACCEPT: Duration = Duration::from_secs(3);
/// How long bytes sent to a peer may stay unacknowledged before the connection is given
/// up. Left to itself, a connection that lost packets waits out retransmission timers
/// that have grown to minutes, long after the path carries packets again. Shorter than a
/// read waits for the leader, so that the connection made next still answers it.
const UNACKNOWLEDGED: Duration = Duration::from_secs(5);

fn tune(tcp: &TcpStream) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    let unacknowledged = u32::try_from(UNACKNOWLEDGED.as_millis()).unwrap_or(u32::MAX);
    rustix::net::sockopt::set_tcp_user_timeout(tcp, unacknowledged)?;
    Ok(())
}

type Sources = Arc<std::sync::Mutex<BTreeMap<IpAddr, usize>>>;

/// One handshake in progress from an address that is no member's.
struct Turn {
    sources: Sources,
    from: IpAddr,
}

impl Turn {
    fn take(sources: &Sources, from: IpAddr) -> Option<Self> {
        // Whoever has one IPv6 address has all of its /64.
        let from = match from.to_canonical() {
            IpAddr::V6(own) => Ipv6Addr::from_bits(own.to_bits() >> 64 << 64).into(),
            own => own,
        };
        let mut busy = sources.lock().unwrap_or_else(PoisonError::into_inner);
        let count = busy.entry(from).or_insert(0);
        if *count >= HANDSHAKES_PER_STRANGER {
            return None;
        }
        *count += 1;
        Some(Self {
            sources: sources.clone(),
            from,
        })
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut busy = self.sources.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = busy.get_mut(&self.from) {
            *count -= 1;
            if *count == 0 {
                busy.remove(&self.from);
            }
        }
    }
}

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
    let key = key_pin(leaf).map_err(|_| refused("unreadable certificate"))?;
    Ok(Peer {
        node,
        key: KeyPin(key),
    })
}

pub struct Tls {
    connector: TlsConnector,
    accepted: Mutex<mpsc::Receiver<(TlsStream<TcpStream>, Peer)>>,
    accepting: JoinHandle<()>,
    certificates: Certificates,
    known: Arc<std::sync::Mutex<BTreeSet<IpAddr>>>,
}

impl Tls {
    /// Listens on `listener`. `serving` and `dialling` are this server's two
    /// certificate chains, leaf first, with their keys; `trust` holds the
    /// authorities whose control-plane certificates are accepted. With an
    /// `enroller`, a client without a certificate gets one question answered.
    pub fn new(
        listener: TcpListener,
        serving: (Vec<CertificateDer<'static>>, &PrivateKey),
        dialling: (Vec<CertificateDer<'static>>, &PrivateKey),
        trust: &TrustBundle,
        enroller: Option<Enroller>,
    ) -> Result<Self, TlsError> {
        let serving = ServerCertificate::new(serving.0, serving.1)?;
        let dialling = ClientCertificate::new(dialling.0, dialling.1)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_config(trust, serving.clone())?));
        let connector =
            TlsConnector::from(Arc::new(renewable_client_config(trust, dialling.clone())?));
        let certificates = Certificates { serving, dialling };
        let (ready, accepted) = mpsc::channel(MEMBER_HANDSHAKES + STRANGER_HANDSHAKES);
        let members = Arc::new(Semaphore::new(MEMBER_HANDSHAKES));
        let strangers = Arc::new(Semaphore::new(STRANGER_HANDSHAKES));
        let sources = Sources::default();
        let known = Arc::new(std::sync::Mutex::new(BTreeSet::new()));
        let addresses = known.clone();
        // Handshakes run beside the accept loop: a connection that stalls in
        // one holds a slot until the deadline and nothing else.
        let accepting = tokio::spawn(async move {
            loop {
                let Ok((tcp, from)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let member = addresses
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains(&from.ip());
                let reserved = if member {
                    members.clone().try_acquire_owned().ok()
                } else {
                    None
                };
                // Anything else, a member beyond the reserve included, shares what
                // is open to all, and no single address gets much of it.
                let slot = match reserved {
                    Some(slot) => (slot, None),
                    None => {
                        let Some(turn) = Turn::take(&sources, from.ip()) else {
                            continue;
                        };
                        let Ok(slot) = strangers.clone().try_acquire_owned() else {
                            continue;
                        };
                        (slot, Some(turn))
                    }
                };
                let (acceptor, ready) = (acceptor.clone(), ready.clone());
                let enroller = enroller.clone();
                tokio::spawn(async move {
                    let handshake = async {
                        // The policy asks for a certificate without insisting; here it is
                        // required for everything but the one question of a new server.
                        let proving = async {
                            tune(&tcp)?;
                            let mut stream = acceptor.accept(tcp).await?;
                            let asks = stream.get_ref().1.peer_certificates().is_none();
                            let request = match (asks, &enroller) {
                                (true, Some(_)) => Some(Question {
                                    binding: stream
                                        .get_ref()
                                        .1
                                        .export_keying_material([0; 48], EXPORTER, None)
                                        .map_err(io::Error::other)?,
                                    body: frame(&mut stream, ENROLL_REQUEST).await?,
                                }),
                                _ => None,
                            };
                            Ok::<_, io::Error>((stream, request))
                        };
                        let (mut stream, request) = tokio::time::timeout(ACCEPT, proving)
                            .await
                            .map_err(|_| io::ErrorKind::TimedOut)??;
                        if let (Some(request), Some(enroller)) = (request, enroller) {
                            // What takes time from here on is this server's
                            // own work, on a request it could read in time.
                            let answer = enroller(request).await;
                            let answer = answer.ok_or_else(|| refused("not let in"))?;
                            send(&mut stream, &answer).await?;
                            stream.shutdown().await?;
                            return Ok(None);
                        }
                        let peer = peer(stream.get_ref().1.peer_certificates())?;
                        Ok::<_, io::Error>(Some((TlsStream::from(stream), peer)))
                    };
                    match tokio::time::timeout(ACCEPT + ENROLL_ANSWER, handshake).await {
                        Ok(Ok(Some(accepted))) => {
                            let _ = ready.send(accepted).await;
                        }
                        Ok(Ok(None)) => tracing::info!(%from, "let a new server in"),
                        Ok(Err(error)) => tracing::info!(%from, %error, "connection refused"),
                        Err(_) => tracing::debug!(%from, "handshake took too long"),
                    }
                    drop(slot);
                });
            }
        });
        Ok(Self {
            connector,
            accepted: Mutex::new(accepted),
            accepting,
            certificates,
            known,
        })
    }

    /// The handle that replaces this server's certificates while the channel is in use.
    pub fn certificates(&self) -> Certificates {
        self.certificates.clone()
    }
}

/// The two certificates of a channel, replaceable for all handshakes from then on.
#[derive(Clone)]
pub struct Certificates {
    serving: Arc<ServerCertificate>,
    dialling: Arc<ClientCertificate>,
}

impl Certificates {
    /// # Errors
    /// When a key cannot sign; that certificate stays as it was.
    pub fn renew(
        &self,
        serving: (Vec<CertificateDer<'static>>, &PrivateKey),
        dialling: (Vec<CertificateDer<'static>>, &PrivateKey),
    ) -> Result<(), TlsError> {
        self.serving.replace(serving.0, serving.1)?;
        self.dialling.replace(dialling.0, dialling.1)
    }
}

impl Tls {
    /// Stops listening and gives the port back. Connections that are open
    /// stay as they are.
    pub fn close(&self) {
        self.accepting.abort();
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
        let name = server_name(address)?;
        let tcp = TcpStream::connect(address).await?;
        tune(&tcp)?;
        let stream = self.connector.connect(name, tcp).await?;
        let peer = peer(stream.get_ref().1.peer_certificates())?;
        Ok((TlsStream::from(stream), peer))
    }

    async fn accept(&self) -> io::Result<(Self::Stream, Peer)> {
        match self.accepted.lock().await.recv().await {
            Some(accepted) => Ok(accepted),
            // The task that accepts is gone, and its listener with it.
            None => Err(io::Error::other(crate::net::Closed)),
        }
    }

    fn members(&self, addresses: &[String]) {
        let known = addresses
            .iter()
            .filter_map(|address| address.parse::<SocketAddr>().ok())
            .map(|address| address.ip())
            .collect();
        *self.known.lock().unwrap_or_else(PoisonError::into_inner) = known;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_addresses_of_one_network_share_their_turns() {
        let sources = Sources::default();
        let take = |from: &str| Turn::take(&sources, from.parse().unwrap());
        let mut held: Vec<_> = (0..HANDSHAKES_PER_STRANGER)
            .map(|n| take(&format!("2001:db8:0:1::{n}")).unwrap())
            .collect();
        assert!(take("2001:db8:0:1:ffff::1").is_none());
        assert!(take("2001:db8:0:2::1").is_some());
        held.pop();
        assert!(take("2001:db8:0:1:ffff::1").is_some());
        held.extend((0..HANDSHAKES_PER_STRANGER).map(|_| take("::ffff:192.0.2.1").unwrap()));
        assert!(take("192.0.2.1").is_none());
        assert!(take("192.0.2.2").is_some());
    }
}
