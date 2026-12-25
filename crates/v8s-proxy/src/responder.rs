//! What the plaintext health endpoints of a node share: HTTP/1.1, one answer per
//! connection, made from the path and the query alone.
//!
//! Anyone who reaches a port may ask and nobody is known, so one rule keeps silent clients
//! from shutting out the others. Every connection is accepted. Where there is no room for
//! one more, a connection whose request head is not whole yet makes room: the oldest of
//! the source that has the most of them. A whole request is always answered, also one that
//! arrived unread. So a flood of silent connections displaces itself: a check that sends
//! its head at once is answered, and one whose head comes a round trip later keeps its
//! place for as long as another source has more connections, or else until as many new
//! ones have come as the source has.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rustix::net::RecvFlags;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::timeout;

/// Connections of all listeners together: with [`REQUEST_HEAD_MAX`] this bounds the
/// memory, however many Services have health checks.
const MAX_CONNECTIONS: usize = 1024;
const REQUEST_HEAD_MAX: usize = 4096;
/// Time for the whole request head, and as much again for the answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);

static CONNECTIONS: LazyLock<Arc<Connections>> =
    LazyLock::new(|| Connections::new(MAX_CONNECTIONS, REQUEST_TIMEOUT));

/// The open connections of the listeners that share them.
struct Connections {
    room: Arc<Semaphore>,
    /// Held to take room, so that what one listener has freed goes to no other.
    turn: tokio::sync::Mutex<()>,
    waiting: Mutex<Waiting>,
    head_time: Duration,
}

/// The connections whose head is not whole yet, by source and in the order they came.
#[derive(Default)]
struct Waiting {
    last: u64,
    sources: HashMap<IpAddr, BTreeMap<u64, oneshot::Sender<()>>>,
}

/// The place of a connection among those that wait for their head.
struct Place {
    connections: Arc<Connections>,
    source: IpAddr,
    number: u64,
}

struct Admitted {
    place: Place,
    /// Says that the connection has to make room.
    displaced: oneshot::Receiver<()>,
    room: OwnedSemaphorePermit,
}

impl Connections {
    fn new(most: usize, head_time: Duration) -> Arc<Self> {
        Arc::new(Self {
            room: Arc::new(Semaphore::new(most)),
            turn: tokio::sync::Mutex::default(),
            waiting: Mutex::default(),
            head_time,
        })
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes in a connection from `address`. This waits for no client: a connection that
    /// is displaced ends at once, and so does one that is being answered, as an answer
    /// fits into the send buffer.
    async fn admit(self: &Arc<Self>, address: IpAddr) -> Option<Admitted> {
        let _turn = self.turn.lock().await;
        if self.room.available_permits() == 0 {
            self.waiting().displace();
        }
        let room = Arc::clone(&self.room).acquire_owned().await.ok()?;
        let (tell, displaced) = oneshot::channel();
        let source = source(address);
        let mut waiting = self.waiting();
        waiting.last += 1;
        let number = waiting.last;
        waiting
            .sources
            .entry(source)
            .or_default()
            .insert(number, tell);
        Some(Admitted {
            place: Place {
                connections: Arc::clone(self),
                source,
                number,
            },
            displaced,
            room,
        })
    }
}

impl Waiting {
    /// Has the oldest connection of the source with the most make room; of several such
    /// sources the one that has the oldest.
    fn displace(&mut self) {
        let oldest = self
            .sources
            .iter()
            .filter_map(|(source, waiting)| {
                let (number, _) = waiting.first_key_value()?;
                Some((waiting.len(), Reverse(*number), *source))
            })
            .max();
        if let Some((_, Reverse(number), source)) = oldest
            && let Some(connection) = self.remove(source, number)
        {
            let _ = connection.send(());
        }
    }

    fn remove(&mut self, source: IpAddr, number: u64) -> Option<oneshot::Sender<()>> {
        let waiting = self.sources.get_mut(&source)?;
        let removed = waiting.remove(&number);
        if waiting.is_empty() {
            self.sources.remove(&source);
        }
        removed
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.connections.waiting().remove(self.source, self.number);
    }
}

/// Whom a connection from `address` counts for: an IPv4 address or an IPv6 network of 64
/// bits, as one machine has all addresses of such a network.
fn source(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() >> 64 << 64)),
        v4 @ IpAddr::V4(_) => v4,
    }
}

pub struct Response {
    status: &'static str,
    content_type: &'static str,
    extra_header: Option<(&'static str, String)>,
    body: String,
}

impl Response {
    /// 200 or, for what is not healthy, 503.
    pub const fn health(healthy: bool, json: String) -> Self {
        Self {
            status: if healthy {
                "200 OK"
            } else {
                "503 Service Unavailable"
            },
            content_type: "application/json",
            extra_header: None,
            body: json,
        }
    }

    /// 200 with a text.
    pub fn text(body: &str) -> Self {
        Self::plain("200 OK", body)
    }

    pub fn not_found() -> Self {
        Self::plain("404 Not Found", "404 page not found\n")
    }

    fn plain(status: &'static str, body: &str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            extra_header: None,
            body: body.to_owned(),
        }
    }

    pub fn with_header(self, name: &'static str, value: String) -> Self {
        Self {
            extra_header: Some((name, value)),
            ..self
        }
    }

    pub fn render(&self, with_body: bool) -> String {
        let extra = self
            .extra_header
            .as_ref()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .unwrap_or_default();
        format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nX-Content-Type-Options: nosniff\r\n{extra}\
             Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.status,
            self.content_type,
            self.body.len(),
            if with_body { self.body.as_str() } else { "" }
        )
    }
}

/// The method, the path and the query of a request, each empty when it has none.
fn target(head: &[u8]) -> (&str, &str, &str) {
    let line = head.split(|byte| *byte == b'\r').next().unwrap_or_default();
    let mut words = std::str::from_utf8(line).unwrap_or_default().split(' ');
    let method = words.next().unwrap_or_default();
    let target = words.next().unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    (method, path, query)
}

struct Head {
    bytes: [u8; REQUEST_HEAD_MAX],
    filled: usize,
}

impl Head {
    const fn new() -> Self {
        Self {
            bytes: [0; REQUEST_HEAD_MAX],
            filled: 0,
        }
    }

    fn received(&self) -> &[u8] {
        &self.bytes[..self.filled]
    }

    /// Whether there is nothing more to wait for: the head is there, or too long.
    fn is_whole(&self) -> bool {
        self.filled == self.bytes.len() || self.received().windows(4).any(|w| w == b"\r\n\r\n")
    }

    /// Reads until the head is whole or the client ends.
    async fn read(&mut self, stream: &mut TcpStream) {
        while !self.is_whole() {
            match stream.read(&mut self.bytes[self.filled..]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => self.filled += n,
            }
        }
    }

    /// Reads what the kernel has already, of which the runtime may not know yet, and says
    /// whether the head is whole with it.
    fn read_arrived(&mut self, stream: &TcpStream) -> bool {
        while !self.is_whole() {
            let rest = &mut self.bytes[self.filled..];
            match rustix::net::recv(stream, rest, RecvFlags::DONTWAIT) {
                Ok((n, _)) if n > 0 => self.filled += n,
                _ => break,
            }
        }
        self.is_whole()
    }
}

async fn answer(
    mut stream: TcpStream,
    admitted: Admitted,
    respond: impl Fn(&str, &str) -> Response,
) {
    let Admitted {
        place,
        displaced,
        room: _room,
    } = admitted;
    let mut head = Head::new();
    let head_time = place.connections.head_time;
    let ended = tokio::select! {
        biased;
        read = timeout(head_time, head.read(&mut stream)) => read.is_ok(),
        _ = displaced => false,
    };
    drop(place);
    if !ended && !head.read_arrived(&stream) {
        return;
    }
    let (method, path, query) = target(head.received());
    let response = respond(path, query).render(method != "HEAD");
    let _ = timeout(REQUEST_TIMEOUT, async {
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
}

/// Answers what `listener` takes with what `respond` makes of the path and the query, until
/// dropped.
pub async fn serve<F>(listener: TcpListener, respond: F)
where
    F: Fn(&str, &str) -> Response + Send + Sync + 'static,
{
    serve_among(Arc::clone(&CONNECTIONS), listener, respond).await;
}

async fn serve_among<F>(connections: Arc<Connections>, listener: TcpListener, respond: F)
where
    F: Fn(&str, &str) -> Response + Send + Sync + 'static,
{
    let respond = Arc::new(respond);
    loop {
        let (stream, remote) = match listener.accept().await {
            Ok(accepted) => accepted,
            // The client's doing, and over with that client.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                ) =>
            {
                continue;
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(admitted) = connections.admit(remote.ip()).await else {
            return;
        };
        let respond = Arc::clone(&respond);
        tokio::spawn(async move { answer(stream, admitted, &*respond).await });
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::net::TcpSocket;
    use tokio::time::Instant;

    use super::*;

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\n\r\n";

    /// A listener with room for `most` connections, which wait for their head for ever.
    async fn served(most: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let connections = Connections::new(most, Duration::MAX);
        tokio::spawn(serve_among(connections, listener, |_, _| {
            Response::text("ok")
        }));
        address
    }

    async fn connect(from: &str, to: SocketAddr) -> TcpStream {
        let socket = TcpSocket::new_v4().unwrap();
        socket
            .bind(SocketAddr::new(from.parse().unwrap(), 0))
            .unwrap();
        socket.connect(to).await.unwrap()
    }

    async fn silent(from: &str, count: usize, to: SocketAddr) -> Vec<TcpStream> {
        let mut streams = Vec::new();
        for _ in 0..count {
            streams.push(connect(from, to).await);
        }
        streams
    }

    async fn is_answered(stream: &mut TcpStream) -> bool {
        let mut answer = String::new();
        stream.write_all(REQUEST).await.unwrap();
        stream.read_to_string(&mut answer).await.unwrap();
        answer.starts_with("HTTP/1.1 200")
    }

    async fn is_closed(stream: &mut TcpStream) -> bool {
        stream.read(&mut [0]).await.unwrap() == 0
    }

    #[tokio::test]
    async fn a_request_is_answered_whoever_holds_silent_connections() {
        let eight: Vec<String> = (1..=8).map(|host| format!("127.0.1.{host}")).collect();
        let eight: Vec<&str> = eight.iter().map(String::as_str).collect();
        for (most, sources, each, from) in [
            // Many sources, and a check from yet another.
            (256, eight.as_slice(), 32, "127.0.0.1"),
            // A source that the check shares, with room and without.
            (256, &["127.0.0.2"][..], 32, "127.0.0.2"),
            (32, &["127.0.0.2"][..], 32, "127.0.0.2"),
            (256, &["127.0.0.1"][..], 256, "127.0.0.1"),
        ] {
            let address = served(most).await;
            let mut held = Vec::new();
            for source in sources {
                held.extend(silent(source, each, address).await);
            }
            assert!(is_answered(&mut connect(from, address).await).await);
            // The oldest made room if there was none, and no other did.
            if held.len() == most {
                assert!(is_closed(&mut held[0]).await);
            } else {
                assert!(is_answered(&mut held[0]).await);
            }
            assert!(is_answered(&mut held[1]).await);
            assert!(is_answered(held.last_mut().unwrap()).await);
        }
    }

    #[tokio::test]
    async fn a_head_that_comes_late_outlasts_a_flood_from_elsewhere() {
        let address = served(32).await;
        let mut slow = connect("127.0.0.1", address).await;
        let mut flood = silent("127.0.0.2", 96, address).await;
        // Answered after all of the flood was taken in.
        assert!(is_answered(&mut connect("127.0.0.3", address).await).await);
        assert!(is_closed(&mut flood[0]).await);
        assert!(is_answered(&mut slow).await);
        assert!(is_answered(flood.last_mut().unwrap()).await);
    }

    #[tokio::test]
    async fn a_head_that_arrived_unread_is_whole() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let mut head = Head::new();
        assert!(!head.read_arrived(&stream));
        client.write_all(&REQUEST[..9]).await.unwrap();
        stream.readable().await.unwrap();
        assert!(!head.read_arrived(&stream));
        client.write_all(&REQUEST[9..]).await.unwrap();
        while !head.read_arrived(&stream) {
            tokio::task::yield_now().await;
        }
        assert_eq!(head.received(), REQUEST);
    }

    #[tokio::test(start_paused = true)]
    async fn a_head_that_trickles_in_has_no_more_time_than_a_silent_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, |_, _| Response::text("ok")));
        let mut stream = TcpStream::connect(address).await.unwrap();
        let began = Instant::now();
        while stream.write_all(b"x").await.is_ok() {
            tokio::time::sleep(REQUEST_TIMEOUT / 10).await;
        }
        assert!(began.elapsed() >= REQUEST_TIMEOUT);
    }

    #[test]
    fn a_source_is_an_ipv4_address_or_an_ipv6_network() {
        let source = |address: &str| source(address.parse().unwrap()).to_string();
        assert_eq!(source("192.0.2.1"), "192.0.2.1");
        assert_eq!(source("::ffff:192.0.2.1"), "192.0.2.1");
        assert_eq!(source("2001:db8:0:1:2:3:4:5"), "2001:db8:0:1::");
    }

    #[test]
    fn a_request_is_its_method_path_and_query() {
        for (head, wanted) in [
            (
                "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n",
                ("GET", "/healthz", ""),
            ),
            (
                "HEAD /livez?verbose HTTP/1.0\r\n\r\n",
                ("HEAD", "/livez", "verbose"),
            ),
            ("GET", ("GET", "", "")),
            ("", ("", "", "")),
        ] {
            assert_eq!(target(head.as_bytes()), wanted, "{head:?}");
        }
        assert_eq!(target(b"\xff\xfe / HTTP/1.1\r\n\r\n"), ("", "", ""));
    }

    #[test]
    fn an_answer_without_its_body_still_tells_the_length() {
        let response = Response::health(true, "{}".to_owned());
        assert!(response.render(true).ends_with("\r\n\r\n{}"));
        let head = response.render(false);
        assert!(head.contains("Content-Length: 2\r\n") && head.ends_with("\r\n\r\n"));
    }
}
