//! What the plaintext health endpoints share: HTTP/1.1, one answer per connection, made
//! from the path alone. Anyone who reaches the port may ask, so a connection that says
//! nothing is dropped soon, and no address has more than its share of them.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Connections served at once per listener; further ones wait in the accept queue.
const MAX_CONNECTIONS: usize = 256;
/// Those of one source at one listener; further ones are closed.
const MAX_PER_SOURCE: usize = 32;
/// Those of one source at all listeners together, a part of [`MAX_IN_TOTAL`]; further
/// ones are closed.
const MAX_PER_SOURCE_IN_TOTAL: usize = 256;
/// Those of all listeners together: with [`REQUEST_HEAD_MAX`] this bounds the memory,
/// however many Services have health checks.
const MAX_IN_TOTAL: usize = 1024;
const _: () = assert!(MAX_PER_SOURCE_IN_TOTAL * 4 <= MAX_IN_TOTAL);
const REQUEST_HEAD_MAX: usize = 4096;
/// Time for the whole request head, and as much again for the answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);

static ALL_CONNECTIONS: Semaphore = Semaphore::const_new(MAX_IN_TOTAL);
static ALL_SOURCES: LazyLock<Sources> = LazyLock::new(Sources::default);

/// Open connections by where they come from.
#[derive(Clone, Default)]
struct Sources(Arc<Mutex<HashMap<IpAddr, usize>>>);

/// One connection's place among those of its source.
struct Place {
    source: IpAddr,
    sources: Sources,
}

impl Sources {
    /// A place for one more connection from `address`, unless its source has `most`.
    /// A source is an IPv4 address or an IPv6 network of 64 bits, as one machine has all
    /// addresses of such a network.
    fn place(&self, address: IpAddr, most: usize) -> Option<Place> {
        let source = match address.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() >> 64 << 64)),
            v4 @ IpAddr::V4(_) => v4,
        };
        let mut open = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = open.entry(source).or_insert(0);
        if *count >= most {
            return None;
        }
        *count += 1;
        Some(Place {
            source,
            sources: self.clone(),
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self
            .sources
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.source);
            }
        }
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

    pub fn not_found() -> Self {
        Self {
            status: "404 Not Found",
            content_type: "text/plain; charset=utf-8",
            extra_header: None,
            body: "404 page not found\n".to_owned(),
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

/// The method and the path of a request, both empty when it has none.
fn target(head: &[u8]) -> (&str, &str) {
    let line = head.split(|byte| *byte == b'\r').next().unwrap_or_default();
    let mut words = std::str::from_utf8(line).unwrap_or_default().split(' ');
    let method = words.next().unwrap_or_default();
    let target = words.next().unwrap_or_default();
    (method, target.split('?').next().unwrap_or_default())
}

/// Reads a request head into `head` and returns its length, short of the whole when the
/// client ends early or says too much.
async fn read_head(stream: &mut TcpStream, head: &mut [u8]) -> usize {
    let mut filled = 0;
    while filled < head.len() && !head[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut head[filled..]).await {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    filled
}

async fn answer(mut stream: TcpStream, respond: impl Fn(&str) -> Response) {
    let mut head = [0u8; REQUEST_HEAD_MAX];
    let Ok(filled) = timeout(REQUEST_TIMEOUT, read_head(&mut stream, &mut head)).await else {
        return;
    };
    let (method, path) = target(&head[..filled]);
    let response = respond(path).render(method != "HEAD");
    let _ = timeout(REQUEST_TIMEOUT, async {
        stream.write_all(response.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
}

/// Answers what `listener` takes with what `respond` makes of the path, until dropped.
pub async fn serve<F>(listener: TcpListener, respond: F)
where
    F: Fn(&str) -> Response + Send + Sync + 'static,
{
    let respond = Arc::new(respond);
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let sources = Sources::default();
    loop {
        let Ok(permit) = Arc::clone(&connections).acquire_owned().await else {
            return;
        };
        let Ok((stream, remote)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Some(place) = sources.place(remote.ip(), MAX_PER_SOURCE) else {
            continue;
        };
        let Some(place_in_all) = ALL_SOURCES.place(remote.ip(), MAX_PER_SOURCE_IN_TOTAL) else {
            continue;
        };
        // Taken after a connection is there: a listener that waits for one needs none.
        let Ok(one_of_all) = ALL_CONNECTIONS.acquire().await else {
            return;
        };
        let respond = Arc::clone(&respond);
        tokio::spawn(async move {
            answer(stream, &*respond).await;
            drop((permit, place, place_in_all, one_of_all));
        });
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::net::TcpSocket;
    use tokio::time::Instant;

    use super::*;

    async fn connect(from: &str, to: SocketAddr) -> TcpStream {
        let socket = TcpSocket::new_v4().unwrap();
        socket
            .bind(SocketAddr::new(from.parse().unwrap(), 0))
            .unwrap();
        socket.connect(to).await.unwrap()
    }

    async fn ask(from: &str, to: SocketAddr) -> String {
        let mut stream = connect(from, to).await;
        let mut answer = String::new();
        let _ = stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        let _ = stream.read_to_string(&mut answer).await;
        answer
    }

    async fn served() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, |_| Response::health(true, "{}".to_owned())));
        address
    }

    #[tokio::test]
    async fn idle_connections_of_one_address_do_not_keep_others_waiting() {
        let address = served().await;
        let mut idle = Vec::new();
        for _ in 0..3 * MAX_PER_SOURCE {
            idle.push(connect("127.0.0.2", address).await);
        }
        let began = Instant::now();
        assert!(ask("127.0.0.1", address).await.starts_with("HTTP/1.1 200"));
        assert!(began.elapsed() < REQUEST_TIMEOUT / 2);
        // Those over the share are closed at once, the others when their time is up.
        for stream in &mut idle {
            let mut answer = Vec::new();
            let _ = stream.read_to_end(&mut answer).await;
            assert!(answer.is_empty());
        }
        assert!(began.elapsed() < REQUEST_TIMEOUT * 5);
        assert!(ask("127.0.0.2", address).await.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn a_head_that_trickles_in_has_no_more_time_than_an_idle_connection() {
        let address = served().await;
        let mut stream = connect("127.0.0.1", address).await;
        let began = Instant::now();
        while stream.write_all(b"x").await.is_ok() {
            assert!(began.elapsed() < REQUEST_TIMEOUT * 5);
            tokio::time::sleep(REQUEST_TIMEOUT / 10).await;
        }
        assert!(began.elapsed() >= REQUEST_TIMEOUT / 2);
    }

    #[test]
    fn a_source_has_its_share_of_places_and_gets_them_back() {
        let sources = Sources::default();
        let place = |address: &str| sources.place(address.parse().unwrap(), MAX_PER_SOURCE);
        let taken: Vec<Place> = (0..MAX_PER_SOURCE)
            .map(|host| place(&format!("2001:db8::{host:x}")).unwrap())
            .collect();
        assert!(place("2001:db8::ffff:1").is_none());
        assert!(place("2001:db8:0:1::1").is_some());
        let mapped: Vec<Place> = (0..MAX_PER_SOURCE)
            .map(|_| place("::ffff:192.0.2.1").unwrap())
            .collect();
        assert!(place("192.0.2.1").is_none());
        assert!(place("192.0.2.2").is_some());
        drop((taken, mapped));
        assert!(sources.0.lock().unwrap().is_empty());
        assert!(place("2001:db8::1").is_some());
    }

    #[test]
    fn a_request_is_its_method_and_path() {
        for (head, wanted) in [
            (
                "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n",
                ("GET", "/healthz"),
            ),
            ("HEAD /livez?verbose HTTP/1.0\r\n\r\n", ("HEAD", "/livez")),
            ("GET", ("GET", "")),
            ("", ("", "")),
        ] {
            assert_eq!(target(head.as_bytes()), wanted, "{head:?}");
        }
        assert_eq!(target(b"\xff\xfe / HTTP/1.1\r\n\r\n"), ("", ""));
    }

    #[test]
    fn an_answer_without_its_body_still_tells_the_length() {
        let response = Response::health(true, "{}".to_owned());
        assert!(response.render(true).ends_with("\r\n\r\n{}"));
        let head = response.render(false);
        assert!(head.contains("Content-Length: 2\r\n") && head.ends_with("\r\n\r\n"));
    }
}
