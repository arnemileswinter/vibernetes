//! What the plaintext health endpoints share: HTTP/1.1, one answer per connection, made
//! from the path alone.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// Requests served at once per listener; further ones wait in the accept queue.
const MAX_CONNECTIONS: usize = 16;
const REQUEST_HEAD_MAX: usize = 4096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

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

async fn answer(mut stream: TcpStream, respond: impl Fn(&str) -> Response) {
    let mut head = [0u8; REQUEST_HEAD_MAX];
    let mut filled = 0;
    while filled < head.len() && !head[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut head[filled..]).await {
            Ok(0) | Err(_) => break,
            Ok(n) => filled += n,
        }
    }
    let (method, path) = target(&head[..filled]);
    let response = respond(path).render(method != "HEAD");
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Answers what `listener` takes with what `respond` makes of the path, until dropped.
pub async fn serve<F>(listener: TcpListener, respond: F)
where
    F: Fn(&str) -> Response + Send + Sync + 'static,
{
    let respond = Arc::new(respond);
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = Arc::clone(&connections).acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let respond = Arc::clone(&respond);
        tokio::spawn(async move {
            let answer = answer(stream, &*respond);
            let _ = tokio::time::timeout(REQUEST_TIMEOUT, answer).await;
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
