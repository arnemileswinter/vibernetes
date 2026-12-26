//! An answer whose client has stopped to take it ends, and what is left of it leaves the
//! memory. The connection does not ask for more of a body while the client reads nothing,
//! so a task of its own watches each of them.

use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http::Response;
use http_body_util::BodyExt;
use hyper::body::{Body as _, Frame, SizeHint};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep_until};

use crate::metrics::{Closed, connection_closed};
use crate::serve::{Body, BoxError, ConnectionInfo};

/// What leaves an answer at a time, and what a client has to take every [`STALL`].
const PIECE: usize = 64 * 1024;
const STALL: Duration = Duration::from_secs(60);

/// What a client has yet to take; `None` once the answer was ended early.
#[derive(Clone)]
struct Left(Arc<Mutex<State>>);

struct State {
    content: Option<Content>,
    /// When the client had last taken a [`PIECE`], and what it took since.
    since: Instant,
    taken: usize,
}

struct Content {
    body: Body,
    /// The rest of a frame that is longer than a piece.
    rest: Bytes,
}

impl Left {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `response`, which ends early if its client does not read it, and its `connection` with
/// it if that is given. A short one leaves for the connection at once.
pub(crate) fn bound(
    connection: Option<Arc<ConnectionInfo>>,
    response: Response<Body>,
) -> Response<Body> {
    let known = response.body().size_hint().exact();
    if known.is_some_and(|bytes| bytes <= PIECE as u64) {
        return response;
    }
    response.map(|body| {
        let left = Left(Arc::new(Mutex::new(State {
            content: Some(Content {
                body,
                rest: Bytes::new(),
            }),
            since: Instant::now(),
            taken: 0,
        })));
        let watch = tokio::spawn(watch(left.clone(), connection)).abort_handle();
        Bounded { left, watch }.boxed()
    })
}

/// Ends an answer of which nothing worth naming has been taken for long.
async fn watch(left: Left, connection: Option<Arc<ConnectionInfo>>) {
    loop {
        let due = left.state().since + STALL;
        if due <= Instant::now() {
            break;
        }
        sleep_until(due).await;
    }
    let content = left.state().content.take();
    drop(content);
    connection_closed(Closed::Unread);
    if let Some(connection) = connection {
        let remote_addr = connection.remote_addr;
        tracing::debug!(%remote_addr, "closing connection: the client does not take its answer");
        connection.end();
    } else {
        tracing::debug!("ending an answer that its client does not take");
    }
}

struct Bounded {
    left: Left,
    watch: AbortHandle,
}

impl Drop for Bounded {
    fn drop(&mut self) {
        self.watch.abort();
    }
}

impl hyper::body::Body for Bounded {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let mut state = self.left.state();
        let Some(content) = &mut state.content else {
            return Poll::Ready(Some(Err("the client did not read the answer".into())));
        };
        if content.rest.is_empty() {
            let frame = match ready!(Pin::new(&mut content.body).poll_frame(cx)) {
                Some(Ok(frame)) => frame,
                other => return Poll::Ready(other),
            };
            match frame.into_data() {
                Ok(data) if data.len() > PIECE => content.rest = data,
                Ok(data) => {
                    state.takes(data.len());
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                Err(frame) => return Poll::Ready(Some(Ok(frame))),
            }
        }
        // Copied, or the piece the client has yet to take would keep the whole frame.
        let piece = content.rest.split_to(PIECE.min(content.rest.len()));
        let piece = Bytes::copy_from_slice(&piece);
        state.takes(piece.len());
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        let state = self.left.state();
        state
            .content
            .as_ref()
            .is_some_and(|content| content.rest.is_empty() && content.body.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        let state = self.left.state();
        let Some(content) = &state.content else {
            return SizeHint::default();
        };
        let (rest, body) = (content.rest.len() as u64, content.body.size_hint());
        let mut hint = SizeHint::new();
        hint.set_lower(body.lower().saturating_add(rest));
        if let Some(upper) = body.upper() {
            hint.set_upper(upper.saturating_add(rest));
        }
        hint
    }
}

impl State {
    fn takes(&mut self, bytes: usize) {
        self.taken = self.taken.saturating_add(bytes);
        if self.taken >= PIECE {
            self.taken = 0;
            self.since = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper::{client::conn as client, server::conn as server};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    use super::*;
    use crate::metrics::connections_closed;
    use crate::serve::{full, read_body};

    const SECOND: Duration = Duration::from_secs(1);

    fn answer(pieces: usize) -> Body {
        bound(None, Response::new(full(vec![b'x'; pieces * PIECE]))).into_body()
    }

    /// A byte at a time, without an end.
    struct Bits;

    impl hyper::body::Body for Bits {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
        }
    }

    /// Without a word on its length.
    struct Unsized(Body);

    impl hyper::body::Body for Unsized {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            Pin::new(&mut self.0).poll_frame(cx)
        }
    }

    async fn takes_a_piece(body: &mut Body) -> bool {
        let frame = body.frame().await.unwrap();
        frame.is_ok_and(|frame| frame.into_data().unwrap().len() == PIECE)
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_leaves_the_memory_when_nothing_is_taken_for_long() {
        let content = Arc::new(vec![b'x'; 3 * PIECE]);
        let body = full(Bytes::from_owner(Shared(content.clone())));
        let mut stalled = bound(None, Response::new(body)).into_body();
        assert!(takes_a_piece(&mut stalled).await);
        assert_eq!(Arc::strong_count(&content), 2);
        let before = connections_closed(Closed::Unread);
        tokio::time::sleep(STALL + SECOND).await;
        assert_eq!(Arc::strong_count(&content), 1);
        assert!(connections_closed(Closed::Unread) > before);
        assert!(!takes_a_piece(&mut stalled).await);
    }

    struct Shared(Arc<Vec<u8>>);

    impl AsRef<[u8]> for Shared {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_gets_all_of_it() {
        let mut body = answer(20);
        assert_eq!(body.size_hint().exact(), Some(20 * PIECE as u64));
        for _ in 0..20 {
            tokio::time::sleep(STALL - SECOND).await;
            assert!(takes_a_piece(&mut body).await);
        }
        assert!(body.frame().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_trickle_is_not_reading() {
        let mut body = bound(None, Response::new(Bits.boxed())).into_body();
        let began = Instant::now();
        while body.frame().await.unwrap().is_ok() {
            tokio::time::sleep(SECOND).await;
        }
        assert!(began.elapsed() <= STALL + 2 * SECOND);
    }

    /// What a client gets that asks for 20 pieces over HTTP, takes some, waits for longer
    /// than it may and then reads on.
    async fn read_after_a_stall(http2: bool, sized: bool) -> Result<usize, String> {
        let service = service_fn(move |_: http::Request<Incoming>| {
            let body = full(vec![b'x'; 20 * PIECE]);
            let body = if sized { body } else { Unsized(body).boxed() };
            let response = bound(None, Response::new(body));
            async move { Ok::<_, Infallible>(response) }
        });
        let (client, server) = tokio::io::duplex(1024);
        let (client, server) = (TokioIo::new(client), TokioIo::new(server));
        let request = http::Request::get("http://localhost/")
            .body(full(""))
            .unwrap();
        let executor = TokioExecutor::new;
        let response = if http2 {
            tokio::spawn(server::http2::Builder::new(executor()).serve_connection(server, service));
            let (mut sender, connection) = client::http2::Builder::new(executor())
                .initial_stream_window_size(PIECE as u32)
                .initial_connection_window_size(PIECE as u32)
                .handshake(client)
                .await
                .unwrap();
            tokio::spawn(connection);
            sender.send_request(request).await.unwrap()
        } else {
            tokio::spawn(server::http1::Builder::new().serve_connection(server, service));
            let (mut sender, connection) = client::http1::handshake(client).await.unwrap();
            tokio::spawn(connection);
            sender.send_request(request).await.unwrap()
        };
        let mut body = response.into_body();
        let mut got = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap()
            .len();
        tokio::time::sleep(STALL + SECOND).await;
        while let Some(frame) = body.frame().await {
            got += match frame {
                Ok(frame) => frame.into_data().unwrap().len(),
                Err(error) => return Err(format!("{error:?}")),
            };
        }
        Ok(got)
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_ended_early_is_an_error_to_its_client() {
        for sized in [false, true] {
            let http1 = read_after_a_stall(false, sized).await.unwrap_err();
            assert!(
                http1.contains("IncompleteMessage") || http1.contains("Body"),
                "{http1}"
            );
            let http2 = read_after_a_stall(true, sized).await.unwrap_err();
            assert!(
                http2.contains("Reset(") && http2.contains("INTERNAL_ERROR"),
                "{http2}"
            );
        }
    }

    #[tokio::test]
    async fn what_is_read_stays_as_it_is() {
        let text: Vec<u8> = (0..=u8::MAX).cycle().take(5 * PIECE / 2).collect();
        for bytes in [5, PIECE, PIECE + 1, text.len()] {
            let response = bound(None, Response::new(full(text[..bytes].to_vec())));
            let body = read_body(response.into_body(), bytes).await.unwrap();
            assert_eq!(body, text[..bytes]);
        }
    }
}
