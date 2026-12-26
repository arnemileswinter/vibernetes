//! What is left of the answers clients have not read yet. An answer whose client takes
//! nothing for long ends, and all of them together hold a bounded amount of memory: what
//! does not fit makes whoever left the most unread lose the answer that has waited longest.
//! So nobody is refused, least of all after a write, and who reads is not held up by who
//! does not.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::Response;
use http_body_util::BodyExt;
use hyper::body::{Body as _, Frame, SizeHint};
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep_until};

use crate::serve::{Body, BoxError, ConnectionInfo};

/// What leaves an answer at a time, and what a client has to take every [`STALL`].
const PIECE: usize = 64 * 1024;
/// Of a piece that has left, only the end of the connection frees the memory. While more
/// than [`MOST_HANDED`] wait on one, more leaves the answers on it in pieces of this size.
/// An answer that is no longer costs no more than its stream and is not looked after.
const SMALL_PIECE: usize = 4 * 1024;
const MOST_HANDED: usize = 256 * 1024;
const STALL: Duration = Duration::from_secs(60);
/// Who has not taken a [`PIECE`] for so long may lose the answer to make room. Many answers
/// at once that are all being read may take more than their bound for as long, but not
/// more than twice as much.
const STANDING: Duration = Duration::from_secs(1);
/// A cluster that comes back asks for much at once: its answers may take what they need as
/// long as they are being read.
const VITAL_STANDING: Duration = Duration::from_secs(10);
/// The answers of the requests a cluster runs on have one part in so many to themselves.
const VITAL_PART: usize = 4;

/// So many bytes stay in memory until an answer ends, if its body does not say how long it
/// is. What it shares with the store counts too: the store may drop its part any time.
#[derive(Debug, Clone, Copy)]
pub struct Held(pub usize);

/// Whose answer it is.
#[derive(Debug)]
pub struct Reader<'a> {
    pub holder: &'a str,
    pub vital: bool,
    /// What waits in the streams of the connection.
    pub handed: Arc<AtomicUsize>,
    /// A connection that ends with the answer, as an HTTP/1.1 one does. On another only
    /// the stream ends.
    pub connection: Option<Arc<ConnectionInfo>>,
}

/// The answers that are being read.
#[derive(Debug, Clone)]
pub struct Unread(Arc<Mutex<Answers>>);

#[derive(Debug)]
struct Answers {
    last: u64,
    vital: Pool,
    others: Pool,
}

#[derive(Debug)]
struct Pool {
    most: usize,
    standing: Duration,
    /// Beyond so many bytes also an answer that is being read makes room.
    limit: usize,
    bytes: usize,
    answers: BTreeMap<u64, Answer>,
}

#[derive(Debug)]
struct Answer {
    holder: Box<str>,
    bytes: usize,
    left: Left,
}

/// What a client has yet to take; `None` once the answer was ended early.
#[derive(Debug, Clone)]
struct Left(Arc<Mutex<State>>);

#[derive(Debug)]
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

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Content").finish_non_exhaustive()
    }
}

impl Pool {
    fn new(most: usize, standing: Duration, limit: usize) -> Self {
        Self {
            most,
            standing,
            limit,
            bytes: 0,
            answers: BTreeMap::new(),
        }
    }

    fn remove(&mut self, number: u64) -> Option<Left> {
        let answer = self.answers.remove(&number)?;
        self.bytes -= answer.bytes;
        Some(answer.left)
    }

    /// Of the holder with the most bytes among those who leave an answer standing, the
    /// one that has waited longest. Never the `newest`, which could not have been read.
    fn displaced(&self, newest: u64) -> Option<u64> {
        let standing = if self.bytes > self.limit {
            Duration::ZERO
        } else {
            self.standing
        };
        let mut held: HashMap<&str, usize> = HashMap::new();
        for answer in self.answers.values() {
            *held.entry(&*answer.holder).or_default() += answer.bytes;
        }
        let now = Instant::now();
        self.answers
            .iter()
            .filter(|(number, answer)| **number != newest && answer.bytes > 0)
            .map(|(number, answer)| (number, answer, answer.left.state().since))
            .filter(|(_, _, since)| now.duration_since(*since) >= standing)
            .max_by_key(|(_, answer, since)| (held.get(&*answer.holder), Reverse(*since)))
            .map(|(number, _, _)| *number)
    }
}

impl Left {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn end(&self) {
        let content = self.state().content.take();
        drop(content);
    }
}

impl Unread {
    /// Holds about `most` bytes for all answers together.
    #[must_use]
    pub fn new(most: usize) -> Self {
        let vital = most / VITAL_PART;
        let others = most - vital;
        Self(Arc::new(Mutex::new(Answers {
            last: 0,
            vital: Pool::new(vital, VITAL_STANDING, usize::MAX),
            others: Pool::new(others, STANDING, others * 2),
        })))
    }

    /// `response`, which ends early if its client does not read it.
    #[must_use]
    pub fn bound(&self, reader: Reader<'_>, response: Response<Body>) -> Response<Body> {
        let known = response.body().size_hint().exact();
        if known.is_some_and(|bytes| bytes <= SMALL_PIECE as u64) {
            return response;
        }
        let bytes = match (response.extensions().get::<Held>(), known) {
            (Some(held), _) => held.0,
            (None, Some(bytes)) => usize::try_from(bytes).unwrap_or(usize::MAX),
            (None, None) => 0,
        };
        response.map(|body| self.bounded(reader, bytes, body))
    }

    fn bounded(&self, reader: Reader<'_>, bytes: usize, body: Body) -> Body {
        let left = Left(Arc::new(Mutex::new(State {
            content: Some(Content {
                body,
                rest: Bytes::new(),
            }),
            since: Instant::now(),
            taken: 0,
        })));
        let entry = Entry {
            answers: self.clone(),
            vital: reader.vital,
            number: self.enter(&reader, bytes, left.clone()),
        };
        let watching = watch(left.clone(), entry.clone(), reader.connection);
        let bounded = Bounded {
            left,
            watch: tokio::spawn(watching).abort_handle(),
            entry,
            handed: reader.handed,
            piece: 0,
        };
        bounded.boxed()
    }

    fn answers(&self) -> MutexGuard<'_, Answers> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn enter(&self, reader: &Reader<'_>, bytes: usize, left: Left) -> u64 {
        let mut displaced = Vec::new();
        let mut answers = self.answers();
        answers.last += 1;
        let number = answers.last;
        let pool = answers.pool(reader.vital);
        let answer = Answer {
            holder: reader.holder.into(),
            bytes,
            left,
        };
        pool.answers.insert(number, answer);
        pool.bytes = pool.bytes.saturating_add(bytes);
        while pool.bytes > pool.most
            && let Some(left) = pool
                .displaced(number)
                .and_then(|number| pool.remove(number))
        {
            displaced.push(left);
        }
        drop(answers);
        for left in displaced {
            left.end();
        }
        number
    }
}

impl Answers {
    fn pool(&mut self, vital: bool) -> &mut Pool {
        if vital {
            &mut self.vital
        } else {
            &mut self.others
        }
    }
}

/// Ends an answer of which nothing has been taken for long.
async fn watch(left: Left, entry: Entry, connection: Option<Arc<ConnectionInfo>>) {
    loop {
        let due = {
            let state = left.state();
            state.content.is_some().then(|| state.since + STALL)
        };
        match due {
            Some(due) if due > Instant::now() => sleep_until(due).await,
            _ => break,
        }
    }
    left.end();
    entry.leave();
    if let Some(connection) = connection {
        connection.end();
    }
}

#[derive(Debug, Clone)]
struct Entry {
    answers: Unread,
    vital: bool,
    number: u64,
}

impl Entry {
    fn leave(&self) {
        let left = self.answers.answers().pool(self.vital).remove(self.number);
        drop(left);
    }
}

struct Bounded {
    left: Left,
    watch: AbortHandle,
    entry: Entry,
    handed: Arc<AtomicUsize>,
    /// What left the answer last, and waits in its stream until more is asked for.
    piece: usize,
}

impl Bounded {
    fn hand(&mut self, piece: usize) {
        self.handed.fetch_add(piece, Ordering::Relaxed);
        self.handed.fetch_sub(self.piece, Ordering::Relaxed);
        self.piece = piece;
    }
}

impl Drop for Bounded {
    fn drop(&mut self) {
        self.hand(0);
        self.watch.abort();
        self.entry.leave();
    }
}

impl hyper::body::Body for Bounded {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.hand(0);
        let most = if self.handed.load(Ordering::Relaxed) < MOST_HANDED {
            PIECE
        } else {
            SMALL_PIECE
        };
        let data = {
            let mut state = self.left.state();
            let Some(content) = &mut state.content else {
                return Poll::Ready(Some(Err("the client did not read the answer".into())));
            };
            if content.rest.is_empty() {
                match ready!(Pin::new(&mut content.body).poll_frame(cx)) {
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) => content.rest = data,
                        Err(frame) => return Poll::Ready(Some(Ok(frame))),
                    },
                    other => return Poll::Ready(other),
                }
            }
            let data = if content.rest.len() > most {
                // Copied, or the piece the client has yet to take would keep the whole frame.
                let piece = Bytes::copy_from_slice(&content.rest[..most]);
                content.rest.advance(most);
                piece
            } else {
                std::mem::take(&mut content.rest)
            };
            state.takes(data.len());
            data
        };
        self.hand(data.len());
        Poll::Ready(Some(Ok(Frame::data(data))))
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
    use crate::serve::{full, read_body};

    const SECOND: Duration = Duration::from_secs(1);

    fn reader(holder: &str, vital: bool) -> Reader<'_> {
        Reader {
            holder,
            vital,
            handed: Arc::default(),
            connection: None,
        }
    }

    fn answer(unread: &Unread, holder: &str, vital: bool, pieces: usize) -> Body {
        let response = Response::new(full(vec![b'x'; pieces * PIECE]));
        unread.bound(reader(holder, vital), response).into_body()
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
    async fn an_answer_ends_when_nothing_is_taken_for_long() {
        let unread = Unread::new(100 * PIECE);
        let mut stalled = answer(&unread, "a", false, 3);
        assert!(takes_a_piece(&mut stalled).await);
        tokio::time::sleep(STALL + SECOND).await;
        assert!(!takes_a_piece(&mut stalled).await);
        assert_eq!(unread.answers().others.bytes, 0);
        assert!(unread.answers().others.answers.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_gets_all_of_it() {
        let unread = Unread::new(100 * PIECE);
        let mut body = answer(&unread, "a", false, 20);
        assert_eq!(body.size_hint().exact(), Some(20 * PIECE as u64));
        for _ in 0..20 {
            tokio::time::sleep(STALL - SECOND).await;
            assert!(takes_a_piece(&mut body).await);
        }
        assert!(body.frame().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_trickle_is_not_reading() {
        let unread = Unread::new(100 * PIECE);
        let mut body = unread
            .bound(reader("a", false), Response::new(Bits.boxed()))
            .into_body();
        let began = Instant::now();
        while body.frame().await.unwrap().is_ok() {
            tokio::time::sleep(SECOND).await;
        }
        assert!(began.elapsed() <= STALL + 2 * SECOND);
    }

    #[tokio::test(start_paused = true)]
    async fn who_leaves_most_unread_loses_what_waited_longest() {
        // A quarter is for the vital ones, 30 pieces for the others.
        let unread = Unread::new(40 * PIECE);
        let mut small = answer(&unread, "small", false, 10);
        tokio::time::sleep(SECOND).await;
        let mut first = answer(&unread, "large", false, 9);
        tokio::time::sleep(SECOND).await;
        let mut second = answer(&unread, "large", false, 9);
        let mut vital = answer(&unread, "node", true, 10);
        assert_eq!(unread.answers().others.bytes, 28 * PIECE);
        tokio::time::sleep(SECOND).await;
        // Who reads has not waited as long as who does not.
        assert!(takes_a_piece(&mut first).await);
        let mut third = answer(&unread, "large", false, 9);
        assert!(takes_a_piece(&mut first).await);
        assert!(!takes_a_piece(&mut second).await);
        for body in [&mut third, &mut small, &mut vital] {
            assert!(takes_a_piece(body).await);
        }
        assert_eq!(unread.answers().others.bytes, 28 * PIECE);
    }

    #[tokio::test(start_paused = true)]
    async fn many_answers_at_once_are_whole_for_who_reads_them() {
        let unread = Unread::new(40 * PIECE);
        // The bound is 30 pieces for the ones and 10 for the others.
        for (vital, answers) in [(false, 6), (true, 40)] {
            let mut bodies: Vec<_> = (0..answers)
                .map(|i| answer(&unread, &format!("system:node:{i}"), vital, 10))
                .collect();
            for _ in 0..10 {
                for body in &mut bodies {
                    assert!(takes_a_piece(body).await);
                }
                tokio::time::sleep(STANDING / 2).await;
            }
            for body in &mut bodies {
                assert!(body.frame().await.is_none());
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn no_user_takes_the_answer_of_a_node() {
        let unread = Unread::new(40 * PIECE);
        let mut node = answer(&unread, "system:node:a", true, 10);
        tokio::time::sleep(2 * STANDING).await;
        let _others: Vec<_> = (0..100)
            .map(|i| answer(&unread, &format!("user-{i}"), false, 10))
            .collect();
        for _ in 0..10 {
            assert!(takes_a_piece(&mut node).await);
        }
        assert!(node.frame().await.is_none());
    }

    /// What a client gets that asks for 20 pieces over HTTP, takes some, waits for longer
    /// than it may and then reads on.
    async fn read_after_a_stall(http2: bool, sized: bool) -> Result<usize, String> {
        let unread = Unread::new(100 * PIECE);
        let service = service_fn(move |_: http::Request<Incoming>| {
            let body = full(vec![b'x'; 20 * PIECE]);
            let body = if sized { body } else { Unsized(body).boxed() };
            let response = unread.bound(reader("a", false), Response::new(body));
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

    #[tokio::test(start_paused = true)]
    async fn slow_readers_make_room_beyond_twice_the_bound() {
        let unread = Unread::new(40 * PIECE);
        let mut bodies = Vec::new();
        for _ in 0..12 {
            bodies.push(answer(&unread, "slow", false, 10));
            for body in &mut bodies {
                let _ = body.frame().await;
            }
            tokio::time::sleep(STANDING / 2).await;
        }
        assert!(unread.answers().others.bytes <= 60 * PIECE);
        // One that is larger than all may be is still served, if it is read.
        let mut large = answer(&unread, "large", false, 100);
        for _ in 0..100 {
            assert!(takes_a_piece(&mut large).await);
        }
        assert!(large.frame().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn short_answers_count_and_end_as_long_ones_do() {
        let unread = Unread::new(100 * PIECE);
        let short = |bytes: usize| {
            let response = Response::new(full(vec![b'x'; bytes]));
            unread.bound(reader("a", false), response).into_body()
        };
        let mut body = short(SMALL_PIECE + 1);
        let _smallest = short(SMALL_PIECE);
        assert_eq!(unread.answers().others.bytes, SMALL_PIECE + 1);
        tokio::time::sleep(STALL + SECOND).await;
        assert_eq!(unread.answers().others.bytes, 0);
        assert!(body.frame().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn pieces_are_small_while_many_wait_on_a_connection() {
        let unread = Unread::new(1000 * PIECE);
        let handed = Arc::new(AtomicUsize::new(0));
        let mut streams: Vec<_> = (0..100)
            .map(|_| {
                let reader = Reader {
                    handed: handed.clone(),
                    ..reader("a", false)
                };
                let response = Response::new(full(vec![b'x'; 2 * PIECE]));
                unread.bound(reader, response).into_body()
            })
            .collect();
        for stream in &mut streams {
            stream.frame().await.unwrap().unwrap();
        }
        let waiting = handed.load(Ordering::Relaxed);
        assert_eq!(waiting, MOST_HANDED + 96 * SMALL_PIECE);
        drop(streams);
        assert_eq!(handed.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn what_is_read_stays_as_it_is() {
        let unread = Unread::new(100 * PIECE);
        let text: Vec<u8> = (0..=u8::MAX).cycle().take(5 * PIECE / 2).collect();
        for bytes in [5, SMALL_PIECE + 5, text.len()] {
            let response = Response::new(full(text[..bytes].to_vec()));
            let body = unread.bound(reader("a", false), response).into_body();
            assert_eq!(read_body(body, bytes).await.unwrap(), text[..bytes]);
            assert!(unread.answers().others.answers.is_empty());
        }
    }
}
