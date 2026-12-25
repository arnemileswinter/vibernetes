//! Reads the body of a request into memory that is counted as it arrives: a client that
//! declares much and sends little holds little, and not for long.

use std::ops::Deref;
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Body;
use tokio::time::{Instant, timeout_at};
use v8s_api::status::Status;

use crate::budget::{Budget, Reserved};
use crate::limits::too_busy;
use crate::serve::{BoxError, MAX_REQUEST_BODY};

/// Time a client has to send a body, besides that for its bytes at the slowest pace.
const GRACE: Duration = Duration::from_secs(5);
const SLOWEST_BYTES_PER_SECOND: f64 = 32.0 * 1024.0;
const LONGEST: Duration = Duration::from_secs(60);

/// A body and the memory it is counted in.
#[derive(Debug)]
pub struct Arrived {
    bytes: Bytes,
    _memory: Reserved,
}

impl Deref for Arrived {
    type Target = Bytes;

    fn deref(&self) -> &Bytes {
        &self.bytes
    }
}

/// Reads a `body` that `user` sends and that has the `declared` length, if any. It waits
/// for memory for as long as `patience`; that is not time the client takes.
///
/// # Errors
/// 413 for a body beyond the largest allowed, 504 for one that comes too slowly, 429 when
/// there is no memory for it for long.
pub async fn read<B>(
    budget: &Budget,
    user: &str,
    declared: Option<usize>,
    body: B,
    mut patience: Duration,
) -> Result<Arrived, Status>
where
    B: Body<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    let mut body = pin!(body);
    let mut charge = budget.charge(user, declared, MAX_REQUEST_BODY);
    let mut bytes = Vec::new();
    let mut started = Instant::now();
    loop {
        let frame = timeout_at(started + allowed(bytes.len()), body.frame())
            .await
            .map_err(|_| Status::timeout("the request body did not arrive in time", 0))?;
        let Some(frame) = frame else {
            break;
        };
        let frame = frame.map_err(|error| {
            let error: BoxError = error.into();
            Status::bad_request(format!("reading the request body: {error}"))
        })?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let arrived = bytes.len() + data.len();
        if arrived > MAX_REQUEST_BODY {
            let limit = format!("limit is {MAX_REQUEST_BODY}");
            return Err(Status::request_entity_too_large(&limit));
        }
        let asked = Instant::now();
        let covered = charge.cover(arrived, patience).await;
        covered.ok_or_else(too_busy)?;
        let waited = asked.elapsed();
        started += waited;
        patience = patience.saturating_sub(waited);
        // A frame may be a small part of a larger buffer, which goes with it.
        bytes.extend_from_slice(&data);
    }
    bytes.shrink_to_fit();
    Ok(Arrived {
        bytes: bytes.into(),
        _memory: charge.into_reserved(),
    })
}

/// How long a body may take of which `arrived` bytes are there.
fn allowed(arrived: usize) -> Duration {
    let arrived = u32::try_from(arrived).unwrap_or(u32::MAX);
    let sending = Duration::from_secs_f64(f64::from(arrived) / SLOWEST_BYTES_PER_SECOND);
    (GRACE + sending).min(LONGEST)
}

#[cfg(test)]
pub mod testing {
    use std::collections::VecDeque;
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll, ready};

    use hyper::body::Frame;
    use tokio::time::{Sleep, sleep};

    use super::*;

    /// A body that comes in parts of so many bytes, each after a pause.
    pub struct Sent {
        parts: VecDeque<(Duration, usize)>,
        pause: Pin<Box<Sleep>>,
        ends: bool,
    }

    impl Sent {
        pub fn new(parts: impl IntoIterator<Item = (Duration, usize)>, ends: bool) -> Self {
            let parts = VecDeque::from_iter(parts);
            let first = parts.front().map_or(Duration::ZERO, |(pause, _)| *pause);
            Self {
                parts,
                pause: Box::pin(sleep(first)),
                ends,
            }
        }

        /// So many bytes at once, and then nothing any more.
        pub fn stalled(bytes: usize) -> Self {
            Self::new([(Duration::ZERO, bytes)], false)
        }
    }

    impl Body for Sent {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
            if self.parts.is_empty() {
                return if self.ends {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                };
            }
            ready!(self.pause.as_mut().poll(cx));
            let part = self.parts.pop_front().map_or(0, |(_, bytes)| bytes);
            if let Some((pause, _)) = self.parts.front().copied() {
                self.pause = Box::pin(sleep(pause));
            }
            Poll::Ready(Some(Ok(Frame::data(vec![b' '; part].into()))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Sent;
    use super::*;

    const KIB: usize = 1024;
    const SECOND: Duration = Duration::from_secs(1);

    /// The length of the body or the code of the refusal, and the time it took.
    async fn outcome(declared: Option<usize>, body: Sent) -> (Result<usize, u16>, Duration) {
        let budget = Budget::new(64 * KIB * KIB, 64 * KIB, MAX_REQUEST_BODY);
        let started = Instant::now();
        let read = read(&budget, "jane", declared, body, SECOND).await;
        let read = read.map(|arrived| arrived.len());
        (read.map_err(|status| status.code), started.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_stops_or_trickles_is_given_up() {
        for declared in [Some(65_535), Some(MAX_REQUEST_BODY), None] {
            let (nothing, took) = outcome(declared, Sent::new([], false)).await;
            assert_eq!(nothing, Err(504));
            assert!(took < 6 * SECOND, "{took:?}");
            let (little, took) = outcome(declared, Sent::stalled(20 * KIB)).await;
            assert_eq!(little, Err(504));
            assert!(took < 6 * SECOND, "{took:?}");
            let trickling = Sent::new(vec![(SECOND / 10, 10); 6000], true);
            let (trickled, took) = outcome(declared, trickling).await;
            assert_eq!(trickled, Err(504));
            assert!(took < 6 * SECOND, "{took:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_over_a_slow_line_arrives() {
        let slow = Sent::new(vec![(SECOND, 64 * KIB); 40], true);
        let (read, _) = outcome(Some(40 * 64 * KIB), slow).await;
        assert_eq!(read, Ok(40 * 64 * KIB));
        let late = Sent::new([(4 * SECOND, 100)], true);
        assert_eq!(outcome(Some(100), late).await.0, Ok(100));
        assert_eq!(outcome(None, Sent::new([], true)).await.0, Ok(0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_beyond_the_limit_is_refused() {
        let most = vec![(Duration::ZERO, 64 * KIB); MAX_REQUEST_BODY / (64 * KIB)];
        let (read, _) = outcome(None, Sent::new(most.clone(), true)).await;
        assert_eq!(read, Ok(MAX_REQUEST_BODY));
        let more = most.into_iter().chain([(Duration::ZERO, 1)]);
        assert_eq!(outcome(None, Sent::new(more, true)).await.0, Err(413));
    }
}
