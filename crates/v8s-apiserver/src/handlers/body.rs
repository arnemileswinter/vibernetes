//! Response bodies that are not one buffer: stored objects strung together without
//! copying them, and the open-ended frames of a watch.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Frame;
use tokio::sync::mpsc;

use crate::serve::{Body, BoxError};

struct Parts(VecDeque<Bytes>);

impl hyper::body::Body for Parts {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Poll::Ready(self.0.pop_front().map(|part| Ok(Frame::data(part))))
    }
}

/// A body that sends the given buffers in order.
pub(super) fn parts(parts: Vec<Bytes>) -> Body {
    Parts(parts.into()).boxed()
}

struct Pulled<I>(I);

impl<I> hyper::body::Body for Pulled<I>
where
    I: Iterator<Item = Result<Bytes, BoxError>> + Unpin,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        Poll::Ready(self.0.next().map(|part| part.map(Frame::data)))
    }
}

/// A body whose buffers are made one at a time, each when the one before it has been
/// taken; an error ends the response where it stands.
pub(super) fn pulled<I>(parts: I) -> Body
where
    I: Iterator<Item = Result<Bytes, BoxError>> + Send + Sync + Unpin + 'static,
{
    Pulled(parts).boxed()
}

struct Fed(mpsc::Receiver<Result<Bytes, BoxError>>);

impl hyper::body::Body for Fed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.0
            .poll_recv(cx)
            .map(|part| part.map(|part| part.map(Frame::data)))
    }
}

/// A body made by a task of its own, which waits when the client is slow; an error
/// ends the response where it stands, the sender dropped ends it whole.
pub(super) fn fed(receiver: mpsc::Receiver<Result<Bytes, BoxError>>) -> Body {
    Fed(receiver).boxed()
}

struct Stream(mpsc::Receiver<Bytes>);

impl hyper::body::Body for Stream {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.0
            .poll_recv(cx)
            .map(|part| part.map(|part| Ok(Frame::data(part))))
    }
}

/// A body fed through a channel; it ends when the sender is dropped.
pub(super) fn stream(receiver: mpsc::Receiver<Bytes>) -> Body {
    Stream(receiver).boxed()
}
