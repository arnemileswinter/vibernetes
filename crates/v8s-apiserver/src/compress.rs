//! Answers compressed while they are sent, for a client that takes gzip: as upstream
//! does, from 128 KiB on.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, VARY};
use http::{HeaderMap, HeaderValue, Response};
use http_body_util::BodyExt;
use hyper::body::{Body as _, Frame, SizeHint};
use miniz_oxide::deflate::core::{CompressorOxide, create_comp_flags_from_zip_params};
use miniz_oxide::deflate::stream::deflate;
use miniz_oxide::{MZFlush, MZStatus};

use crate::document::accepts_gzip;
use crate::gzip::crc32_step;
use crate::serve::{Body, BoxError};

/// The size from which an answer is worth compressing.
const THRESHOLD: usize = 128 * 1024;
/// Deflate effort: the fastest, as upstream compresses its answers.
const LEVEL: i32 = 1;
const SCRATCH: usize = 32 * 1024;

/// A gzip member written piece by piece.
struct Gzipper {
    compressor: Box<CompressorOxide>,
    scratch: Vec<u8>,
    crc: u32,
    length: u64,
    begun: bool,
}

impl Gzipper {
    fn new() -> Self {
        let flags = create_comp_flags_from_zip_params(LEVEL, 0, 0);
        Self {
            compressor: Box::new(CompressorOxide::new(flags)),
            scratch: vec![0; SCRATCH],
            crc: !0,
            length: 0,
            begun: false,
        }
    }

    fn feed(
        &mut self,
        mut input: &[u8],
        flush: MZFlush,
        out: &mut Vec<u8>,
    ) -> Result<(), BoxError> {
        if !self.begun {
            out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
            self.begun = true;
        }
        loop {
            let step = deflate(&mut self.compressor, input, &mut self.scratch, flush);
            input = &input[step.bytes_consumed..];
            out.extend_from_slice(&self.scratch[..step.bytes_written]);
            let fed = input.is_empty()
                && match flush {
                    MZFlush::None => true,
                    // A flush that filled the scratch may have more to write.
                    MZFlush::Sync => step.bytes_written < self.scratch.len(),
                    _ => false,
                };
            match step.status {
                Ok(MZStatus::StreamEnd) => return Ok(()),
                Ok(_) if fed => return Ok(()),
                Ok(_) if step.bytes_consumed > 0 || step.bytes_written > 0 => {}
                _ => return Err("compression made no progress".into()),
            }
        }
    }

    /// Adds to `out` what the compressor lets go of once it has taken `data`.
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), BoxError> {
        if data.is_empty() {
            return Ok(());
        }
        self.crc = crc32_step(self.crc, data);
        self.length = self.length.wrapping_add(data.len() as u64);
        self.feed(data, MZFlush::None, out)
    }

    /// Adds the rest of the member to `out`.
    fn finish(&mut self, out: &mut Vec<u8>) -> Result<(), BoxError> {
        self.feed(&[], MZFlush::Finish, out)?;
        out.extend_from_slice(&(!self.crc).to_le_bytes());
        // The length field is modulo 2^32 by definition.
        out.extend_from_slice(&(self.length as u32).to_le_bytes());
        Ok(())
    }
}

/// A body whose start was taken to see how long it is: what was taken, then how it
/// went on.
struct Replayed {
    held: VecDeque<Bytes>,
    failed: Option<BoxError>,
    rest: Option<Body>,
}

impl hyper::body::Body for Replayed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(part) = self.held.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(part))));
        }
        if let Some(error) = self.failed.take() {
            return Poll::Ready(Some(Err(error)));
        }
        match &mut self.rest {
            Some(rest) => Pin::new(rest).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn size_hint(&self) -> SizeHint {
        if self.failed.is_some() || self.rest.is_some() {
            return SizeHint::default();
        }
        SizeHint::with_exact(self.held.iter().map(|part| part.len() as u64).sum())
    }
}

struct Gzipped {
    inner: Replayed,
    /// Gone once the member has been ended.
    gzip: Option<Gzipper>,
}

impl hyper::body::Body for Gzipped {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        loop {
            let Some(gzip) = &mut this.gzip else {
                return Poll::Ready(None);
            };
            let mut out = Vec::new();
            match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    gzip.push(&data, &mut out)?;
                    if out.is_empty() {
                        continue;
                    }
                }
                Some(Err(error)) => return Poll::Ready(Some(Err(error))),
                None => {
                    gzip.finish(&mut out)?;
                    this.gzip = None;
                }
            }
            return Poll::Ready(Some(Ok(Frame::data(out.into()))));
        }
    }
}

/// Events that wait together go out as one gzip member of about this size.
const BATCH: usize = 64 * 1024;
/// Shorter batches are not worth setting up a compressor for.
const STORED: usize = 4 * 1024;

/// The empty block that ends a flush.
const SYNC: [u8; 5] = [0, 0, 0, 0xff, 0xff];
/// An empty block that is the last of its stream.
const LAST: [u8; 2] = [3, 0];

/// `data` as a gzip member of its own, flushed before it ends. The reader of Go returns
/// what ends together with a member only once it has read the header of the next one.
fn member(data: &[u8]) -> Result<Bytes, BoxError> {
    if data.len() > STORED {
        let mut gzip = Gzipper::new();
        let mut out = Vec::with_capacity(data.len() / 4);
        gzip.push(data, &mut out)?;
        gzip.feed(&[], MZFlush::Sync, &mut out)?;
        gzip.finish(&mut out)?;
        return Ok(out.into());
    }
    let len = u16::try_from(data.len())?;
    let mut out = Vec::with_capacity(data.len() + 30);
    // The header, and the beginning of a stored block.
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 0]);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&(!len).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&SYNC);
    out.extend_from_slice(&LAST);
    out.extend_from_slice(&(!crc32_step(!0, data)).to_le_bytes());
    out.extend_from_slice(&u32::from(len).to_le_bytes());
    Ok(out.into())
}

/// A stream of events, compressed without keeping any of them back: what is there is
/// sent as a gzip member that is whole, and between events no compressor is held.
struct Flushed {
    inner: Body,
    held: Vec<u8>,
    failed: Option<BoxError>,
    ended: bool,
}

impl hyper::body::Body for Flushed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        while this.held.len() < BATCH && !this.ended {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        this.held.extend_from_slice(&data);
                    }
                }
                Poll::Ready(Some(Err(error))) => {
                    this.failed = Some(error);
                    this.ended = true;
                }
                Poll::Ready(None) => this.ended = true,
                Poll::Pending if this.held.is_empty() => return Poll::Pending,
                Poll::Pending => break,
            }
        }
        if this.held.is_empty() {
            return Poll::Ready(this.failed.take().map(Err));
        }
        let held = std::mem::take(&mut this.held);
        Poll::Ready(Some(member(&held).map(Frame::data)))
    }
}

/// `response`, a stream of events, as gzip if the client that sent `headers` takes that.
pub(crate) fn compressed_stream(headers: &HeaderMap, response: Response<Body>) -> Response<Body> {
    if !accepts_gzip(headers) {
        return response;
    }
    let (mut parts, inner) = response.into_parts();
    declare_gzip(&mut parts.headers);
    let body = Flushed {
        inner,
        held: Vec::new(),
        failed: None,
        ended: false,
    };
    Response::from_parts(parts, body.boxed())
}

fn declare_gzip(headers: &mut HeaderMap) {
    headers.remove(CONTENT_LENGTH);
    headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
}

/// `response` as gzip if the client that sent `headers` takes that and the answer is
/// long enough to gain from it; otherwise as it is. A body of unknown length is
/// awaited up to the threshold to find out.
pub(crate) async fn compressed(headers: &HeaderMap, response: Response<Body>) -> Response<Body> {
    let plain = !accepts_gzip(headers)
        || !response.status().is_success()
        || response.headers().contains_key(CONTENT_ENCODING);
    let known = response.body().size_hint().exact();
    if plain || known.is_some_and(|size| size < THRESHOLD as u64) {
        return response;
    }
    let (mut parts, mut body) = response.into_parts();
    let mut held = VecDeque::new();
    let mut size = known.map_or(0, |_| THRESHOLD);
    let mut failed = None;
    let mut ended = false;
    while size < THRESHOLD {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    size = size.saturating_add(data.len());
                    held.push_back(data);
                }
            }
            Some(Err(error)) => failed = Some(error),
            None => ended = true,
        }
        if failed.is_some() || ended {
            break;
        }
    }
    let rest = (failed.is_none() && !ended).then_some(body);
    let inner = Replayed { held, failed, rest };
    if size < THRESHOLD {
        return Response::from_parts(parts, inner.boxed());
    }
    declare_gzip(&mut parts.headers);
    let gzip = Some(Gzipper::new());
    Response::from_parts(parts, Gzipped { inner, gzip }.boxed())
}

#[cfg(test)]
mod tests {
    use http::header::ACCEPT_ENCODING;
    use miniz_oxide::inflate::core::inflate_flags::{
        TINFL_FLAG_HAS_MORE_INPUT, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    };
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress};
    use miniz_oxide::inflate::{TINFLStatus, decompress_to_vec};

    use super::*;
    use crate::serve::full;

    fn taking_gzip() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        headers
    }

    /// The content of a gzip member, checked against its trailer.
    fn gunzip(member: &[u8]) -> Vec<u8> {
        assert_eq!(member[..4], [0x1f, 0x8b, 8, 0]);
        let (deflated, trailer) = member[10..].split_at(member.len() - 18);
        let content = decompress_to_vec(deflated).unwrap();
        assert_eq!(trailer[..4], (!crc32_step(!0, &content)).to_le_bytes());
        assert_eq!(trailer[4..], (content.len() as u32).to_le_bytes());
        content
    }

    async fn body_of(response: Response<Body>) -> Vec<u8> {
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    #[tokio::test]
    async fn a_long_answer_is_compressed_for_a_client_that_takes_gzip() {
        let text: Vec<u8> = (0..THRESHOLD * 3).map(|i| b"abcdefg, "[i % 9]).collect();

        let response = compressed(&taking_gzip(), Response::new(full(text.clone()))).await;
        assert_eq!(response.headers()[CONTENT_ENCODING], "gzip");
        assert_eq!(response.headers()[VARY], "Accept-Encoding");
        let member = body_of(response).await;
        assert!(member.len() < text.len() / 4);
        assert_eq!(gunzip(&member), text);

        // In pieces of unknown length it is the same answer.
        let streamed = Replayed {
            held: text.chunks(1000).map(Bytes::copy_from_slice).collect(),
            failed: None,
            rest: Some(crate::serve::empty()),
        };
        let response = compressed(&taking_gzip(), Response::new(streamed.boxed())).await;
        assert_eq!(response.headers()[CONTENT_ENCODING], "gzip");
        assert_eq!(gunzip(&body_of(response).await), text);

        let plain = compressed(&HeaderMap::new(), Response::new(full(text.clone()))).await;
        assert!(plain.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(body_of(plain).await, text);
    }

    struct Events(tokio::sync::mpsc::Receiver<Bytes>);

    impl hyper::body::Body for Events {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            let part = self.0.poll_recv(cx);
            part.map(|part| part.map(|part| Ok(Frame::data(part))))
        }
    }

    /// What Go's reader returns of a gzip member before it asks for more.
    fn returned_at_once(member: &[u8]) -> Vec<u8> {
        let deflated = &member[10..member.len() - 8];
        let flushed = deflated.strip_suffix(&LAST).unwrap();
        assert!(flushed.ends_with(&SYNC[1..]));
        let mut out = vec![0; BATCH * 4];
        let flags = TINFL_FLAG_HAS_MORE_INPUT | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
        let (status, read, written) =
            decompress(&mut DecompressorOxide::new(), flushed, &mut out, 0, flags);
        assert_eq!((status, read), (TINFLStatus::NeedsMoreInput, flushed.len()));
        out.truncate(written);
        out
    }

    async fn next(body: &mut Body) -> Option<Vec<u8>> {
        let frame = body.frame().await?.unwrap();
        let member = frame.into_data().unwrap();
        let content = gunzip(&member);
        assert_eq!(returned_at_once(&member), content);
        Some(content)
    }

    #[tokio::test]
    async fn events_are_sent_when_they_are_there_each_time_as_a_whole_member() {
        let (sender, receiver) = tokio::sync::mpsc::channel(64);
        let response = Response::new(Events(receiver).boxed());
        let response = compressed_stream(&taking_gzip(), response);
        assert_eq!(response.headers()[CONTENT_ENCODING], "gzip");
        let mut body = response.into_body();

        let event = Bytes::from_static(b"{\"type\":\"ADDED\"}\n");
        sender.send(event.clone()).await.unwrap();
        assert_eq!(next(&mut body).await.unwrap(), event);
        for _ in 0..3 {
            sender.send(event.clone()).await.unwrap();
        }
        assert_eq!(next(&mut body).await.unwrap(), event.repeat(3));
        // From one that is only stored to one that fills the scratch more than once.
        let mut state = 1u32;
        let noise: Vec<u8> = std::iter::repeat_with(|| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state.to_be_bytes()[0]
        })
        .take(SCRATCH * 2)
        .collect();
        for size in (STORED - 1..STORED + 2).chain(SCRATCH - 64..SCRATCH + 64) {
            let event = Bytes::copy_from_slice(&noise[..size]);
            sender.send(event.clone()).await.unwrap();
            assert_eq!(next(&mut body).await.unwrap(), event);
        }
        let large: Vec<u8> = (0..BATCH * 2).map(|i| b"abcdefg, "[i % 9]).collect();
        sender.send(large.clone().into()).await.unwrap();
        assert_eq!(next(&mut body).await.unwrap(), large);
        drop(sender);
        assert!(next(&mut body).await.is_none());
    }

    #[tokio::test]
    async fn a_short_answer_is_left_as_it_is() {
        let text = vec![b'x'; THRESHOLD - 1];
        let response = compressed(&taking_gzip(), Response::new(full(text.clone()))).await;
        assert!(response.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(response.body().size_hint().exact(), Some(text.len() as u64));
        assert_eq!(body_of(response).await, text);
    }
}
