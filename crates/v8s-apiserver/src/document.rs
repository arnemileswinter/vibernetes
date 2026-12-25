//! A precomputed response body: its bytes, their gzip form and an entity tag, answered
//! with `304 Not Modified` to a client that already has it.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, ETAG, IF_NONE_MATCH, VARY,
};
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use hyper::body::{Frame, SizeHint};
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};

use crate::gzip::gzip;
use crate::serve::{Body, BoxError, empty, full};

pub struct Document {
    plain: Option<Bytes>,
    gzip: Bytes,
    etag: HeaderValue,
}

/// The content of a gzip member written by [`gzip`].
fn gunzip(member: &[u8]) -> Option<Vec<u8>> {
    let deflated = member.get(10..member.len().checked_sub(8)?)?;
    miniz_oxide::inflate::decompress_to_vec(deflated).ok()
}

/// The gzip header [`gzip`] writes, and the checksum and length after the content.
const GZIP_HEADER: usize = 10;
const GZIP_TRAILER: usize = 8;
/// Content handed on per step of [`Inflating`].
const INFLATE_CHUNK: usize = 64 * 1024;

/// The content of a gzip member as a body that is decompressed while it is sent: a
/// client that takes a large document uncompressed costs one chunk, not the document.
struct Inflating {
    member: Bytes,
    /// Where the compressed content goes on.
    at: usize,
    /// Content still to come, from the member's length field.
    left: u64,
    state: Box<InflateState>,
    done: bool,
}

impl Inflating {
    fn new(member: Bytes) -> Self {
        let length = member
            .len()
            .checked_sub(4)
            .and_then(|at| member.get(at..))
            .and_then(|field| <[u8; 4]>::try_from(field).ok())
            .map_or(0, u32::from_le_bytes);
        Self {
            done: member.len() < GZIP_HEADER + GZIP_TRAILER,
            member,
            at: GZIP_HEADER,
            left: u64::from(length),
            state: InflateState::new_boxed(DataFormat::Raw),
        }
    }
}

impl hyper::body::Body for Inflating {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if this.done {
            return Poll::Ready(None);
        }
        let end = this.member.len() - GZIP_TRAILER;
        let mut chunk = vec![0; INFLATE_CHUNK];
        let step = inflate(
            &mut this.state,
            &this.member[this.at..end],
            &mut chunk,
            MZFlush::None,
        );
        this.at += step.bytes_consumed;
        chunk.truncate(step.bytes_written);
        this.left = this.left.saturating_sub(step.bytes_written as u64);
        match step.status {
            Ok(MZStatus::StreamEnd) => this.done = true,
            Ok(_) if !chunk.is_empty() => {}
            _ => {
                this.done = true;
                return Poll::Ready(Some(Err("the stored document is damaged".into())));
            }
        }
        if chunk.is_empty() {
            return Poll::Ready(None);
        }
        Poll::Ready(Some(Ok(Frame::data(chunk.into()))))
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

fn etag_of(data: &[u8]) -> HeaderValue {
    let mut hasher = DefaultHasher::new();
    data.hash(&mut hasher);
    let tag = format!("\"{:016X}\"", hasher.finish());
    HeaderValue::from_str(&tag).unwrap_or(HeaderValue::from_static("\"0\""))
}

pub(crate) fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers.get_all(ACCEPT_ENCODING).iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',')
                .any(|coding| coding.split(';').next().is_some_and(|c| c.trim() == "gzip"))
        })
    })
}

impl Document {
    /// Keeps both forms; for documents small enough that the plain copy does not matter.
    #[must_use]
    pub fn new(json: Vec<u8>) -> Self {
        Self {
            gzip: gzip(&json).into(),
            etag: etag_of(&json),
            plain: Some(json.into()),
        }
    }

    /// Keeps only the compressed form; for documents that are large and rarely wanted
    /// uncompressed.
    #[must_use]
    pub fn compressed(json: &[u8]) -> Self {
        Self {
            gzip: gzip(json).into(),
            etag: etag_of(json),
            plain: None,
        }
    }

    /// The bytes this document holds on to.
    #[must_use]
    pub fn size(&self) -> usize {
        self.gzip.len() + self.plain.as_ref().map_or(0, Bytes::len)
    }

    /// Wraps content that was compressed at build time. `hash` identifies the content.
    #[must_use]
    pub fn from_gzip(member: &'static [u8], hash: &'static str) -> Self {
        Self {
            gzip: Bytes::from_static(member),
            etag: HeaderValue::from_str(&format!("\"{hash}\""))
                .unwrap_or(HeaderValue::from_static("\"0\"")),
            plain: None,
        }
    }

    /// Identifies the content.
    #[must_use]
    pub fn etag(&self) -> &HeaderValue {
        &self.etag
    }

    #[must_use]
    pub fn plain(&self) -> Bytes {
        match &self.plain {
            Some(plain) => plain.clone(),
            None => gunzip(&self.gzip).unwrap_or_default().into(),
        }
    }

    /// The response to a GET with these request headers.
    #[must_use]
    pub fn respond(&self, request: &HeaderMap, content_type: &'static str) -> Response<Body> {
        let unchanged = request.get_all(IF_NONE_MATCH).iter().any(|value| {
            value.as_bytes().split(|b| *b == b',').any(|tag| {
                let tag = tag.trim_ascii();
                tag == self.etag.as_bytes() || tag.strip_prefix(b"W/") == Some(self.etag.as_bytes())
            })
        });
        let mut response = if unchanged {
            let mut response = Response::new(empty());
            *response.status_mut() = StatusCode::NOT_MODIFIED;
            response
        } else if accepts_gzip(request) {
            let mut response = Response::new(full(self.gzip.clone()));
            response
                .headers_mut()
                .insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            response
        } else {
            Response::new(match &self.plain {
                Some(plain) => full(plain.clone()),
                None => BoxBody::new(Inflating::new(self.gzip.clone())),
            })
        };
        let headers = response.headers_mut();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        headers.insert(ETAG, self.etag.clone());
        headers.insert(VARY, HeaderValue::from_static("Accept, Accept-Encoding"));
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("public"));
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gzip_round_trips() {
        let text = b"{\"kind\":\"APIVersions\"}".repeat(50);
        let member = gzip(&text);
        assert!(member.len() < text.len());
        assert_eq!(gunzip(&member).unwrap(), text);
    }

    #[tokio::test]
    async fn a_compressed_document_is_inflated_while_it_is_sent() {
        use http_body_util::BodyExt;

        let text: Vec<u8> = (0..300_000u32)
            .flat_map(|i| i.to_string().into_bytes())
            .collect();
        let document = Document::compressed(&text);
        let mut body = document
            .respond(&HeaderMap::new(), "application/json")
            .into_body();
        assert_eq!(
            hyper::body::Body::size_hint(&body).exact(),
            Some(text.len() as u64)
        );
        let (mut received, mut frames) = (Vec::new(), 0);
        while let Some(frame) = body.frame().await {
            let data = frame.unwrap().into_data().unwrap();
            assert!(data.len() <= INFLATE_CHUNK);
            received.extend_from_slice(&data);
            frames += 1;
        }
        assert_eq!(received, text);
        assert!(frames > text.len() / INFLATE_CHUNK);

        let mut damaged = gzip(&text);
        damaged.truncate(damaged.len() / 2);
        let damaged = Document {
            gzip: damaged.into(),
            etag: HeaderValue::from_static("\"0\""),
            plain: None,
        };
        let body = damaged
            .respond(&HeaderMap::new(), "application/json")
            .into_body();
        assert!(body.collect().await.is_err());
    }

    #[test]
    fn answers_by_encoding_and_entity_tag() {
        let document = Document::new(b"{}".to_vec());
        let mut request = HeaderMap::new();
        let plain = document.respond(&request, "application/json");
        assert_eq!(plain.status(), StatusCode::OK);
        assert!(plain.headers().get(CONTENT_ENCODING).is_none());
        let etag = plain.headers()[ETAG].clone();

        request.insert(ACCEPT_ENCODING, HeaderValue::from_static("br, gzip;q=0.5"));
        let zipped = document.respond(&request, "application/json");
        assert_eq!(zipped.headers()[CONTENT_ENCODING], "gzip");

        request.insert(IF_NONE_MATCH, etag);
        let cached = document.respond(&request, "application/json");
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
    }
}
