//! A precomputed response body: its bytes, their gzip form and an entity tag, answered
//! with `304 Not Modified` to a client that already has it.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{
    ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, ETAG, IF_MODIFIED_SINCE,
    IF_NONE_MATCH, LAST_MODIFIED, VARY,
};
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use hyper::body::{Frame, SizeHint};
use miniz_oxide::deflate::core::{CompressorOxide, create_comp_flags_from_zip_params};
use miniz_oxide::deflate::stream::deflate;
use miniz_oxide::inflate::decompress_slice_iter_to_slice;
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZFlush, MZStatus};
use v8s_api::time::Time;

use crate::gzip::{crc32_step, gzip};
use crate::serve::{Body, BoxError, empty, full};

pub struct Document {
    plain: Option<Bytes>,
    gzip: Bytes,
    etag: HeaderValue,
    /// Since when this is the content, where clients are told.
    modified: Option<HeaderValue>,
}

/// The content of a gzip member written by [`gzip`].
fn gunzip(member: &[u8]) -> Option<Vec<u8>> {
    let deflated = member.get(GZIP_HEADER..member.len().checked_sub(GZIP_TRAILER)?)?;
    // The member says how long its content is: one allocation of that size, not a
    // buffer that doubles and is copied on the way.
    let length = <[u8; 4]>::try_from(member.get(member.len() - 4..)?).ok()?;
    let mut content = vec![0; usize::try_from(u32::from_le_bytes(length)).ok()?];
    let written =
        decompress_slice_iter_to_slice(&mut content, std::iter::once(deflated), false, false)
            .ok()?;
    (written == content.len()).then_some(content)
}

/// Compresses what is written to it into a gzip member, piece by piece: a document
/// that is put together from parts never exists uncompressed as a whole.
pub(crate) struct GzipWriter {
    compressor: Box<CompressorOxide>,
    member: Vec<u8>,
    scratch: Vec<u8>,
    crc: u32,
    length: u64,
    content: DefaultHasher,
}

/// Deflate effort for what is compressed while a client waits: half the work of
/// [`crate::gzip::LEVEL`] for a twentieth more bytes.
const STREAM_LEVEL: i32 = 3;

impl GzipWriter {
    pub(crate) fn new() -> Self {
        let flags = create_comp_flags_from_zip_params(STREAM_LEVEL, 0, 0);
        Self {
            compressor: Box::new(CompressorOxide::new(flags)),
            member: vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff],
            scratch: vec![0; INFLATE_CHUNK],
            crc: !0,
            length: 0,
            content: DefaultHasher::new(),
        }
    }

    fn feed(&mut self, mut input: &[u8], flush: MZFlush) -> io::Result<()> {
        loop {
            let step = deflate(&mut self.compressor, input, &mut self.scratch, flush);
            input = &input[step.bytes_consumed..];
            self.member
                .extend_from_slice(&self.scratch[..step.bytes_written]);
            let fed = flush == MZFlush::None && input.is_empty();
            match step.status {
                Ok(MZStatus::StreamEnd) => return Ok(()),
                Ok(_) if fed => return Ok(()),
                Ok(_) if step.bytes_consumed > 0 || step.bytes_written > 0 => {}
                _ => return Err(io::Error::other("compression made no progress")),
            }
        }
    }

    /// The document of everything written.
    pub(crate) fn finish(mut self) -> io::Result<Document> {
        self.feed(&[], MZFlush::Finish)?;
        self.member.extend_from_slice(&(!self.crc).to_le_bytes());
        // The length field is modulo 2^32 by definition.
        self.member
            .extend_from_slice(&(self.length as u32).to_le_bytes());
        self.member.shrink_to_fit();
        let tag = format!("\"{:016X}\"", self.content.finish());
        Ok(Document {
            gzip: self.member.into(),
            etag: HeaderValue::from_str(&tag).unwrap_or(HeaderValue::from_static("\"0\"")),
            modified: None,
            plain: None,
        })
    }
}

impl io::Write for GzipWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.crc = crc32_step(self.crc, data);
        self.length += data.len() as u64;
        self.content.write(data);
        self.feed(data, MZFlush::None)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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

/// A point in time as HTTP headers have it, such as `Tue, 05 May 1998 05:05:05 GMT`.
pub(crate) fn http_date(at: SystemTime) -> Option<HeaderValue> {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = i64::try_from(at.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    let time = Time::from_unix(seconds).to_string();
    let (date, clock) = time.trim_end_matches('Z').split_once('T')?;
    let mut date = date.split('-');
    let (year, month, day) = (date.next()?, date.next()?, date.next()?);
    let month = MONTHS.get(month.parse::<usize>().ok()?.checked_sub(1)?)?;
    let weekday = DAYS.get(usize::try_from(seconds / 86_400 % 7).ok()?)?;
    HeaderValue::try_from(format!("{weekday}, {day} {month} {year} {clock} GMT")).ok()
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
            modified: None,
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
            modified: None,
            plain: None,
        }
    }

    /// Tells clients since when this is the content.
    #[must_use]
    pub(crate) fn dated(mut self, modified: Option<HeaderValue>) -> Self {
        self.modified = modified;
        self
    }

    /// The same content in the form `convert` writes, with the same entity tag: `Vary`
    /// keeps the forms apart.
    pub(crate) fn converted(
        &self,
        convert: impl FnOnce(&[u8], &mut GzipWriter) -> io::Result<()>,
    ) -> io::Result<Self> {
        let mut form = GzipWriter::new();
        convert(&self.plain(), &mut form)?;
        Ok(Self {
            etag: self.etag.clone(),
            modified: self.modified.clone(),
            ..form.finish()?
        })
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
            modified: None,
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

    /// Whether the client says that it has this content. A date only counts without an
    /// entity tag, and when it is the one this server gave.
    pub(crate) fn known(&self, request: &HeaderMap) -> bool {
        if !request.contains_key(IF_NONE_MATCH) {
            let since = request.get(IF_MODIFIED_SINCE);
            return since.is_some() && since == self.modified.as_ref();
        }
        request.get_all(IF_NONE_MATCH).iter().any(|value| {
            value.as_bytes().split(|b| *b == b',').any(|tag| {
                let tag = tag.trim_ascii();
                tag == b"*"
                    || tag == self.etag.as_bytes()
                    || tag.strip_prefix(b"W/") == Some(self.etag.as_bytes())
            })
        })
    }

    /// The response to a GET with these request headers.
    #[must_use]
    pub fn respond(&self, request: &HeaderMap, content_type: &'static str) -> Response<Body> {
        let mut response = if self.known(request) {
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
        if let Some(modified) = &self.modified {
            headers.insert(LAST_MODIFIED, modified.clone());
        }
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
            modified: None,
            plain: None,
        };
        let body = damaged
            .respond(&HeaderMap::new(), "application/json")
            .into_body();
        assert!(body.collect().await.is_err());
    }

    #[test]
    fn a_document_written_in_pieces_is_the_member_of_its_whole() {
        use std::io::Write;

        let text: Vec<u8> = (0..200_000u32)
            .flat_map(|i| i.to_string().into_bytes())
            .collect();
        let mut writer = GzipWriter::new();
        for piece in text.chunks(7_001) {
            writer.write_all(piece).unwrap();
        }
        let document = writer.finish().unwrap();
        assert_eq!(document.plain(), text);
        let whole = gzip(&text);
        assert_eq!(
            document.gzip[document.gzip.len() - GZIP_TRAILER..],
            whole[whole.len() - GZIP_TRAILER..]
        );
        assert!(document.size() < text.len() / 2);

        let mut other = GzipWriter::new();
        other.write_all(b"{}").unwrap();
        assert_ne!(other.finish().unwrap().etag(), document.etag());
        assert_eq!(GzipWriter::new().finish().unwrap().plain(), "");
    }

    #[test]
    fn a_dated_document_is_not_sent_again_for_its_date() {
        let at = UNIX_EPOCH + std::time::Duration::from_secs(894_344_705);
        let date = http_date(at).unwrap();
        assert_eq!(date, "Tue, 05 May 1998 05:05:05 GMT");
        let document = Document::new(b"{}".to_vec()).dated(Some(date.clone()));
        let mut request = HeaderMap::new();
        let answer = document.respond(&request, "application/json");
        assert_eq!(answer.headers()[LAST_MODIFIED], date);
        request.insert(IF_MODIFIED_SINCE, date);
        let answer = document.respond(&request, "application/json");
        assert_eq!(answer.status(), StatusCode::NOT_MODIFIED);
        // The entity tag of another content decides, whatever the date.
        request.insert(IF_NONE_MATCH, HeaderValue::from_static("\"other\""));
        let answer = document.respond(&request, "application/json");
        assert_eq!(answer.status(), StatusCode::OK);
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
