//! The Kubernetes protobuf encoding of built-in types, transcoded to and from
//! the dynamic value along the schema tables.
//!
//! A body is the four bytes [`MAGIC`] followed by an envelope message that
//! carries `apiVersion` and `kind` next to the bare message of the object.
//! [`encode`] and [`decode`] work on bodies, [`encode_message`] and
//! [`decode_message`] on bare messages. [`ListEncoder`] builds a list body
//! item by item; [`watch_frame`] and [`read_frame`] are the watch stream.

mod decode;
mod encode;
mod stream;
mod weigh;
mod wire;

use serde_json::Value;

use crate::schema::Tables;

pub use decode::decode_message;
pub use encode::encode_message;
pub use stream::{ListBody, ListEncoder, read_frame, watch_frame};
pub use weigh::weight;

use wire::{LEN, Reader};

pub const CONTENT_TYPE: &str = "application/vnd.kubernetes.protobuf";

/// What every body starts with.
pub const MAGIC: [u8; 4] = *b"k8s\0";

/// Messages nested deeper than this are refused in both directions.
pub const MAX_DEPTH: usize = 100;

/// The envelope fields after the object: empty content encoding and type.
const ENVELOPE_TAIL: [u8; 4] = [0x1a, 0, 0x22, 0];

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    #[error(
        "provided data does not appear to be a protobuf message, expected prefix [107 56 115 0]"
    )]
    Magic,
    #[error("unexpected EOF")]
    Truncated,
    #[error("proto: integer overflow")]
    Overflow,
    #[error("proto: illegal tag {0}")]
    IllegalTag(u64),
    #[error("proto: illegal wireType {0}")]
    IllegalWireType(u8),
    #[error("proto: wrong wireType = {wire_type} for field {field}")]
    WireType { field: String, wire_type: u8 },
    #[error("proto: messages are nested deeper than {MAX_DEPTH} levels")]
    Depth,
    #[error("proto: more list and map elements than an input of this size may hold")]
    Elements,
    #[error("{field}: {message}")]
    Value { field: String, message: String },
    #[error("no kind \"{kind}\" is registered for version \"{api_version}\"")]
    UnknownKind { api_version: String, kind: String },
    #[error("{0} has no protobuf form")]
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    #[error("{path}: expected {expected}")]
    Type {
        path: String,
        expected: &'static str,
    },
    #[error("{path}: {message}")]
    Value { path: String, message: String },
    /// The object cannot be served as protobuf at all, as with custom
    /// resources.
    #[error("{path}: the type has no protobuf form")]
    Unsupported { path: String },
    #[error("{path}: messages are nested deeper than {MAX_DEPTH} levels")]
    Depth { path: String },
}

/// The parts of a body, borrowed from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// Empty if the sender left it out.
    pub api_version: &'a str,
    /// Empty if the sender left it out.
    pub kind: &'a str,
    /// The bare message of the object.
    pub raw: &'a [u8],
    pub content_encoding: &'a str,
    pub content_type: &'a str,
}

impl<'a> Envelope<'a> {
    /// Splits a body without decoding the object.
    ///
    /// # Errors
    ///
    /// The body does not start with [`MAGIC`] or is malformed.
    pub fn parse(body: &'a [u8]) -> Result<Self, DecodeError> {
        let message = body.strip_prefix(&MAGIC).ok_or(DecodeError::Magic)?;
        let mut envelope = Self {
            api_version: "",
            kind: "",
            raw: &[],
            content_encoding: "",
            content_type: "",
        };
        let mut reader = Reader::new(message);
        while !reader.is_empty() {
            match reader.key()? {
                (1, LEN) => {
                    let mut type_meta = Reader::new(reader.bytes()?);
                    while !type_meta.is_empty() {
                        match type_meta.key()? {
                            (1, LEN) => envelope.api_version = text(&mut type_meta, "apiVersion")?,
                            (2, LEN) => envelope.kind = text(&mut type_meta, "kind")?,
                            (1, other) => return Err(wire_type("apiVersion", other)),
                            (2, other) => return Err(wire_type("kind", other)),
                            (_, other) => type_meta.skip(other)?,
                        }
                    }
                }
                (2, LEN) => envelope.raw = reader.bytes()?,
                (3, LEN) => envelope.content_encoding = text(&mut reader, "contentEncoding")?,
                (4, LEN) => envelope.content_type = text(&mut reader, "contentType")?,
                (1, other) => return Err(wire_type("typeMeta", other)),
                (2, other) => return Err(wire_type("raw", other)),
                (3, other) => return Err(wire_type("contentEncoding", other)),
                (4, other) => return Err(wire_type("contentType", other)),
                (_, other) => reader.skip(other)?,
            }
        }
        Ok(envelope)
    }

    /// Appends the envelope of an object whose bare message `write` appends.
    fn write<E>(
        out: &mut Vec<u8>,
        api_version: &str,
        kind: &str,
        write: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    ) -> Result<(), E> {
        Self::write_head(out, api_version, kind);
        wire::put_key(out, 2, LEN);
        wire::nested(out, write)?;
        out.extend_from_slice(&ENVELOPE_TAIL);
        Ok(())
    }

    /// Appends the magic and the type information.
    fn write_head(out: &mut Vec<u8>, api_version: &str, kind: &str) {
        out.extend_from_slice(&MAGIC);
        wire::put_key(out, 1, LEN);
        wire::put_varint(
            out,
            (wire::bytes_len(api_version.len()) + wire::bytes_len(kind.len())) as u64,
        );
        wire::put_bytes(out, 1, api_version.as_bytes());
        wire::put_bytes(out, 2, kind.as_bytes());
    }
}

fn text<'a>(reader: &mut Reader<'a>, field: &str) -> Result<&'a str, DecodeError> {
    str::from_utf8(reader.bytes()?).map_err(|_| DecodeError::Value {
        field: field.to_owned(),
        message: "invalid UTF-8".to_owned(),
    })
}

fn wire_type(field: &str, wire_type: u8) -> DecodeError {
    DecodeError::WireType {
        field: field.to_owned(),
        wire_type,
    }
}

/// An encoded body or message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoded {
    pub bytes: Vec<u8>,
    /// Paths of the fields that the schema does not know and that were
    /// therefore left out.
    pub dropped: Vec<String>,
}

/// The body for an object, with `apiVersion` and `kind` taken from it.
///
/// # Errors
///
/// A value does not have the type its schema declares, or the type has no
/// protobuf form.
pub fn encode(object: &Value, schema: crate::schema::Schema<'_>) -> Result<Encoded, EncodeError> {
    let type_of = |key| object.get(key).and_then(Value::as_str).unwrap_or_default();
    let mut bytes = Vec::with_capacity(512);
    let mut dropped = Vec::new();
    Envelope::write(&mut bytes, type_of("apiVersion"), type_of("kind"), |out| {
        dropped = encode_message(object, schema, out)?;
        Ok(())
    })?;
    Ok(Encoded { bytes, dropped })
}

/// The object in a body, of whatever kind the body names, with `apiVersion`
/// and `kind` set from the envelope.
///
/// # Errors
///
/// The body is malformed, names no kind in `tables`, or holds a value that
/// has no JSON form.
pub fn decode(body: &[u8], tables: &Tables) -> Result<Value, DecodeError> {
    let budget = decode::Budget::of(body.len());
    decode::body(body, tables, decode::Bounds::new(&budget))
}
