//! The accepting side of a WebSocket connection (RFC 6455): the opening handshake and
//! the framing, without extensions. Messages are not reassembled: a reader gets the
//! pieces of a message as they arrive and never holds more than one block of it.

use std::io;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{BufMut, Bytes, BytesMut};
use http::HeaderMap;
use http::header::{
    CONNECTION, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_PROTOCOL, SEC_WEBSOCKET_VERSION, UPGRADE,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Payload handed to the reader at a time.
pub(crate) const BLOCK: usize = 16 * 1024;

const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

pub(crate) const CLOSE_NORMAL: u16 = 1000;

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("WebSocket connection: {0}")]
    Io(#[from] io::Error),
    #[error("WebSocket protocol violation: {0}")]
    Protocol(&'static str),
}

/// Whether the comma-separated values of header `name` include `token`.
pub(crate) fn has_token(headers: &HeaderMap, name: &http::HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case(token))
}

pub(crate) fn is_upgrade(headers: &HeaderMap, protocol: &str) -> bool {
    has_token(headers, &CONNECTION, "upgrade") && has_token(headers, &UPGRADE, protocol)
}

/// The subprotocols a client offers, in its order of preference.
pub(crate) fn offered_protocols(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all(SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .filter(|protocol| !protocol.is_empty())
}

/// The `Sec-WebSocket-Accept` value that answers a version 13 opening handshake, or
/// what is wrong with the request.
pub(crate) fn accept_key(headers: &HeaderMap) -> Result<String, &'static str> {
    if !is_upgrade(headers, "websocket") {
        return Err("not a WebSocket upgrade");
    }
    if headers
        .get(SEC_WEBSOCKET_VERSION)
        .is_none_or(|version| version.as_bytes() != b"13")
    {
        return Err("unsupported WebSocket version");
    }
    let key = headers
        .get(SEC_WEBSOCKET_KEY)
        .map(|key| key.as_bytes().trim_ascii())
        .filter(|key| STANDARD.decode(key).is_ok_and(|nonce| nonce.len() == 16))
        .ok_or("missing or malformed Sec-WebSocket-Key")?;
    let mut input = Vec::with_capacity(key.len() + GUID.len());
    input.extend_from_slice(key);
    input.extend_from_slice(GUID);
    Ok(STANDARD.encode(v8s_crypto::digest::sha1(&input)))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Incoming {
    /// A piece of a data message. `start` and `end` mark the first and the last piece.
    Data {
        binary: bool,
        start: bool,
        end: bool,
        data: Bytes,
    },
    Ping(Bytes),
    Pong,
    Close(Option<u16>),
}

/// Reads the frames a client sends.
#[derive(Debug)]
pub(crate) struct Reader<R> {
    io: R,
    /// Payload of the current data frame not yet handed out.
    remaining: u64,
    mask: [u8; 4],
    mask_at: usize,
    frame_ends_message: bool,
    piece_starts_message: bool,
    in_message: bool,
    binary: bool,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub(crate) fn new(io: R) -> Self {
        Self {
            io,
            remaining: 0,
            mask: [0; 4],
            mask_at: 0,
            frame_ends_message: false,
            piece_starts_message: false,
            in_message: false,
            binary: false,
        }
    }

    async fn payload(&mut self, len: usize) -> io::Result<Bytes> {
        let mut data = BytesMut::zeroed(len);
        self.io.read_exact(&mut data).await?;
        for byte in &mut data[..] {
            *byte ^= self.mask[self.mask_at % 4];
            self.mask_at += 1;
        }
        Ok(data.freeze())
    }

    async fn piece(&mut self) -> Result<Incoming, Error> {
        let len = self.remaining.min(BLOCK as u64) as usize;
        let data = self.payload(len).await?;
        self.remaining -= len as u64;
        let end = self.remaining == 0 && self.frame_ends_message;
        if end {
            self.in_message = false;
        }
        Ok(Incoming::Data {
            binary: self.binary,
            start: std::mem::take(&mut self.piece_starts_message),
            end,
            data,
        })
    }

    /// The next piece of a message or control frame. Not cancel safe.
    pub(crate) async fn next(&mut self) -> Result<Incoming, Error> {
        if self.remaining > 0 {
            return self.piece().await;
        }
        let mut head = [0; 2];
        self.io.read_exact(&mut head).await?;
        let fin = head[0] & 0x80 != 0;
        let opcode = head[0] & 0x0f;
        if head[0] & 0x70 != 0 {
            return Err(Error::Protocol("reserved bits set"));
        }
        if head[1] & 0x80 == 0 {
            return Err(Error::Protocol("client frame is not masked"));
        }
        let len = match head[1] & 0x7f {
            126 => u64::from(self.io.read_u16().await?),
            127 => self.io.read_u64().await?,
            len => u64::from(len),
        };
        self.io.read_exact(&mut self.mask).await?;
        self.mask_at = 0;
        if opcode >= OP_CLOSE {
            if !fin || len > 125 {
                return Err(Error::Protocol("fragmented or oversized control frame"));
            }
            let payload = self.payload(len as usize).await?;
            return match opcode {
                OP_PING => Ok(Incoming::Ping(payload)),
                OP_PONG => Ok(Incoming::Pong),
                OP_CLOSE => Ok(Incoming::Close(
                    payload
                        .get(..2)
                        .map(|code| u16::from_be_bytes([code[0], code[1]])),
                )),
                _ => Err(Error::Protocol("unknown control frame")),
            };
        }
        match (opcode, self.in_message) {
            (OP_TEXT | OP_BINARY, false) => {
                self.binary = opcode == OP_BINARY;
                self.piece_starts_message = true;
            }
            (OP_CONTINUATION, true) => {}
            (OP_CONTINUATION, false) => return Err(Error::Protocol("continuation of nothing")),
            (OP_TEXT | OP_BINARY, true) => {
                return Err(Error::Protocol("message inside a message"));
            }
            _ => return Err(Error::Protocol("unknown data frame")),
        }
        self.in_message = true;
        self.frame_ends_message = fin;
        self.remaining = len;
        self.piece().await
    }
}

fn head(out: &mut BytesMut, opcode: u8, len: usize) {
    out.put_u8(0x80 | opcode);
    match len {
        0..126 => out.put_u8(len as u8),
        126..=0xffff => {
            out.put_u8(126);
            out.put_u16(len as u16);
        }
        _ => {
            out.put_u8(127);
            out.put_u64(len as u64);
        }
    }
}

/// Starts a binary message of `len` bytes; the caller writes the payload after it.
pub(crate) fn binary_head(out: &mut BytesMut, len: usize) {
    head(out, OP_BINARY, len);
}

pub(crate) fn pong(out: &mut BytesMut, payload: &[u8]) {
    head(out, OP_PONG, payload.len());
    out.put_slice(payload);
}

pub(crate) fn close(out: &mut BytesMut, code: u16) {
    head(out, OP_CLOSE, 2);
    out.put_u16(code);
}
