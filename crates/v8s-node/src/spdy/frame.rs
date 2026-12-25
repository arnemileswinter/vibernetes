use bytes::{BufMut, BytesMut};
use thiserror::Error;

use super::headers::{Deflater, Headers, Inflater};

pub const VERSION: u16 = 3;
pub const HEADER_LEN: usize = 8;
pub const FLAG_FIN: u8 = 0x01;
/// Largest payload of a control frame that is read; larger ones end the connection.
pub const MAX_CONTROL_PAYLOAD: usize = 16 * 1024;
/// Largest payload the 24-bit length field can announce.
pub const MAX_PAYLOAD: usize = (1 << 24) - 1;

const TYPE_SYN_STREAM: u16 = 1;
const TYPE_SYN_REPLY: u16 = 2;
const TYPE_RST_STREAM: u16 = 3;
const TYPE_SETTINGS: u16 = 4;
const TYPE_PING: u16 = 6;
const TYPE_GOAWAY: u16 = 7;
const TYPE_HEADERS: u16 = 8;
const TYPE_WINDOW_UPDATE: u16 = 9;

pub const RST_PROTOCOL_ERROR: u32 = 1;
pub const RST_REFUSED_STREAM: u32 = 3;
pub const RST_CANCEL: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FrameError {
    #[error("unsupported SPDY version {0}")]
    Version(u16),
    #[error("control frame of {0} bytes exceeds the limit")]
    TooLarge(usize),
    #[error("malformed control frame")]
    Malformed,
    #[error("header block does not decompress")]
    Compression,
    #[error("malformed header block")]
    Headers,
}

/// The first eight bytes of every frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Head {
    Control { kind: u16, flags: u8, len: usize },
    Data { stream: u32, flags: u8, len: usize },
}

impl Head {
    pub fn parse(bytes: [u8; HEADER_LEN]) -> Result<Self, FrameError> {
        let word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let flags = bytes[4];
        let len = usize::from(bytes[5]) << 16 | usize::from(bytes[6]) << 8 | usize::from(bytes[7]);
        if word & 0x8000_0000 == 0 {
            return Ok(Self::Data {
                stream: word,
                flags,
                len,
            });
        }
        let version = (word >> 16) as u16 & 0x7fff;
        if version != VERSION {
            return Err(FrameError::Version(version));
        }
        if len > MAX_CONTROL_PAYLOAD {
            return Err(FrameError::TooLarge(len));
        }
        Ok(Self::Control {
            kind: word as u16,
            flags,
            len,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    SynStream {
        stream: u32,
        fin: bool,
        headers: Headers,
    },
    SynReply {
        stream: u32,
        fin: bool,
        headers: Headers,
    },
    RstStream {
        stream: u32,
        status: u32,
    },
    Settings,
    Ping(u32),
    GoAway {
        last_good_stream: u32,
        status: u32,
    },
    Headers {
        stream: u32,
        fin: bool,
        headers: Headers,
    },
    WindowUpdate {
        stream: u32,
        delta: u32,
    },
    /// A type this implementation does not know; the specification says to ignore it.
    Unknown,
}

fn stream_id(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & 0x7fff_ffff
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Decodes the payload of a control frame. Header blocks must pass through `inflater` in
/// the order they arrive, whatever stream they belong to.
pub fn parse_control(
    kind: u16,
    flags: u8,
    payload: &[u8],
    inflater: &mut Inflater,
) -> Result<Control, FrameError> {
    let fin = flags & FLAG_FIN != 0;
    let at_least = |n: usize| {
        if payload.len() < n {
            Err(FrameError::Malformed)
        } else {
            Ok(())
        }
    };
    let exactly = |n: usize| {
        if payload.len() == n {
            Ok(())
        } else {
            Err(FrameError::Malformed)
        }
    };
    Ok(match kind {
        TYPE_SYN_STREAM => {
            at_least(10)?;
            Control::SynStream {
                stream: stream_id(payload),
                fin,
                headers: inflater.read(&payload[10..])?,
            }
        }
        TYPE_SYN_REPLY => {
            at_least(4)?;
            Control::SynReply {
                stream: stream_id(payload),
                fin,
                headers: inflater.read(&payload[4..])?,
            }
        }
        TYPE_HEADERS => {
            at_least(4)?;
            Control::Headers {
                stream: stream_id(payload),
                fin,
                headers: inflater.read(&payload[4..])?,
            }
        }
        TYPE_RST_STREAM => {
            exactly(8)?;
            Control::RstStream {
                stream: stream_id(payload),
                status: word(&payload[4..]),
            }
        }
        TYPE_SETTINGS => {
            at_least(4)?;
            let entries = word(payload) as usize;
            if entries.checked_mul(8) != Some(payload.len() - 4) {
                return Err(FrameError::Malformed);
            }
            Control::Settings
        }
        TYPE_PING => {
            exactly(4)?;
            Control::Ping(word(payload))
        }
        TYPE_GOAWAY => {
            exactly(8)?;
            Control::GoAway {
                last_good_stream: stream_id(payload),
                status: word(&payload[4..]),
            }
        }
        TYPE_WINDOW_UPDATE => {
            exactly(8)?;
            Control::WindowUpdate {
                stream: stream_id(payload),
                delta: word(&payload[4..]) & 0x7fff_ffff,
            }
        }
        _ => Control::Unknown,
    })
}

fn control_head(out: &mut BytesMut, kind: u16, flags: u8, len: usize) {
    out.put_u16(0x8000 | VERSION);
    out.put_u16(kind);
    out.put_u32(u32::from(flags) << 24 | len as u32);
}

fn fin_flag(fin: bool) -> u8 {
    if fin { FLAG_FIN } else { 0 }
}

pub fn encode_syn_stream(
    out: &mut BytesMut,
    deflater: &mut Deflater,
    stream: u32,
    headers: &[(&str, &str)],
) {
    let mut block = BytesMut::new();
    deflater.write(headers, &mut block);
    control_head(out, TYPE_SYN_STREAM, 0, 10 + block.len());
    out.put_u32(stream);
    // No associated stream, priority 0, slot 0.
    out.put_slice(&[0; 6]);
    out.put_slice(&block);
}

#[cfg(test)]
pub fn encode_syn_reply(
    out: &mut BytesMut,
    deflater: &mut Deflater,
    stream: u32,
    headers: &[(&str, &str)],
) {
    let mut block = BytesMut::new();
    deflater.write(headers, &mut block);
    control_head(out, TYPE_SYN_REPLY, 0, 4 + block.len());
    out.put_u32(stream);
    out.put_slice(&block);
}

pub fn encode_rst_stream(out: &mut BytesMut, stream: u32, status: u32) {
    control_head(out, TYPE_RST_STREAM, 0, 8);
    out.put_u32(stream);
    out.put_u32(status);
}

pub fn encode_ping(out: &mut BytesMut, id: u32) {
    control_head(out, TYPE_PING, 0, 4);
    out.put_u32(id);
}

pub fn encode_goaway(out: &mut BytesMut, last_good_stream: u32) {
    control_head(out, TYPE_GOAWAY, 0, 8);
    out.put_u32(last_good_stream);
    out.put_u32(0);
}

pub fn encode_window_update(out: &mut BytesMut, stream: u32, delta: u32) {
    control_head(out, TYPE_WINDOW_UPDATE, 0, 8);
    out.put_u32(stream);
    out.put_u32(delta);
}

/// The head of a data frame; `len` bytes of payload follow it.
pub fn encode_data_head(out: &mut BytesMut, stream: u32, fin: bool, len: usize) {
    debug_assert!(len <= MAX_PAYLOAD);
    out.put_u32(stream);
    out.put_u32(u32::from(fin_flag(fin)) << 24 | len as u32);
}
