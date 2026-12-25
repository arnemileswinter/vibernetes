use bytes::{BufMut, BytesMut};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::inflate::core::inflate_flags::{
    TINFL_FLAG_HAS_MORE_INPUT, TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
};
use miniz_oxide::inflate::core::{DecompressorOxide, decompress};

use super::dictionary::{DICTIONARY, DICTIONARY_ADLER32};
use super::frame::FrameError;

/// Name and value pairs of one header block. Names are lower case on the wire.
pub type Headers = Vec<(String, String)>;

/// Decompressed size of one header block that a peer may send.
pub const MAX_HEADER_BLOCK: usize = 4 * 1024;

const WINDOW: usize = 32 * 1024;
/// A deflate stream with the preset dictionary flag: 32 KiB window, FDICT.
const ZLIB_HEADER: [u8; 2] = [0x78, 0xbb];
/// An empty stored block, which is what a sync flush leaves in the stream.
const SYNC_MARKER: [u8; 5] = [0x00, 0x00, 0x00, 0xff, 0xff];

/// Writes header blocks as stored deflate blocks. A stored block needs no compressor and
/// no history, and every inflater reads it; the blocks are a few dozen bytes each.
#[derive(Debug, Default)]
pub struct Deflater {
    started: bool,
}

impl Deflater {
    pub fn write(&mut self, headers: &[(&str, &str)], out: &mut BytesMut) {
        if !self.started {
            self.started = true;
            out.put_slice(&ZLIB_HEADER);
            out.put_u32(DICTIONARY_ADLER32);
        }
        let mut block = BytesMut::new();
        block.put_u32(headers.len() as u32);
        for (name, value) in headers {
            block.put_u32(name.len() as u32);
            block.put_slice(name.as_bytes());
            block.put_u32(value.len() as u32);
            block.put_slice(value.as_bytes());
        }
        for chunk in block.chunks(usize::from(u16::MAX)) {
            let len = chunk.len() as u16;
            out.put_u8(0);
            out.put_u16_le(len);
            out.put_u16_le(!len);
            out.put_slice(chunk);
        }
        out.put_slice(&SYNC_MARKER);
    }
}

/// Reads the header blocks of one connection, which share one deflate stream. The output
/// buffer starts with the dictionary so that matches can reach into it, and keeps the
/// last window of what was decompressed.
pub struct Inflater {
    state: Box<DecompressorOxide>,
    started: bool,
    out: Vec<u8>,
    pos: usize,
}

impl std::fmt::Debug for Inflater {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inflater").finish_non_exhaustive()
    }
}

impl Default for Inflater {
    fn default() -> Self {
        Self {
            state: Box::default(),
            started: false,
            out: Vec::new(),
            pos: 0,
        }
    }
}

impl Inflater {
    pub fn read(&mut self, mut input: &[u8]) -> Result<Headers, FrameError> {
        if !self.started {
            let Some((prefix, rest)) = input.split_at_checked(6) else {
                return Err(FrameError::Compression);
            };
            let check = u16::from_be_bytes([prefix[0], prefix[1]]);
            let dictionary = u32::from_be_bytes([prefix[2], prefix[3], prefix[4], prefix[5]]);
            if prefix[0] & 0x0f != 8
                || prefix[1] & 0x20 == 0
                || check % 31 != 0
                || dictionary != DICTIONARY_ADLER32
            {
                return Err(FrameError::Compression);
            }
            self.started = true;
            self.out = DICTIONARY.to_vec();
            self.pos = DICTIONARY.len();
            input = rest;
        }
        if self.pos > WINDOW {
            self.out.copy_within(self.pos - WINDOW..self.pos, 0);
            self.pos = WINDOW;
        }
        // Grown as history accumulates, up to one window and one block.
        self.out.resize(self.pos + MAX_HEADER_BLOCK, 0);
        let start = self.pos;
        let (status, consumed, written) = decompress(
            &mut self.state,
            input,
            &mut self.out,
            self.pos,
            TINFL_FLAG_HAS_MORE_INPUT | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        // A block that ends in a sync flush leaves the inflater waiting for the next one.
        if status != TINFLStatus::NeedsMoreInput || consumed != input.len() {
            return Err(FrameError::Compression);
        }
        self.pos += written;
        parse(&self.out[start..self.pos])
    }
}

fn parse(mut block: &[u8]) -> Result<Headers, FrameError> {
    let count = take_u32(&mut block)? as usize;
    // Every pair takes at least eight bytes of the block.
    if count > block.len() / 8 {
        return Err(FrameError::Headers);
    }
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        let name = take_string(&mut block)?;
        let value = take_string(&mut block)?;
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(FrameError::Headers);
        }
        headers.push((name, value));
    }
    if !block.is_empty() {
        return Err(FrameError::Headers);
    }
    Ok(headers)
}

fn take_u32(block: &mut &[u8]) -> Result<u32, FrameError> {
    let (head, rest) = block.split_at_checked(4).ok_or(FrameError::Headers)?;
    *block = rest;
    Ok(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
}

fn take_string(block: &mut &[u8]) -> Result<String, FrameError> {
    let len = take_u32(block)? as usize;
    let (head, rest) = block.split_at_checked(len).ok_or(FrameError::Headers)?;
    *block = rest;
    String::from_utf8(head.to_vec()).map_err(|_| FrameError::Headers)
}
