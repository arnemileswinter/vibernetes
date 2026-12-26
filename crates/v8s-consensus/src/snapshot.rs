//! A state image as one file: what a server exports for backup and what a
//! new cluster is restored from. The image bytes are the state machine's
//! own; values it keeps sealed are sealed in the file.
//!
//! Layout: magic, format version, the log position with its checksum, then
//! chunks of `length, bytes, checksum`, closed by a zero length and the
//! image's total length and checksum.

use std::io::{Read, Write};

use bytes::Bytes;

use crate::entry::SnapshotMeta;
use crate::machine::{MachineError, SnapshotSink, SnapshotSource};
use crate::wire::{Reader, WireError, Writer, crc32c};

const MAGIC: &[u8; 8] = b"v8s-snap";
const VERSION: u32 = 2;
const CHUNK: usize = 256 << 10;
/// Largest chunk and largest header a reader accepts.
const MAX_CHUNK: u32 = 4 << 20;

#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error("snapshot file: {0}")]
    Io(#[from] std::io::Error),
    #[error("not a snapshot file")]
    Magic,
    #[error(
        "the snapshot is in format {0}, written by another version of vibernetes; this one reads \
         format {VERSION} and nothing else"
    )]
    Version(u32),
    #[error("snapshot file is damaged: {0}")]
    Damaged(#[from] WireError),
    #[error(transparent)]
    Machine(#[from] MachineError),
}

/// Writes the image `source` yields, taken at `meta`, and returns its length.
pub fn write(
    out: &mut dyn Write,
    meta: &SnapshotMeta,
    source: &mut dyn SnapshotSource,
) -> Result<u64, SnapshotError> {
    let mut header = Writer::default();
    meta.encode_place(&mut header);
    let mut head = Writer::default();
    head.0.extend_from_slice(MAGIC);
    head.u32(VERSION);
    head.bytes(&header.0);
    head.u32(crc32c(0, &header.0));
    out.write_all(&head.0)?;
    let (mut total, mut sum) = (0u64, 0u32);
    while let Some(chunk) = source.read(CHUNK)? {
        if chunk.is_empty() {
            continue;
        }
        out.write_all(&u32::try_from(chunk.len()).unwrap_or(u32::MAX).to_le_bytes())?;
        out.write_all(&chunk)?;
        out.write_all(&crc32c(0, &chunk).to_le_bytes())?;
        total += chunk.len() as u64;
        sum = crc32c(sum, &chunk);
    }
    let mut tail = Writer::default();
    tail.u32(0);
    tail.u64(total);
    tail.u32(sum);
    out.write_all(&tail.0)?;
    out.flush()?;
    Ok(total)
}

fn take(input: &mut dyn Read, len: usize) -> Result<Reader, SnapshotError> {
    let mut raw = vec![0; len];
    input.read_exact(&mut raw).map_err(|e| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => SnapshotError::Damaged(WireError::Truncated),
        _ => SnapshotError::Io(e),
    })?;
    Ok(Reader(raw.into()))
}

fn bounded(len: u32) -> Result<usize, SnapshotError> {
    if len > MAX_CHUNK {
        return Err(WireError::Invalid("chunk length").into());
    }
    Ok(len as usize)
}

/// Feeds the image in `input` to `sink` and returns its log position. The
/// image is complete and undamaged only if this returns `Ok`; install
/// nothing otherwise.
pub fn read(
    input: &mut dyn Read,
    sink: &mut dyn SnapshotSink,
) -> Result<SnapshotMeta, SnapshotError> {
    let mut head = take(input, 16)?;
    if head.0.split_to(8)[..] != MAGIC[..] {
        return Err(SnapshotError::Magic);
    }
    let version = head.u32()?;
    if version != VERSION {
        return Err(SnapshotError::Version(version));
    }
    let header = take(input, bounded(head.u32()?)?)?.0;
    if take(input, 4)?.u32()? != crc32c(0, &header) {
        return Err(WireError::Checksum.into());
    }
    let mut header = Reader(header);
    let meta = SnapshotMeta::decode_place(&mut header)?;
    header.end()?;
    let (mut total, mut sum) = (0u64, 0u32);
    loop {
        let len = bounded(take(input, 4)?.u32()?)?;
        if len == 0 {
            break;
        }
        let chunk: Bytes = take(input, len)?.0;
        if take(input, 4)?.u32()? != crc32c(0, &chunk) {
            return Err(WireError::Checksum.into());
        }
        total += len as u64;
        sum = crc32c(sum, &chunk);
        sink.write(chunk)?;
    }
    let mut tail = take(input, 12)?;
    if (tail.u64()?, tail.u32()?) != (total, sum) {
        return Err(WireError::Checksum.into());
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::{Digest, Membership};

    struct Image(Bytes);

    impl SnapshotSource for Image {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }

        fn read(&mut self, max_bytes: usize) -> Result<Option<Bytes>, MachineError> {
            let take = max_bytes.min(self.0.len());
            Ok((take > 0).then(|| self.0.split_to(take)))
        }
    }

    #[derive(Default)]
    struct Staged(Vec<u8>);

    impl SnapshotSink for Staged {
        fn write(&mut self, chunk: Bytes) -> Result<(), MachineError> {
            self.0.extend_from_slice(&chunk);
            Ok(())
        }
    }

    fn file(image: &[u8]) -> (SnapshotMeta, Vec<u8>) {
        let meta = SnapshotMeta {
            index: 42,
            term: 7,
            state: Digest::default(),
            origin: Digest::default(),
            terms: Vec::new(),
            membership: Membership::single(9, "s:6444".into(), crate::entry::KeyPin([5; 48])),
        };
        let mut out = Vec::new();
        let len = write(&mut out, &meta, &mut Image(Bytes::copy_from_slice(image))).unwrap();
        assert_eq!(len, image.len() as u64);
        (meta, out)
    }

    #[test]
    fn an_image_round_trips_in_chunks() {
        let image: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
        let (meta, out) = file(&image);
        let mut staged = Staged::default();
        assert_eq!(read(&mut &out[..], &mut staged).unwrap(), meta);
        assert_eq!(staged.0, image);
        let (_, empty) = file(&[]);
        assert_eq!(
            read(&mut &empty[..], &mut Staged::default()).unwrap().index,
            42
        );
    }

    /// The one way over from another version's servers is a file one of them
    /// wrote, so its layout stays as it is or gets another version.
    #[test]
    fn the_layout_is_the_one_that_version_2_always_had() {
        let mut header = [42u64.to_le_bytes(), 7u64.to_le_bytes()].concat();
        header.extend(1u32.to_le_bytes());
        header.extend(9u64.to_le_bytes());
        header.push(1);
        header.extend(6u32.to_le_bytes());
        header.extend(b"s:6444");
        header.extend([5; 48]);
        let mut whole = b"v8s-snap".to_vec();
        whole.extend(2u32.to_le_bytes());
        whole.extend((header.len() as u32).to_le_bytes());
        whole.extend(&header);
        whole.extend(crc32c(0, &header).to_le_bytes());
        whole.extend(3u32.to_le_bytes());
        whole.extend(b"xyz");
        whole.extend(crc32c(0, b"xyz").to_le_bytes());
        whole.extend(0u32.to_le_bytes());
        whole.extend(3u64.to_le_bytes());
        whole.extend(crc32c(0, b"xyz").to_le_bytes());
        let (meta, out) = file(b"xyz");
        assert_eq!(out, whole);
        let mut staged = Staged::default();
        assert_eq!(read(&mut &whole[..], &mut staged).unwrap(), meta);
        assert_eq!(staged.0, b"xyz");
    }

    #[test]
    fn every_flipped_bit_and_every_truncation_is_detected() {
        let (_, out) = file(&[7; 300]);
        for at in 0..out.len() {
            let mut damaged = out.clone();
            damaged[at] ^= 0x10;
            assert!(
                read(&mut &damaged[..], &mut Staged::default()).is_err(),
                "flip at {at}"
            );
            assert!(
                read(&mut &out[..at], &mut Staged::default()).is_err(),
                "cut at {at}"
            );
        }
    }

    #[test]
    fn foreign_files_and_other_versions_are_refused() {
        let (_, mut out) = file(b"x");
        assert!(matches!(
            read(
                &mut &b"PK\x03\x04 not a snapshot"[..],
                &mut Staged::default()
            ),
            Err(SnapshotError::Magic)
        ));
        for other in [VERSION - 1, VERSION + 1] {
            out[8..12].copy_from_slice(&other.to_le_bytes());
            assert!(matches!(
                read(&mut &out[..], &mut Staged::default()),
                Err(SnapshotError::Version(found)) if found == other
            ));
        }
    }
}
