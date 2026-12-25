//! What a body takes as a value, without its schema: whatever reads as a message is
//! taken for one, which is never less than what the schema makes of it.

use super::MAGIC;
use super::decode::MAX_PACKED;
use super::wire::{LEN, Reader};
use crate::weight::{Weight, of_json};

/// Room for the name JSON gives a field.
const NAME: usize = 16;
/// The names of what is written out for a message also where it is not set.
const ALWAYS_WRITTEN: usize = 4 * NAME;

/// The bytes the object in `body` takes as a value, or more.
#[must_use]
pub fn weight(body: &[u8]) -> usize {
    let mut weight = Weight::new();
    part(body, &mut weight);
    // Any text could be a packed list, which has an element for each byte.
    weight.list(body.len().min(MAX_PACKED));
    weight.bytes
}

fn message(bytes: &[u8], weight: &mut Weight) -> Option<()> {
    if !weight.open(true) {
        return None;
    }
    weight.hold();
    weight.text(ALWAYS_WRITTEN);
    let mut reader = Reader::new(bytes);
    while !reader.is_empty() {
        let (_, wire_type) = reader.key().ok()?;
        weight.hold();
        weight.text(NAME);
        if wire_type == LEN {
            // It may be the only element of a list.
            weight.list(1);
            part(reader.bytes().ok()?, weight);
        } else {
            reader.skip(wire_type).ok()?;
        }
    }
    weight.close();
    Some(())
}

/// A message, a body in a body, JSON, a text, or bytes that JSON has in base64.
fn part(bytes: &[u8], weight: &mut Weight) {
    let before = weight.bytes;
    let inner = bytes.strip_prefix(&MAGIC).unwrap_or(bytes);
    if !weight.attempt(|weight| message(inner, weight)) {
        weight.text(bytes.len().div_ceil(3) * 4);
    }
    let start = bytes.iter().find(|byte| !byte.is_ascii_whitespace());
    if matches!(start, Some(b'{' | b'[')) {
        weight.bytes = weight.bytes.max(before.saturating_add(of_json(bytes)));
    }
}
