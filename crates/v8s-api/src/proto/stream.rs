//! List bodies built item by item, and the frames of a watch stream.

use bytes::Bytes;
use serde_json::Value;

use super::wire::{self, LEN};
use super::{ENVELOPE_TAIL, EncodeError, Envelope, encode_message};
use crate::schema::{Field, Kind, Schema};

/// Builds the body of a list from its items without ever holding the list as
/// one value: each item is encoded when it is pushed and only its bytes are
/// kept.
///
/// The envelope states the length of the whole list before the first item,
/// so a body cannot leave before the last item is in.
pub struct ListEncoder<'a> {
    metadata: Schema<'a>,
    item: Schema<'a>,
    items: Vec<u8>,
    /// Bytes of the items the caller sends itself, between `head` and `tail`.
    apart: usize,
    dropped: Vec<String>,
}

/// A list body in the three parts to send in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListBody {
    pub head: Bytes,
    pub items: Bytes,
    pub tail: &'static [u8],
    /// Paths of the item fields that the schema does not know and that were
    /// therefore left out.
    pub dropped: Vec<String>,
}

impl<'a> ListEncoder<'a> {
    /// `list` is the schema of the list kind.
    ///
    /// # Errors
    ///
    /// The schema is not a list kind with a protobuf form.
    pub fn new(list: Schema<'a>) -> Result<Self, EncodeError> {
        let part = |name: &str, number: u8| {
            list.field(name)
                .filter(|field| field.proto().is_some_and(|proto| proto.path == [number]))
                .map(Field::schema)
                .ok_or_else(|| EncodeError::Unsupported {
                    path: name.to_owned(),
                })
        };
        let metadata = part("metadata", 1)?;
        let item = part("items", 2)?
            .items()
            .filter(|item| item.kind() == Kind::Struct)
            .ok_or_else(|| EncodeError::Unsupported {
                path: "items".to_owned(),
            })?;
        Ok(Self {
            metadata,
            item,
            items: Vec::new(),
            apart: 0,
            dropped: Vec::new(),
        })
    }

    /// Adds an item.
    ///
    /// # Errors
    ///
    /// As [`encode_message`]; the list is as before the call.
    pub fn push(&mut self, item: &Value) -> Result<(), EncodeError> {
        let start = self.items.len();
        wire::put_key(&mut self.items, 2, LEN);
        let at = wire::open(&mut self.items);
        match encode_message(item, self.item, &mut self.items) {
            Ok(dropped) => {
                wire::close(&mut self.items, at);
                self.dropped.extend(dropped);
                Ok(())
            }
            Err(error) => {
                self.items.truncate(start);
                Err(error)
            }
        }
    }

    /// Adds an item that is already encoded: the bare message of an object
    /// of the item kind, such as [`Envelope::raw`] of its body.
    pub fn push_message(&mut self, message: &[u8]) {
        wire::put_bytes(&mut self.items, 2, message);
    }

    /// Counts an already encoded item of `len` bytes without taking it: the caller
    /// sends it as [`ListEncoder::framed`] gives it, after `head` and the pushed
    /// items and before `tail`.
    pub fn count_message(&mut self, len: usize) {
        self.apart += wire::bytes_len(len);
    }

    /// An already encoded item as it stands in the list.
    #[must_use]
    pub fn framed(message: &[u8]) -> Bytes {
        let mut framed = Vec::with_capacity(wire::bytes_len(message.len()));
        wire::put_bytes(&mut framed, 2, message);
        framed.into()
    }

    /// Closes the list with its type and its `metadata` value.
    ///
    /// # Errors
    ///
    /// As [`encode_message`], for the metadata.
    pub fn finish(
        self,
        api_version: &str,
        kind: &str,
        metadata: &Value,
    ) -> Result<ListBody, EncodeError> {
        let mut head = Vec::with_capacity(64 + api_version.len() + kind.len());
        Envelope::write_head(&mut head, api_version, kind);
        let mut list_meta = Vec::new();
        encode_message(metadata, self.metadata, &mut list_meta)?;
        wire::put_key(&mut head, 2, LEN);
        wire::put_varint(
            &mut head,
            (wire::bytes_len(list_meta.len()) + self.items.len() + self.apart) as u64,
        );
        wire::put_bytes(&mut head, 1, &list_meta);
        Ok(ListBody {
            head: head.into(),
            items: self.items.into(),
            tail: &ENVELOPE_TAIL,
            dropped: self.dropped,
        })
    }
}

/// One frame of a watch stream: the length-prefixed event message, whose
/// object is the body of the object as [`encode`](super::encode) gives it.
/// The body is copied into the frame; the frame is what watchers share.
#[must_use]
pub fn watch_frame(event_type: &str, object_body: &[u8]) -> Bytes {
    let raw = wire::bytes_len(object_body.len());
    let event = wire::bytes_len(event_type.len()) + wire::bytes_len(raw);
    let mut frame = Vec::with_capacity(4 + event);
    frame.extend_from_slice(&(event as u32).to_be_bytes());
    wire::put_bytes(&mut frame, 1, event_type.as_bytes());
    wire::put_key(&mut frame, 2, LEN);
    wire::put_varint(&mut frame, raw as u64);
    wire::put_bytes(&mut frame, 1, object_body);
    frame.into()
}

/// Splits the first frame off a watch stream: the event message, to decode
/// as a `WatchEvent`, and the rest of the stream. `None` until the frame is
/// complete.
#[must_use]
pub fn read_frame(stream: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = stream.split_first_chunk::<4>()?;
    rest.split_at_checked(u32::from_be_bytes(*length) as usize)
}
