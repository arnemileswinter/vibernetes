//! The version 2 document in protobuf: `openapi.v2.Document` of gnostic, which client-go
//! asks for. Its messages follow the OpenAPI specification, with three forms of their own:
//! a map is a list of names with values, what may be of several types is wrapped in a
//! message that has a field for each, and a value of any type is YAML text, of which JSON
//! is a part.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;

use prost::encoding::{WireType, encode_key, encode_varint};
use serde_json::Value;
use serde_json::value::RawValue;

use self::messages::DOCUMENT;

mod messages;
#[cfg(test)]
mod tests;

struct Message {
    /// Members with a field of their own, in the order of the field numbers.
    fields: &'static [(&'static str, u32, Kind)],
    /// Members whose names are data: each is an entry of the repeated field.
    named: &'static [(Names, u32, Kind)],
}

#[derive(Clone, Copy)]
enum Names {
    All,
    /// `x-…`
    Extensions,
    /// `/…`
    Paths,
    /// A status code or `default`.
    Codes,
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Flag,
    Integer,
    Number,
    Texts,
    /// One string or several, in a message of their own.
    TextList,
    /// A schema in a message of its own, or a boolean in its place.
    Wrapped,
    Any,
    Anys,
    One(&'static Message),
    Many(&'static Message),
    Choice(Choose),
    Choices(Choose),
}

/// The message a value is, and the fields of the wrappers that lead to it.
type Choice = (&'static [u32], &'static Message);
type Choose = fn(&Value) -> Option<Choice>;

impl Names {
    fn include(self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Extensions => name.starts_with("x-"),
            Self::Paths => name.starts_with('/'),
            Self::Codes => {
                name == "default" || name.len() == 3 && name.bytes().all(|b| b.is_ascii_digit())
            }
        }
    }
}

fn bytes(number: u32, content: &[u8], out: &mut Vec<u8>) {
    encode_key(number, WireType::LengthDelimited, out);
    encode_varint(content.len() as u64, out);
    out.extend_from_slice(content);
}

fn flag(number: u32, value: bool, out: &mut Vec<u8>) {
    encode_key(number, WireType::Varint, out);
    encode_varint(u64::from(value), out);
}

/// A field with the message that `content` writes, its length before it.
fn nested(number: u32, out: &mut Vec<u8>, content: impl FnOnce(&mut Vec<u8>)) {
    encode_key(number, WireType::LengthDelimited, out);
    let start = out.len();
    content(out);
    let mut length = Vec::with_capacity(5);
    encode_varint((out.len() - start) as u64, &mut length);
    out.splice(start..start, length);
}

/// `value` as JSON that a YAML parser reads the same: what YAML does not allow in a
/// text, or takes for a line break, is escaped.
fn yaml(value: &Value) -> String {
    let mut text = String::new();
    for c in value.to_string().chars() {
        match c {
            '\u{7f}'..='\u{9f}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{feff}'
            | '\u{fffe}'
            | '\u{ffff}' => {
                let _ = write!(text, "\\u{:04x}", u32::from(c));
            }
            _ => text.push(c),
        }
    }
    text.push('\n');
    text
}

fn any(number: u32, value: &Value, out: &mut Vec<u8>) {
    nested(number, out, |out| bytes(2, yaml(value).as_bytes(), out));
}

fn wrapped(path: &[u32], message: &Message, value: &Value, out: &mut Vec<u8>) {
    match path {
        [] => self::message(message, value, out),
        [first, rest @ ..] => nested(*first, out, |out| wrapped(rest, message, value, out)),
    }
}

fn choice(number: u32, choose: Choose, value: &Value, out: &mut Vec<u8>) {
    if let Some((path, message)) = choose(value) {
        nested(number, out, |out| wrapped(path, message, value, out));
    }
}

/// Writes `value` as field `number`. A value of another type than the field has is left
/// out, as is one that the absence of the field stands for.
fn field(number: u32, kind: Kind, value: &Value, out: &mut Vec<u8>) {
    let list = value.as_array().map_or(&[][..], Vec::as_slice);
    match kind {
        Kind::Text => {
            if let Some(text) = value.as_str().filter(|text| !text.is_empty()) {
                bytes(number, text.as_bytes(), out);
            }
        }
        Kind::Flag => {
            if *value == Value::Bool(true) {
                flag(number, true, out);
            }
        }
        Kind::Integer => {
            if let Some(integer) = value.as_i64().filter(|integer| *integer != 0) {
                encode_key(number, WireType::Varint, out);
                encode_varint(integer.cast_unsigned(), out);
            }
        }
        Kind::Number => {
            if let Some(double) = value.as_f64().filter(|double| *double != 0.0) {
                encode_key(number, WireType::SixtyFourBit, out);
                out.extend_from_slice(&double.to_le_bytes());
            }
        }
        Kind::Texts => {
            for text in list.iter().filter_map(Value::as_str) {
                bytes(number, text.as_bytes(), out);
            }
        }
        Kind::TextList => nested(number, out, |out| match value {
            Value::String(text) => bytes(1, text.as_bytes(), out),
            _ => field(1, Kind::Texts, value, out),
        }),
        Kind::Wrapped => nested(number, out, |out| match value {
            Value::Bool(value) => flag(2, *value, out),
            _ => field(1, Kind::One(&messages::SCHEMA), value, out),
        }),
        Kind::Any => any(number, value, out),
        Kind::Anys => list.iter().for_each(|value| any(number, value, out)),
        Kind::One(message) => nested(number, out, |out| self::message(message, value, out)),
        Kind::Many(message) => {
            for value in list {
                nested(number, out, |out| self::message(message, value, out));
            }
        }
        Kind::Choice(choose) => choice(number, choose, value, out),
        Kind::Choices(choose) => {
            for value in list {
                choice(number, choose, value, out);
            }
        }
    }
}

/// An entry of a map: its name is field 1, its value field 2.
fn entry(number: u32, name: &str, kind: Kind, value: &Value, out: &mut Vec<u8>) {
    nested(number, out, |out| {
        bytes(1, name.as_bytes(), out);
        field(2, kind, value, out);
    });
}

fn message(message: &Message, value: &Value, out: &mut Vec<u8>) {
    let Some(members) = value.as_object() else {
        return;
    };
    for (name, number, kind) in message.fields {
        if let Some(value) = members.get(*name) {
            field(*number, *kind, value, out);
        }
    }
    for (names, number, kind) in message.named {
        for (name, value) in members.iter().filter(|(name, _)| names.include(name)) {
            entry(*number, name, *kind, value, out);
        }
    }
}

type Members<'a> = BTreeMap<String, &'a RawValue>;

/// Hands `sink` the entries of a map one after the other.
fn entries(
    map: &Message,
    members: &Members<'_>,
    mut sink: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut encoded = Vec::new();
    for (names, number, kind) in map.named {
        for (name, text) in members.iter().filter(|(name, _)| names.include(name)) {
            let value = serde_json::from_str(text.get())?;
            encoded.clear();
            entry(*number, name, *kind, &value, &mut encoded);
            sink(&encoded)?;
        }
    }
    Ok(())
}

/// Writes the document `json` in protobuf. Its large members, such as the definitions,
/// stay text but for the entry at hand. Each entry is encoded twice: the length of all
/// comes first.
pub(super) fn write(json: &[u8], out: &mut impl io::Write) -> io::Result<()> {
    let members: Members<'_> = serde_json::from_slice(json)?;
    for (name, number, kind) in DOCUMENT.fields {
        let Some(text) = members.get(*name) else {
            continue;
        };
        let mut encoded = Vec::new();
        match kind {
            Kind::One(map) if map.fields.is_empty() => {
                let members: Members<'_> = serde_json::from_str(text.get())?;
                let mut length = 0;
                entries(map, &members, |entry| {
                    length += entry.len() as u64;
                    Ok(())
                })?;
                encode_key(*number, WireType::LengthDelimited, &mut encoded);
                encode_varint(length, &mut encoded);
                out.write_all(&encoded)?;
                entries(map, &members, |entry| out.write_all(entry))?;
            }
            _ => {
                let value = serde_json::from_str(text.get())?;
                field(*number, *kind, &value, &mut encoded);
                out.write_all(&encoded)?;
            }
        }
    }
    entries(&DOCUMENT, &members, |entry| out.write_all(entry))
}
