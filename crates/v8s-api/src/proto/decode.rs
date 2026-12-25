//! Protobuf to dynamic value, giving the JSON that Go gives for the same
//! message: a zero scalar of a field that JSON omits when empty is left out,
//! and so is an unset time or raw value.
//!
//! The input is untrusted. Nesting is bounded by [`MAX_DEPTH`], every length
//! is checked against the remaining input before use, nothing is allocated
//! for data that is not there, and lists and maps hold no more elements than
//! the size of the input allows.

use std::cell::Cell;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Number, Value};

use super::wire::{FIXED32, FIXED64, LEN, Reader, VARINT};
use super::{DecodeError, Envelope, MAGIC, MAX_DEPTH};
use crate::quantity::Quantity;
use crate::schema::{Field, Kind, ProtoFields, ProtoType, Schema, Tables};
use crate::time::{MicroTime, Time};

/// The object in a bare message, without `apiVersion` and `kind`.
///
/// # Errors
///
/// The message is malformed or holds a value that has no JSON form.
pub fn decode_message(message: &[u8], schema: Schema<'_>) -> Result<Value, DecodeError> {
    let mut object = Map::new();
    let budget = Budget::of(message.len());
    struct_message(message, schema, &mut object, Bounds::new(&budget))?;
    Ok(Value::Object(object))
}

/// The elements the lists and maps of one input may still hold together. A value takes
/// many times the room of the byte it can be written in, so without a bound a packed list
/// grows about thirtyfold when read.
pub(super) struct Budget {
    elements: Cell<usize>,
    /// Those of packed lists.
    packed: Cell<usize>,
}

/// The elements packed lists may have together: no type of the API has long ones.
pub(super) const MAX_PACKED: usize = 1 << 16;

impl Budget {
    /// For an input of `len` bytes: what the same number of bytes of JSON could spell, and
    /// room for a small message that is one packed list.
    pub(super) fn of(len: usize) -> Self {
        Self {
            elements: Cell::new(len / 2 + MAX_PACKED),
            packed: Cell::new(MAX_PACKED),
        }
    }
}

/// How deep a message is nested, and how many more elements the lists and maps of the
/// input may hold.
#[derive(Clone, Copy)]
pub(super) struct Bounds<'b> {
    level: usize,
    budget: &'b Budget,
}

impl<'b> Bounds<'b> {
    pub(super) fn new(budget: &'b Budget) -> Self {
        Self { level: 0, budget }
    }

    fn deeper(self) -> Self {
        Self {
            level: self.level + 1,
            ..self
        }
    }

    /// Takes one element from what is left.
    fn element(self) -> Result<(), DecodeError> {
        take(&self.budget.elements)
    }

    /// Takes one element of a packed list.
    fn packed(self) -> Result<(), DecodeError> {
        take(&self.budget.packed)?;
        self.element()
    }
}

fn take(left: &Cell<usize>) -> Result<(), DecodeError> {
    let rest = left.get().checked_sub(1);
    left.set(rest.ok_or(DecodeError::Elements)?);
    Ok(())
}

pub(super) fn body(body: &[u8], tables: &Tables, depth: Bounds<'_>) -> Result<Value, DecodeError> {
    let envelope = Envelope::parse(body)?;
    let (group, version) = envelope
        .api_version
        .rsplit_once('/')
        .unwrap_or(("", envelope.api_version));
    let schema =
        tables
            .kind(group, version, envelope.kind)
            .ok_or_else(|| DecodeError::UnknownKind {
                api_version: envelope.api_version.to_owned(),
                kind: envelope.kind.to_owned(),
            })?;
    let mut object = Map::new();
    object.insert("apiVersion".to_owned(), envelope.api_version.into());
    object.insert("kind".to_owned(), envelope.kind.into());
    struct_message(envelope.raw, schema, &mut object, depth)?;
    Ok(Value::Object(object))
}

fn struct_message(
    message: &[u8],
    schema: Schema<'_>,
    out: &mut Map<String, Value>,
    depth: Bounds<'_>,
) -> Result<(), DecodeError> {
    if schema.kind() != Kind::Struct {
        return Err(DecodeError::Unsupported(schema.name().to_owned()));
    }
    let fields = schema.proto_fields();
    group(message, fields, 0, fields.len(), 0, out, depth)
}

/// The first index in `from..to` for which `before` is false.
fn partition(from: usize, to: usize, before: impl Fn(usize) -> bool) -> usize {
    let (mut low, mut high) = (from, to);
    while low < high {
        let middle = low + (high - low) / 2;
        if before(middle) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    low
}

/// Reads a message whose fields are `from..to`, which share their path up to
/// `level`, into `out`.
fn group(
    message: &[u8],
    fields: ProtoFields<'_>,
    from: usize,
    to: usize,
    level: usize,
    out: &mut Map<String, Value>,
    depth: Bounds<'_>,
) -> Result<(), DecodeError> {
    if depth.level > MAX_DEPTH {
        return Err(DecodeError::Depth);
    }
    // The list or map being collected: its elements usually follow each
    // other, so the object is touched once per field, not once per element.
    let mut run: Option<(usize, Value)> = None;
    let mut reader = Reader::new(message);
    while !reader.is_empty() {
        let (number, wire_type) = reader.key()?;
        let at = partition(from, to, |at| u64::from(fields.path(at)[level]) < number);
        if at == to || u64::from(fields.path(at)[level]) != number {
            reader.skip(wire_type)?;
            continue;
        }
        if run.as_ref().is_some_and(|(of, _)| *of != at)
            && let Some((of, collected)) = run.take()
        {
            merge(out, fields.get(of).name(), collected);
        }
        let path = fields.path(at);
        if path.get(level + 1).is_some_and(|next| *next != 0) {
            let end = partition(at, to, |at| fields.path(at)[level] == path[level]);
            let inline = length_delimited(&mut reader, wire_type, fields.get(at))?;
            group(inline, fields, at, end, level + 1, out, depth.deeper())?;
            continue;
        }
        let field = fields.get(at);
        match field.schema().kind() {
            Kind::List | Kind::Map => {
                let (_, collected) = run.get_or_insert_with(|| {
                    let empty = match field.schema().kind() {
                        Kind::Map => Value::Object(Map::new()),
                        _ => Value::Array(Vec::new()),
                    };
                    (at, empty)
                });
                collect(&mut reader, wire_type, field, collected, depth)?;
            }
            Kind::Struct => {
                let message = length_delimited(&mut reader, wire_type, field)?;
                if let Some(Value::Object(present)) = out.get_mut(field.name()) {
                    struct_message(message, field.schema(), present, depth.deeper())?;
                } else {
                    let mut object = Map::new();
                    struct_message(message, field.schema(), &mut object, depth.deeper())?;
                    out.insert(field.name().to_owned(), Value::Object(object));
                }
            }
            _ => {
                let ty = proto_type(field);
                let value = value(&mut reader, wire_type, field, field.schema(), ty, depth)?;
                if value.is_null() || hidden_zero(field, &value) {
                    out.remove(field.name());
                } else {
                    out.insert(field.name().to_owned(), value);
                }
            }
        }
    }
    if let Some((of, collected)) = run {
        merge(out, fields.get(of).name(), collected);
    }
    Ok(())
}

fn proto_type(field: Field<'_>) -> ProtoType {
    field.proto().map_or(ProtoType::None, |proto| proto.ty)
}

/// Whether Go leaves the value out of JSON: a zero scalar in a field that is
/// neither a pointer nor always serialised.
fn hidden_zero(field: Field<'_>, value: &Value) -> bool {
    let zero = match value {
        Value::Bool(flag) => !flag,
        Value::Number(number) => number.as_f64() == Some(0.0),
        Value::String(text) => text.is_empty(),
        _ => false,
    };
    let pointer = field.proto().is_some_and(|proto| proto.optional);
    let always = matches!(field.default(), Some("\"\"" | "0" | "false"));
    zero && (field.schema().kind() == Kind::Bytes || !pointer && !always)
}

fn merge(out: &mut Map<String, Value>, name: &str, collected: Value) {
    match (out.get_mut(name), collected) {
        (Some(Value::Array(present)), Value::Array(mut more)) => present.append(&mut more),
        (Some(Value::Object(present)), Value::Object(more)) => present.extend(more),
        (_, collected) => {
            out.insert(name.to_owned(), collected);
        }
    }
}

fn wrong_type(field: Field<'_>, wire_type: u8) -> DecodeError {
    DecodeError::WireType {
        field: field.name().to_owned(),
        wire_type,
    }
}

fn invalid(field: Field<'_>, cause: &dyn std::fmt::Display) -> DecodeError {
    DecodeError::Value {
        field: field.name().to_owned(),
        message: cause.to_string(),
    }
}

fn length_delimited<'b>(
    reader: &mut Reader<'b>,
    wire_type: u8,
    field: Field<'_>,
) -> Result<&'b [u8], DecodeError> {
    if wire_type != LEN {
        return Err(wrong_type(field, wire_type));
    }
    reader.bytes()
}

/// Adds one occurrence of a repeated or map field to what was collected.
fn collect(
    reader: &mut Reader<'_>,
    wire_type: u8,
    field: Field<'_>,
    collected: &mut Value,
    depth: Bounds<'_>,
) -> Result<(), DecodeError> {
    let schema = field.schema();
    let ty = proto_type(field);
    let wrapped = field.proto().is_some_and(|proto| proto.wrapped);
    let unsupported = || DecodeError::Unsupported(field.name().to_owned());
    match collected {
        Value::Array(items) => {
            let element = schema.items().ok_or_else(unsupported)?;
            if wrapped {
                let message = length_delimited(reader, wire_type, field)?;
                unwrap_list(message, field, element, ty, items, depth)
            } else {
                repeated(reader, wire_type, field, element, ty, items, depth)
            }
        }
        Value::Object(entries) => {
            let element = schema.additional().ok_or_else(unsupported)?;
            depth.element()?;
            let mut entry = Reader::new(length_delimited(reader, wire_type, field)?);
            let mut key = String::new();
            let mut found = None;
            while !entry.is_empty() {
                match entry.key()? {
                    (1, LEN) => key = text(entry.bytes()?, field)?,
                    (1, other) => return Err(wrong_type(field, other)),
                    (2, wire_type) if wrapped => {
                        let message = length_delimited(&mut entry, wire_type, field)?;
                        let mut items = Vec::new();
                        unwrap_list(
                            message,
                            field,
                            element.items().ok_or_else(unsupported)?,
                            ty,
                            &mut items,
                            depth,
                        )?;
                        found = Some(Value::Array(items));
                    }
                    (2, wire_type) => {
                        found = Some(value(&mut entry, wire_type, field, element, ty, depth)?);
                    }
                    (_, other) => entry.skip(other)?,
                }
            }
            entries.insert(key, found.unwrap_or_else(|| absent(element)));
            Ok(())
        }
        _ => Ok(()),
    }
}

/// What Go holds for a map value that the entry leaves out.
fn absent(schema: Schema<'_>) -> Value {
    match schema.kind() {
        Kind::Bool => false.into(),
        Kind::Int32 | Kind::Int64 | Kind::IntOrString => 0.into(),
        Kind::Double => 0.0.into(),
        Kind::String | Kind::Bytes => "".into(),
        Kind::Quantity => "0".into(),
        Kind::List => Value::Array(Vec::new()),
        Kind::Struct => Value::Object(Map::new()),
        _ => Value::Null,
    }
}

/// The elements of a list that protobuf holds as a message `{items = 1}`.
fn unwrap_list(
    message: &[u8],
    field: Field<'_>,
    element: Schema<'_>,
    ty: ProtoType,
    items: &mut Vec<Value>,
    depth: Bounds<'_>,
) -> Result<(), DecodeError> {
    let mut reader = Reader::new(message);
    while !reader.is_empty() {
        match reader.key()? {
            (1, wire_type) => repeated(&mut reader, wire_type, field, element, ty, items, depth)?,
            (_, other) => reader.skip(other)?,
        }
    }
    Ok(())
}

/// One occurrence of a repeated field: an element, or a packed run of
/// scalars.
fn repeated(
    reader: &mut Reader<'_>,
    wire_type: u8,
    field: Field<'_>,
    element: Schema<'_>,
    ty: ProtoType,
    items: &mut Vec<Value>,
    depth: Bounds<'_>,
) -> Result<(), DecodeError> {
    let scalar = match ty {
        ProtoType::Bool
        | ProtoType::Int32
        | ProtoType::Int64
        | ProtoType::Uint32
        | ProtoType::Uint64 => Some(VARINT),
        ProtoType::Double => Some(FIXED64),
        ProtoType::Float => Some(FIXED32),
        _ => None,
    };
    match scalar {
        Some(scalar) if wire_type == LEN => {
            let mut packed = Reader::new(reader.bytes()?);
            while !packed.is_empty() {
                depth.packed()?;
                items.push(value(&mut packed, scalar, field, element, ty, depth)?);
            }
        }
        _ => {
            depth.element()?;
            items.push(value(reader, wire_type, field, element, ty, depth)?);
        }
    }
    Ok(())
}

fn text(bytes: &[u8], field: Field<'_>) -> Result<String, DecodeError> {
    match str::from_utf8(bytes) {
        Ok(text) => Ok(text.to_owned()),
        Err(_) => Err(invalid(field, &"invalid UTF-8")),
    }
}

/// One value of a kind that is neither list nor map. Null stands for a value
/// that JSON leaves out.
///
/// Every kind has its own function so that the stack frame of this one, which
/// is on the recursion path, stays small.
fn value(
    reader: &mut Reader<'_>,
    wire_type: u8,
    field: Field<'_>,
    schema: Schema<'_>,
    ty: ProtoType,
    depth: Bounds<'_>,
) -> Result<Value, DecodeError> {
    let expected = match ty {
        ProtoType::Bool
        | ProtoType::Int32
        | ProtoType::Int64
        | ProtoType::Uint32
        | ProtoType::Uint64 => VARINT,
        ProtoType::Double => FIXED64,
        ProtoType::Float => FIXED32,
        ProtoType::String | ProtoType::Bytes | ProtoType::Message => LEN,
        ProtoType::None => return Err(DecodeError::Unsupported(field.name().to_owned())),
    };
    if wire_type != expected {
        return Err(wrong_type(field, wire_type));
    }
    if ty != ProtoType::Message {
        return scalar(reader, field, schema.kind(), ty);
    }
    let message = reader.bytes()?;
    match schema.kind() {
        Kind::Struct => {
            let mut object = Map::new();
            struct_message(message, schema, &mut object, depth.deeper())?;
            Ok(Value::Object(object))
        }
        Kind::Time => time(message, field),
        Kind::MicroTime => micro_time(message, field),
        Kind::Quantity => quantity(message, field),
        Kind::IntOrString => int_or_string(message, field),
        Kind::RawExtension | Kind::Any => raw(message, field, schema, depth),
        Kind::SchemaOrBool => schema_or_bool(message, field, schema, depth),
        Kind::SchemaOrArray => schema_or_array(message, field, schema, depth),
        Kind::SchemaOrStringArray => schema_or_string_array(message, field, schema, depth),
        _ => Err(DecodeError::Unsupported(field.name().to_owned())),
    }
}

fn scalar(
    reader: &mut Reader<'_>,
    field: Field<'_>,
    kind: Kind,
    ty: ProtoType,
) -> Result<Value, DecodeError> {
    Ok(match (kind, ty) {
        (Kind::Bool, ProtoType::Bool) => (reader.varint()? != 0).into(),
        // Go narrows a varint to the width of the field.
        (Kind::Int32 | Kind::Int64, ProtoType::Int32) => (reader.varint()? as i32).into(),
        (Kind::Int32 | Kind::Int64, ProtoType::Int64) => (reader.varint()? as i64).into(),
        (Kind::Int32 | Kind::Int64, ProtoType::Uint32) => (reader.varint()? as u32).into(),
        (Kind::Int32 | Kind::Int64, ProtoType::Uint64) => reader.varint()?.into(),
        (Kind::Double, ProtoType::Double) => float(f64::from_bits(reader.fixed64()?), field)?,
        (Kind::Double, ProtoType::Float) => {
            float(f64::from(f32::from_bits(reader.fixed32()?)), field)?
        }
        (Kind::String, ProtoType::String) => text(reader.bytes()?, field)?.into(),
        (Kind::Bytes, ProtoType::Bytes) => STANDARD.encode(reader.bytes()?).into(),
        _ => return Err(DecodeError::Unsupported(field.name().to_owned())),
    })
}

fn time(message: &[u8], field: Field<'_>) -> Result<Value, DecodeError> {
    let Some((seconds, _)) = timestamp(message, field)? else {
        return Ok(Value::Null);
    };
    in_json_range(seconds, field)?;
    Ok(Time::from_unix(seconds).to_string().into())
}

fn micro_time(message: &[u8], field: Field<'_>) -> Result<Value, DecodeError> {
    let Some((seconds, nanos)) = timestamp(message, field)? else {
        return Ok(Value::Null);
    };
    let seconds = seconds.saturating_add(nanos.div_euclid(1_000_000_000));
    in_json_range(seconds, field)?;
    let nanos = nanos.rem_euclid(1_000_000_000) as u32;
    Ok(MicroTime::from_unix(seconds, nanos).to_string().into())
}

fn quantity(message: &[u8], field: Field<'_>) -> Result<Value, DecodeError> {
    let mut message = Reader::new(message);
    let mut string: &[u8] = &[];
    while !message.is_empty() {
        match message.key()? {
            (1, LEN) => string = message.bytes()?,
            (1, other) => return Err(wrong_type(field, other)),
            (_, other) => message.skip(other)?,
        }
    }
    let quantity: Quantity = text(string, field)?
        .parse()
        .map_err(|e| invalid(field, &e))?;
    Ok(quantity.to_string().into())
}

fn int_or_string(message: &[u8], field: Field<'_>) -> Result<Value, DecodeError> {
    let mut message = Reader::new(message);
    let (mut ty, mut int, mut string) = (0, 0, String::new());
    while !message.is_empty() {
        match message.key()? {
            (1, VARINT) => ty = message.varint()?,
            (2, VARINT) => int = message.varint()? as i32,
            (3, LEN) => string = text(message.bytes()?, field)?,
            (1..=3, other) => return Err(wrong_type(field, other)),
            (_, other) => message.skip(other)?,
        }
    }
    match ty {
        0 => Ok(int.into()),
        1 => Ok(string.into()),
        other => Err(invalid(
            field,
            &format_args!("impossible IntOrString.Type {other}"),
        )),
    }
}

/// A message `{raw = 1}`: JSON text, or a whole body of a kind the tables
/// know.
fn raw(
    message: &[u8],
    field: Field<'_>,
    schema: Schema<'_>,
    depth: Bounds<'_>,
) -> Result<Value, DecodeError> {
    let mut message = Reader::new(message);
    let mut raw: &[u8] = &[];
    while !message.is_empty() {
        match message.key()? {
            (1, LEN) => raw = message.bytes()?,
            (1, other) => return Err(wrong_type(field, other)),
            (_, other) => message.skip(other)?,
        }
    }
    if raw.is_empty() {
        Ok(Value::Null)
    } else if raw.starts_with(&MAGIC) {
        body(raw, schema.tables(), depth.deeper())
    } else {
        serde_json::from_slice(raw).map_err(|e| invalid(field, &e))
    }
}

fn schema_or_bool(
    message: &[u8],
    field: Field<'_>,
    schema: Schema<'_>,
    depth: Bounds<'_>,
) -> Result<Value, DecodeError> {
    let mut message = Reader::new(message);
    let (mut allows, mut props) = (false, None);
    while !message.is_empty() {
        match message.key()? {
            (1, VARINT) => allows = message.varint()? != 0,
            (2, LEN) => nested(message.bytes()?, schema.object(), &mut props, depth)?,
            (1..=2, other) => return Err(wrong_type(field, other)),
            (_, other) => message.skip(other)?,
        }
    }
    Ok(props.map_or(Value::Bool(allows), Value::Object))
}

fn schema_or_array(
    message: &[u8],
    field: Field<'_>,
    schema: Schema<'_>,
    depth: Bounds<'_>,
) -> Result<Value, DecodeError> {
    let mut message = Reader::new(message);
    let (mut props, mut schemas) = (None, Vec::new());
    while !message.is_empty() {
        match message.key()? {
            (1, LEN) => nested(message.bytes()?, schema.object(), &mut props, depth)?,
            (2, LEN) => {
                let mut one = None;
                nested(message.bytes()?, schema.object(), &mut one, depth)?;
                schemas.extend(one.map(Value::Object));
            }
            (1..=2, other) => return Err(wrong_type(field, other)),
            (_, other) => message.skip(other)?,
        }
    }
    Ok(match props {
        _ if !schemas.is_empty() => Value::Array(schemas),
        Some(props) => Value::Object(props),
        None => Value::Null,
    })
}

fn schema_or_string_array(
    message: &[u8],
    field: Field<'_>,
    schema: Schema<'_>,
    depth: Bounds<'_>,
) -> Result<Value, DecodeError> {
    let mut message = Reader::new(message);
    let (mut props, mut properties) = (None, Vec::new());
    while !message.is_empty() {
        match message.key()? {
            (1, LEN) => nested(message.bytes()?, schema.object(), &mut props, depth)?,
            (2, LEN) => properties.push(text(message.bytes()?, field)?.into()),
            (1..=2, other) => return Err(wrong_type(field, other)),
            (_, other) => message.skip(other)?,
        }
    }
    Ok(match props {
        Some(props) if properties.is_empty() => Value::Object(props),
        _ => Value::Array(properties),
    })
}

/// Reads a message into the object in `slot`, merging with what an earlier
/// occurrence of the field left there.
fn nested(
    message: &[u8],
    schema: Schema<'_>,
    slot: &mut Option<Map<String, Value>>,
    depth: Bounds<'_>,
) -> Result<(), DecodeError> {
    struct_message(
        message,
        schema,
        slot.get_or_insert_with(Map::new),
        depth.deeper().deeper(),
    )
}

/// A float as JSON reads it back: a whole number is an integer.
fn float(value: f64, field: Field<'_>) -> Result<Value, DecodeError> {
    const EXACT: f64 = 9_007_199_254_740_992.0;
    if value.fract() == 0.0 && value.abs() <= EXACT {
        return Ok((value as i64).into());
    }
    Number::from_f64(value)
        .map(Value::Number)
        .ok_or_else(|| invalid(field, &"unsupported value"))
}

/// Seconds and nanoseconds of a timestamp message; `None` for the empty
/// message, which is the unset time.
fn timestamp(message: &[u8], field: Field<'_>) -> Result<Option<(i64, i64)>, DecodeError> {
    if message.is_empty() {
        return Ok(None);
    }
    let mut reader = Reader::new(message);
    let (mut seconds, mut nanos) = (0, 0);
    while !reader.is_empty() {
        match reader.key()? {
            (1, VARINT) => seconds = reader.varint()? as i64,
            (2, VARINT) => nanos = i64::from(reader.varint()? as i32),
            (1..=2, other) => return Err(wrong_type(field, other)),
            (_, other) => reader.skip(other)?,
        }
    }
    Ok(Some((seconds, nanos)))
}

/// JSON holds years 0 to 9999 only.
fn in_json_range(seconds: i64, field: Field<'_>) -> Result<(), DecodeError> {
    if (-62_167_219_200..=253_402_300_799).contains(&seconds) {
        Ok(())
    } else {
        Err(invalid(field, &"year outside of range [0,9999]"))
    }
}
