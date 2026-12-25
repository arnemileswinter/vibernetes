//! Dynamic value to protobuf, written as the Go marshallers write it: fields
//! in ascending number order, map entries sorted by key, and every field that
//! is not optional present even when the value leaves it out.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};

use super::wire::{self, FIXED32, FIXED64, LEN};
use super::{EncodeError, MAX_DEPTH};
use crate::quantity::Quantity;
use crate::schema::{Field, Kind, Proto, ProtoFields, ProtoType, Schema};
use crate::time::{MicroTime, Time};
use crate::value::write_canonical;

/// Appends the bare message of an object to `out` and returns the paths of
/// the fields the schema does not know, which are left out. `apiVersion` and
/// `kind` are not part of a message.
///
/// # Errors
///
/// A value does not have the type its schema declares, or the type has no
/// protobuf form.
pub fn encode_message(
    object: &Value,
    schema: Schema<'_>,
    out: &mut Vec<u8>,
) -> Result<Vec<String>, EncodeError> {
    let mut encoder = Encoder {
        out: std::mem::take(out),
        path: Vec::new(),
        dropped: Vec::new(),
        depth: 0,
    };
    let start = encoder.out.len();
    let result = match (schema.kind(), object) {
        (Kind::Struct, Value::Object(fields)) if schema.proto_fields().len() != 0 => {
            encoder.message(fields, schema)
        }
        (Kind::Struct, Value::Object(_)) | (Kind::Untyped, _) => Err(encoder.unsupported()),
        _ => Err(encoder.mismatch("an object")),
    };
    if result.is_err() {
        encoder.out.truncate(start);
    }
    *out = encoder.out;
    result.map(|()| encoder.dropped)
}

enum Step<'a> {
    Name(&'a str),
    Index(usize),
}

struct Encoder<'a> {
    out: Vec<u8>,
    /// Where the encoder is in the object, for errors and dropped fields.
    path: Vec<Step<'a>>,
    dropped: Vec<String>,
    depth: usize,
}

impl<'a> Encoder<'a> {
    fn location(&self) -> String {
        let mut text = String::new();
        for step in &self.path {
            match step {
                Step::Name(name) if text.is_empty() => text.push_str(name),
                Step::Name(name) => {
                    text.push('.');
                    text.push_str(name);
                }
                Step::Index(at) => {
                    let _ = write!(text, "[{at}]");
                }
            }
        }
        text
    }

    fn mismatch(&self, expected: &'static str) -> EncodeError {
        EncodeError::Type {
            path: self.location(),
            expected,
        }
    }

    fn invalid(&self, cause: &dyn std::fmt::Display) -> EncodeError {
        EncodeError::Value {
            path: self.location(),
            message: cause.to_string(),
        }
    }

    fn unsupported(&self) -> EncodeError {
        EncodeError::Unsupported {
            path: self.location(),
        }
    }

    /// A length-delimited field whose content `write` appends.
    fn nested(
        &mut self,
        number: u8,
        write: impl FnOnce(&mut Self) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        if self.depth == MAX_DEPTH {
            return Err(EncodeError::Depth {
                path: self.location(),
            });
        }
        wire::put_key(&mut self.out, number, LEN);
        let at = wire::open(&mut self.out);
        self.depth += 1;
        write(self)?;
        self.depth -= 1;
        wire::close(&mut self.out, at);
        Ok(())
    }

    fn message(
        &mut self,
        object: &'a Map<String, Value>,
        schema: Schema<'a>,
    ) -> Result<(), EncodeError> {
        let fields = schema.proto_fields();
        let known = self.group(Some(object), fields, 0, fields.len(), 0)?;
        if known != object.len() {
            for key in object.keys() {
                if schema.field(key).is_none() {
                    self.path.push(Step::Name(key));
                    self.dropped.push(self.location());
                    self.path.pop();
                }
            }
        }
        Ok(())
    }

    /// Writes the fields `from..to`, which share their path up to `level`,
    /// and returns how many of them the object has. Without an object every
    /// field is absent.
    fn group(
        &mut self,
        object: Option<&'a Map<String, Value>>,
        fields: ProtoFields<'a>,
        from: usize,
        to: usize,
        level: usize,
    ) -> Result<usize, EncodeError> {
        let mut present = 0;
        let mut at = from;
        while at < to {
            let path = fields.path(at);
            let number = path[level];
            if path.get(level + 1).is_some_and(|next| *next != 0) {
                let mut end = at + 1;
                while end < to && fields.path(end)[level] == number {
                    end += 1;
                }
                self.nested(number, |e| {
                    present += e.group(object, fields, at, end, level + 1)?;
                    Ok(())
                })?;
                at = end;
                continue;
            }
            let field = fields.get(at);
            at += 1;
            let Some(proto) = field.proto() else { continue };
            let value = object.and_then(|o| o.get(field.name()));
            present += usize::from(value.is_some());
            self.path.push(Step::Name(field.name()));
            self.field(number, field, proto, value.filter(|v| !v.is_null()))?;
            self.path.pop();
        }
        Ok(present)
    }

    fn field(
        &mut self,
        number: u8,
        field: Field<'a>,
        proto: Proto<'a>,
        value: Option<&'a Value>,
    ) -> Result<(), EncodeError> {
        let schema = field.schema();
        match (schema.kind(), value) {
            (Kind::List | Kind::Map, None) => Ok(()),
            (Kind::List, Some(Value::Array(items))) => {
                let element = schema.items().ok_or_else(|| self.unsupported())?;
                if proto.wrapped {
                    self.nested(number, |e| e.elements(1, element, proto.ty, items))
                } else {
                    self.elements(number, element, proto.ty, items)
                }
            }
            (Kind::List, Some(_)) => Err(self.mismatch("an array")),
            (Kind::Map, Some(Value::Object(entries))) => {
                let element = schema.additional().ok_or_else(|| self.unsupported())?;
                for (key, value) in entries {
                    self.path.push(Step::Name(key));
                    self.nested(number, |e| {
                        wire::put_bytes(&mut e.out, 1, key.as_bytes());
                        e.entry_value(element, proto, value)
                    })?;
                    self.path.pop();
                }
                Ok(())
            }
            (Kind::Map, Some(_)) => Err(self.mismatch("an object")),
            (_, None) if proto.optional => Ok(()),
            (_, None) => self.zero(number, schema, proto.ty),
            (_, Some(value)) => self.value(number, schema, proto.ty, value),
        }
    }

    fn elements(
        &mut self,
        number: u8,
        schema: Schema<'a>,
        ty: ProtoType,
        items: &'a [Value],
    ) -> Result<(), EncodeError> {
        for (at, item) in items.iter().enumerate() {
            self.path.push(Step::Index(at));
            if item.is_null() {
                self.zero(number, schema, ty)?;
            } else {
                self.value(number, schema, ty, item)?;
            }
            self.path.pop();
        }
        Ok(())
    }

    /// Field 2 of a map entry. Null bytes are left out; any other null is
    /// the zero value.
    fn entry_value(
        &mut self,
        schema: Schema<'a>,
        proto: Proto<'a>,
        value: &'a Value,
    ) -> Result<(), EncodeError> {
        match (schema.kind(), value) {
            (Kind::Bytes, Value::Null) => Ok(()),
            (Kind::List, _) if !proto.wrapped => Err(self.unsupported()),
            (Kind::List, Value::Null) => self.nested(2, |_| Ok(())),
            (Kind::List, Value::Array(items)) => {
                let element = schema.items().ok_or_else(|| self.unsupported())?;
                self.nested(2, |e| e.elements(1, element, proto.ty, items))
            }
            (Kind::List, _) => Err(self.mismatch("an array")),
            (_, Value::Null) => self.zero(2, schema, proto.ty),
            _ => self.value(2, schema, proto.ty, value),
        }
    }

    /// One field with the value Go gives a field that JSON leaves out.
    fn zero(&mut self, number: u8, schema: Schema<'a>, ty: ProtoType) -> Result<(), EncodeError> {
        match schema.kind() {
            Kind::Bool | Kind::Int32 | Kind::Int64 => wire::put_uint(&mut self.out, number, 0),
            Kind::Double => self.double(number, ty, 0.0)?,
            Kind::String
            | Kind::Bytes
            | Kind::Time
            | Kind::MicroTime
            | Kind::RawExtension
            | Kind::Any
            | Kind::SchemaOrArray
            | Kind::SchemaOrStringArray => wire::put_bytes(&mut self.out, number, &[]),
            Kind::Quantity => self.nested(number, |e| {
                wire::put_bytes(&mut e.out, 1, b"0");
                Ok(())
            })?,
            Kind::IntOrString => self.int_or_string(number, 0, 0, "")?,
            Kind::SchemaOrBool => self.nested(number, |e| {
                wire::put_uint(&mut e.out, 1, 0);
                Ok(())
            })?,
            Kind::Struct => {
                let fields = schema.proto_fields();
                self.nested(number, |e| {
                    e.group(None, fields, 0, fields.len(), 0).map(drop)
                })?;
            }
            Kind::Map | Kind::List | Kind::Untyped => return Err(self.unsupported()),
        }
        Ok(())
    }

    /// One field with a value that is not null. Every kind has its own
    /// function so that the stack frame of this one, which is on the
    /// recursion path, stays small.
    fn value(
        &mut self,
        number: u8,
        schema: Schema<'a>,
        ty: ProtoType,
        value: &'a Value,
    ) -> Result<(), EncodeError> {
        match schema.kind() {
            Kind::Struct => {
                let object = value
                    .as_object()
                    .ok_or_else(|| self.mismatch("an object"))?;
                self.nested(number, |e| e.message(object, schema))
            }
            Kind::Bool | Kind::Int32 | Kind::Int64 | Kind::Double | Kind::String => {
                self.scalar(number, schema.kind(), ty, value)
            }
            Kind::Bytes => self.bytes(number, value),
            Kind::Time | Kind::MicroTime => self.time(number, schema.kind(), value),
            Kind::Quantity => self.quantity(number, value),
            Kind::IntOrString => match value {
                Value::String(text) => self.int_or_string(number, 1, 0, text),
                Value::Number(int) => {
                    let int = int
                        .as_i64()
                        .and_then(|int| i32::try_from(int).ok())
                        .ok_or_else(|| self.mismatch("a 32-bit integer or a string"))?;
                    self.int_or_string(number, 0, int, "")
                }
                _ => Err(self.mismatch("an integer or a string")),
            },
            Kind::RawExtension | Kind::Any => self.nested(number, |e| {
                wire::put_key(&mut e.out, 1, LEN);
                let at = wire::open(&mut e.out);
                write_canonical(value, &mut e.out);
                wire::close(&mut e.out, at);
                Ok(())
            }),
            Kind::SchemaOrBool => match value {
                Value::Bool(allows) => self.nested(number, |e| {
                    wire::put_uint(&mut e.out, 1, u64::from(*allows));
                    Ok(())
                }),
                _ => self.nested(number, |e| {
                    wire::put_uint(&mut e.out, 1, 1);
                    e.value(2, schema.object(), ProtoType::Message, value)
                }),
            },
            Kind::SchemaOrArray => self.nested(number, |e| match value {
                Value::Array(schemas) => {
                    e.elements(2, schema.object(), ProtoType::Message, schemas)
                }
                _ => e.value(1, schema.object(), ProtoType::Message, value),
            }),
            Kind::SchemaOrStringArray => self.nested(number, |e| match value {
                Value::Array(properties) => e.strings(2, properties),
                _ => e.value(1, schema.object(), ProtoType::Message, value),
            }),
            Kind::Map | Kind::List | Kind::Untyped => Err(self.unsupported()),
        }
    }

    fn scalar(
        &mut self,
        number: u8,
        kind: Kind,
        ty: ProtoType,
        value: &Value,
    ) -> Result<(), EncodeError> {
        match kind {
            Kind::Bool => {
                let flag = value.as_bool().ok_or_else(|| self.mismatch("a boolean"))?;
                wire::put_uint(&mut self.out, number, u64::from(flag));
            }
            Kind::Int32 | Kind::Int64 => {
                let bits = self.integer(ty, value)?;
                wire::put_uint(&mut self.out, number, bits);
            }
            Kind::Double => {
                let float = value.as_f64().ok_or_else(|| self.mismatch("a number"))?;
                self.double(number, ty, float)?;
            }
            _ => {
                let text = value.as_str().ok_or_else(|| self.mismatch("a string"))?;
                wire::put_bytes(&mut self.out, number, text.as_bytes());
            }
        }
        Ok(())
    }

    fn strings(&mut self, number: u8, items: &[Value]) -> Result<(), EncodeError> {
        for (at, item) in items.iter().enumerate() {
            self.path.push(Step::Index(at));
            let text = item.as_str().ok_or_else(|| self.mismatch("a string"))?;
            wire::put_bytes(&mut self.out, number, text.as_bytes());
            self.path.pop();
        }
        Ok(())
    }

    fn bytes(&mut self, number: u8, value: &Value) -> Result<(), EncodeError> {
        let text = value.as_str().ok_or_else(|| self.mismatch("a string"))?;
        // The decoder Go uses for JSON skips line breaks.
        let decoded = if text.contains(['\r', '\n']) {
            STANDARD.decode(text.replace(['\r', '\n'], ""))
        } else {
            STANDARD.decode(text)
        };
        let bytes = decoded.map_err(|e| self.invalid(&e))?;
        wire::put_bytes(&mut self.out, number, &bytes);
        Ok(())
    }

    fn time(&mut self, number: u8, kind: Kind, value: &Value) -> Result<(), EncodeError> {
        let text = value.as_str().ok_or_else(|| self.mismatch("a string"))?;
        let (seconds, nanos) = if kind == Kind::MicroTime {
            let time: MicroTime = text.parse().map_err(|e| self.invalid(&e))?;
            (time.unix(), time.subsec_nanos())
        } else {
            let time: Time = text.parse().map_err(|e| self.invalid(&e))?;
            (time.unix(), 0)
        };
        self.nested(number, |e| {
            wire::put_uint(&mut e.out, 1, seconds as u64);
            wire::put_uint(&mut e.out, 2, u64::from(nanos));
            Ok(())
        })
    }

    /// The quantity in its canonical form, as Go writes it.
    fn quantity(&mut self, number: u8, value: &Value) -> Result<(), EncodeError> {
        let parsed: Result<Quantity, _> = match value {
            Value::String(text) => text.parse(),
            Value::Number(number) => number.to_string().parse(),
            _ => return Err(self.mismatch("a quantity")),
        };
        let canonical = parsed.map_err(|e| self.invalid(&e))?.to_string();
        self.nested(number, |e| {
            wire::put_bytes(&mut e.out, 1, canonical.as_bytes());
            Ok(())
        })
    }

    /// The varint payload of an integer, checked against the range of its
    /// protobuf type.
    fn integer(&self, ty: ProtoType, value: &Value) -> Result<u64, EncodeError> {
        let wide = match (value.as_i64(), value.as_u64(), value.as_f64()) {
            (Some(int), _, _) => i128::from(int),
            (_, Some(int), _) => i128::from(int),
            // `-0` is an integer to Go and a float to the JSON parser.
            (_, _, Some(0.0)) => 0,
            _ => return Err(self.mismatch("an integer")),
        };
        let (min, max) = match ty {
            ProtoType::Int32 => (i128::from(i32::MIN), i128::from(i32::MAX)),
            ProtoType::Int64 => (i128::from(i64::MIN), i128::from(i64::MAX)),
            ProtoType::Uint32 => (0, i128::from(u32::MAX)),
            ProtoType::Uint64 => (0, i128::from(u64::MAX)),
            _ => return Err(self.unsupported()),
        };
        if wide < min || wide > max {
            return Err(self.invalid(&"the integer is out of range"));
        }
        // Negative values are sign-extended to 64 bits.
        Ok(wide as u64)
    }

    fn double(&mut self, number: u8, ty: ProtoType, value: f64) -> Result<(), EncodeError> {
        match ty {
            ProtoType::Double => {
                wire::put_key(&mut self.out, number, FIXED64);
                self.out.extend_from_slice(&value.to_le_bytes());
            }
            ProtoType::Float => {
                wire::put_key(&mut self.out, number, FIXED32);
                self.out.extend_from_slice(&(value as f32).to_le_bytes());
            }
            _ => return Err(self.unsupported()),
        }
        Ok(())
    }

    fn int_or_string(
        &mut self,
        number: u8,
        ty: u64,
        int: i32,
        text: &str,
    ) -> Result<(), EncodeError> {
        self.nested(number, |e| {
            wire::put_uint(&mut e.out, 1, ty);
            wire::put_uint(&mut e.out, 2, i64::from(int) as u64);
            wire::put_bytes(&mut e.out, 3, text.as_bytes());
            Ok(())
        })
    }
}
