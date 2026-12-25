//! Field paths and field-level validation errors.

use std::fmt;

use serde_json::Value;

use crate::gofmt::{self, FloatStyle};

/// The location of a field inside an object, e.g. `spec.containers[0].name`. The default
/// is that of the object itself, which an error calls `<nil>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Path(Option<String>);

impl Path {
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self(Some(name.to_owned()))
    }

    #[must_use]
    pub fn child(&self, name: &str) -> Self {
        match self.as_str() {
            "" => Self::new(name),
            above => Self(Some(format!("{above}.{name}"))),
        }
    }

    #[must_use]
    pub fn index(&self, index: usize) -> Self {
        Self(Some(format!("{}[{index}]", self.as_str())))
    }

    #[must_use]
    pub fn key(&self, key: &str) -> Self {
        Self(Some(format!("{}[{key}]", self.as_str())))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_deref().unwrap_or_default()
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.as_deref().unwrap_or("<nil>"))
    }
}

/// The machine-readable class of a field error; it becomes the cause `reason` in a `Status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorType {
    NotFound,
    Required,
    Duplicate,
    Invalid,
    NotSupported,
    Forbidden,
    TooLong,
    TooMany,
    TooFew,
    Internal,
    TypeInvalid,
    TooShort,
}

impl ErrorType {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "FieldValueNotFound",
            Self::Required => "FieldValueRequired",
            Self::Duplicate => "FieldValueDuplicate",
            Self::Invalid => "FieldValueInvalid",
            Self::NotSupported => "FieldValueNotSupported",
            Self::Forbidden => "FieldValueForbidden",
            Self::TooLong => "FieldValueTooLong",
            Self::TooMany => "FieldValueTooMany",
            Self::TooFew => "FieldValueTooFew",
            Self::Internal => "InternalError",
            Self::TypeInvalid => "FieldValueTypeInvalid",
            Self::TooShort => "FieldValueTooShort",
        }
    }

    /// The human-readable text that starts an error body.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::NotFound => "Not found",
            Self::Required => "Required value",
            Self::Duplicate => "Duplicate value",
            Self::Invalid | Self::TypeInvalid => "Invalid value",
            Self::NotSupported => "Unsupported value",
            Self::Forbidden => "Forbidden",
            Self::TooLong => "Too long",
            Self::TooMany => "Too many",
            Self::TooFew => "Too few",
            Self::Internal => "Internal error",
            Self::TooShort => "Too short",
        }
    }
}

/// The offending value as shown in an error body.
#[derive(Debug, Clone, PartialEq)]
pub enum BadValue {
    /// Not shown at all.
    Omitted,
    /// Shown quoted.
    String(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    /// Shown as compact JSON.
    Json(Value),
}

impl From<&str> for BadValue {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

impl From<String> for BadValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<i64> for BadValue {
    fn from(v: i64) -> Self {
        Self::Int(v)
    }
}

impl From<i32> for BadValue {
    fn from(v: i32) -> Self {
        Self::Int(v.into())
    }
}

impl From<f64> for BadValue {
    fn from(v: f64) -> Self {
        Self::Float(v)
    }
}

impl From<bool> for BadValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

/// A dynamic value is shown the way its Go counterpart would be: strings quoted, scalars bare,
/// everything else as JSON.
impl From<&Value> for BadValue {
    fn from(v: &Value) -> Self {
        match v {
            Value::String(s) => Self::String(s.clone()),
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => match (n.as_i64(), n.as_f64()) {
                (Some(i), _) => Self::Int(i),
                (None, Some(f)) if !n.is_u64() => Self::Float(f),
                _ => Self::Json(v.clone()),
            },
            _ => Self::Json(v.clone()),
        }
    }
}

impl fmt::Display for BadValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Omitted => Ok(()),
            Self::String(s) => f.write_str(&gofmt::quote(s)),
            Self::Int(i) => write!(f, "{i}"),
            Self::Float(v) => f.write_str(&gofmt::float(*v, FloatStyle::Print)),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Json(v) => write!(f, "{v}"),
        }
    }
}

/// One validation failure of one field.
#[derive(Debug, Clone, PartialEq)]
pub struct Error {
    pub error_type: ErrorType,
    pub field: String,
    pub bad_value: BadValue,
    pub detail: String,
}

fn plural(n: usize, one: &'static str, many: &'static str) -> &'static str {
    if n == 1 { one } else { many }
}

impl Error {
    fn new(error_type: ErrorType, field: &Path, bad_value: BadValue, detail: String) -> Self {
        Self {
            error_type,
            field: field.to_string(),
            bad_value,
            detail,
        }
    }

    #[must_use]
    pub fn invalid(field: &Path, value: impl Into<BadValue>, detail: impl Into<String>) -> Self {
        Self::new(ErrorType::Invalid, field, value.into(), detail.into())
    }

    #[must_use]
    pub fn type_invalid(
        field: &Path,
        value: impl Into<BadValue>,
        detail: impl Into<String>,
    ) -> Self {
        Self::new(ErrorType::TypeInvalid, field, value.into(), detail.into())
    }

    #[must_use]
    pub fn required(field: &Path, detail: impl Into<String>) -> Self {
        Self::new(ErrorType::Required, field, BadValue::Omitted, detail.into())
    }

    #[must_use]
    pub fn forbidden(field: &Path, detail: impl Into<String>) -> Self {
        Self::new(
            ErrorType::Forbidden,
            field,
            BadValue::Omitted,
            detail.into(),
        )
    }

    #[must_use]
    pub fn not_found(field: &Path, value: impl Into<BadValue>) -> Self {
        Self::new(ErrorType::NotFound, field, value.into(), String::new())
    }

    #[must_use]
    pub fn duplicate(field: &Path, value: impl Into<BadValue>) -> Self {
        Self::new(ErrorType::Duplicate, field, value.into(), String::new())
    }

    #[must_use]
    pub fn not_supported(field: &Path, value: impl Into<BadValue>, valid: &[&str]) -> Self {
        let detail = if valid.is_empty() {
            String::new()
        } else {
            let quoted: Vec<String> = valid.iter().map(|v| gofmt::quote(v)).collect();
            format!("supported values: {}", quoted.join(", "))
        };
        Self::new(ErrorType::NotSupported, field, value.into(), detail)
    }

    /// The value is longer than `max` bytes.
    #[must_use]
    pub fn too_long(field: &Path, max: usize) -> Self {
        let detail = format!(
            "may not be more than {max} {}",
            plural(max, "byte", "bytes")
        );
        Self::new(ErrorType::TooLong, field, BadValue::Omitted, detail)
    }

    /// The value is longer than `max` characters.
    #[must_use]
    pub fn too_long_characters(field: &Path, max: usize) -> Self {
        let detail = format!(
            "may not be more than {max} {}",
            plural(max, "character", "characters")
        );
        Self::new(ErrorType::TooLong, field, BadValue::Omitted, detail)
    }

    #[must_use]
    pub fn too_short(field: &Path, min: usize) -> Self {
        let detail = format!(
            "must be at least {min} {}",
            plural(min, "character", "characters")
        );
        Self::new(ErrorType::TooShort, field, BadValue::Omitted, detail)
    }

    #[must_use]
    pub fn too_many(field: &Path, actual: usize, max: usize) -> Self {
        let detail = format!("must have at most {max} {}", plural(max, "item", "items"));
        let actual = i64::try_from(actual).map_or(BadValue::Omitted, BadValue::Int);
        Self::new(ErrorType::TooMany, field, actual, detail)
    }

    #[must_use]
    pub fn too_few(field: &Path, actual: usize, min: usize) -> Self {
        let detail = format!("must have at least {min} {}", plural(min, "item", "items"));
        let actual = i64::try_from(actual).map_or(BadValue::Omitted, BadValue::Int);
        Self::new(ErrorType::TooFew, field, actual, detail)
    }

    #[must_use]
    pub fn internal(field: &Path, detail: impl Into<String>) -> Self {
        Self::new(ErrorType::Internal, field, BadValue::Omitted, detail.into())
    }

    /// The error without its field: type text, value where the type shows one, detail.
    #[must_use]
    pub fn body(&self) -> String {
        let shows_value = matches!(
            self.error_type,
            ErrorType::Invalid
                | ErrorType::TypeInvalid
                | ErrorType::NotSupported
                | ErrorType::NotFound
                | ErrorType::Duplicate
                | ErrorType::TooMany
                | ErrorType::TooFew
        );
        let mut s = self.error_type.text().to_owned();
        if shows_value && self.bad_value != BadValue::Omitted {
            s.push_str(": ");
            s.push_str(&self.bad_value.to_string());
        }
        if !self.detail.is_empty() {
            s.push_str(": ");
            s.push_str(&self.detail);
        }
        s
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.body())
    }
}

impl std::error::Error for Error {}

/// Validation failures in the order they were found.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ErrorList(pub Vec<Error>);

impl ErrorList {
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn push(&mut self, error: Error) {
        self.0.push(error);
    }

    pub fn append(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Error> {
        self.0.iter()
    }

    /// The combined message: duplicates dropped, a single message bare, several as
    /// `[first, second]`. `None` for an empty list.
    #[must_use]
    pub fn aggregate(&self) -> Option<String> {
        let mut messages: Vec<String> = Vec::with_capacity(self.0.len());
        for error in &self.0 {
            let message = error.to_string();
            if !messages.contains(&message) {
                messages.push(message);
            }
        }
        match messages.len() {
            0 => None,
            1 => messages.pop(),
            _ => Some(format!("[{}]", messages.join(", "))),
        }
    }
}

impl From<Error> for ErrorList {
    fn from(error: Error) -> Self {
        Self(vec![error])
    }
}

impl FromIterator<Error> for ErrorList {
    fn from_iter<I: IntoIterator<Item = Error>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl IntoIterator for ErrorList {
    type Item = Error;
    type IntoIter = std::vec::IntoIter<Error>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a> IntoIterator for &'a ErrorList {
    type Item = &'a Error;
    type IntoIter = std::slice::Iter<'a, Error>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn path_rendering() {
        let root = Path::new("root");
        assert_eq!(root.to_string(), "root");
        assert_eq!(root.child("first").to_string(), "root.first");
        assert_eq!(
            root.child("first").child("second").to_string(),
            "root.first.second"
        );
        assert_eq!(root.index(0).to_string(), "root[0]");
        assert_eq!(
            root.child("first").index(0).child("third").to_string(),
            "root.first[0].third"
        );
        assert_eq!(root.key("key").to_string(), "root[key]");
        assert_eq!(
            root.child("first")
                .index(0)
                .child("third")
                .index(93)
                .to_string(),
            "root.first[0].third[93]"
        );
        assert_eq!(
            root.index(0).index(1).key("k").child("x").to_string(),
            "root[0][1][k].x"
        );
    }

    #[test]
    fn error_bodies() {
        let f = Path::new("f");
        for (error, want) in [
            (
                Error::invalid(&f, "v", "must be x"),
                "f: Invalid value: \"v\": must be x",
            ),
            (Error::invalid(&f, 5, "d"), "f: Invalid value: 5: d"),
            (Error::invalid(&f, 1.5, "d"), "f: Invalid value: 1.5: d"),
            (Error::invalid(&f, true, ""), "f: Invalid value: true"),
            (
                Error::invalid(&f, BadValue::Omitted, "d"),
                "f: Invalid value: d",
            ),
            (
                Error::invalid(&f, BadValue::Json(json!({"b": 1, "a": [null]})), "d"),
                "f: Invalid value: {\"a\":[null],\"b\":1}: d",
            ),
            (
                Error::type_invalid(&f, "v", "d"),
                "f: Invalid value: \"v\": d",
            ),
            (Error::required(&f, ""), "f: Required value"),
            (
                Error::required(&f, "name or generateName is required"),
                "f: Required value: name or generateName is required",
            ),
            (Error::forbidden(&f, "no"), "f: Forbidden: no"),
            (Error::not_found(&f, "v"), "f: Not found: \"v\""),
            (Error::duplicate(&f, "v"), "f: Duplicate value: \"v\""),
            (
                Error::not_supported(&f, "v", &["a", "b"]),
                "f: Unsupported value: \"v\": supported values: \"a\", \"b\"",
            ),
            (
                Error::not_supported(&f, "v", &[]),
                "f: Unsupported value: \"v\"",
            ),
            (
                Error::too_long(&f, 63),
                "f: Too long: may not be more than 63 bytes",
            ),
            (
                Error::too_long(&f, 1),
                "f: Too long: may not be more than 1 byte",
            ),
            (
                Error::too_long_characters(&f, 2),
                "f: Too long: may not be more than 2 characters",
            ),
            (
                Error::too_short(&f, 1),
                "f: Too short: must be at least 1 character",
            ),
            (
                Error::too_many(&f, 5, 1),
                "f: Too many: 5: must have at most 1 item",
            ),
            (
                Error::too_few(&f, 0, 2),
                "f: Too few: 0: must have at least 2 items",
            ),
            (Error::internal(&f, "boom"), "f: Internal error: boom"),
        ] {
            assert_eq!(error.to_string(), want);
        }
    }

    #[test]
    fn bad_value_from_dynamic_value() {
        assert_eq!(BadValue::from(&json!("s")).to_string(), "\"s\"");
        assert_eq!(BadValue::from(&json!(-3)).to_string(), "-3");
        assert_eq!(
            BadValue::from(&json!(u64::MAX)).to_string(),
            "18446744073709551615"
        );
        assert_eq!(BadValue::from(&json!(0.5)).to_string(), "0.5");
        assert_eq!(BadValue::from(&json!([1, "a"])).to_string(), "[1,\"a\"]");
        assert_eq!(BadValue::from(&json!(null)).to_string(), "null");
    }

    #[test]
    fn aggregate_messages() {
        let f = Path::new("a");
        let g = Path::new("b");
        assert_eq!(ErrorList::new().aggregate(), None);
        let one = ErrorList::from(Error::required(&f, ""));
        assert_eq!(one.aggregate().as_deref(), Some("a: Required value"));
        let mut list = one.clone();
        list.push(Error::required(&f, ""));
        assert_eq!(list.aggregate().as_deref(), Some("a: Required value"));
        list.push(Error::invalid(&g, "x", "bad"));
        assert_eq!(
            list.aggregate().as_deref(),
            Some("[a: Required value, b: Invalid value: \"x\": bad]")
        );
    }

    #[test]
    fn wire_names() {
        assert_eq!(ErrorType::Invalid.as_str(), "FieldValueInvalid");
        assert_eq!(ErrorType::TypeInvalid.as_str(), "FieldValueTypeInvalid");
        assert_eq!(ErrorType::Internal.as_str(), "InternalError");
    }
}
