//! Path elements: how one step from a value to a child is named.

use std::cmp::Ordering;
use std::fmt;

use serde_json::Value;

use crate::gofmt::{self, FloatStyle};
use crate::value::write_canonical;

/// One step of a field path.
#[derive(Clone, Debug)]
pub enum PathElement {
    /// A field of a struct or a key of a map.
    Field(String),
    /// An element of a map-type list, by its key fields sorted by name.
    Key(Vec<(String, Value)>),
    /// An element of a set-type list, by its value.
    Value(Value),
    /// An element of a list, by position.
    Index(i64),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathElementError {
    #[error("key must be 2 characters long")]
    TooShort,
    #[error("missing colon: {0}")]
    MissingColon(String),
    #[error("{0}")]
    Json(String),
    #[error("expected object")]
    KeyNotObject,
    #[error("{0}")]
    Index(String),
}

impl PathElement {
    #[must_use]
    pub fn field(name: &str) -> Self {
        Self::Field(name.to_owned())
    }

    /// A key element; the fields may come in any order.
    #[must_use]
    pub fn key(mut fields: Vec<(String, Value)>) -> Self {
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        Self::Key(fields)
    }

    fn rank(&self) -> u8 {
        match self {
            Self::Field(_) => 0,
            Self::Key(_) => 1,
            Self::Value(_) => 2,
            Self::Index(_) => 3,
        }
    }

    /// The member name of this element in a `FieldsV1` object.
    #[must_use]
    pub fn encode(&self) -> String {
        match self {
            Self::Field(name) => format!("f:{name}"),
            Self::Key(fields) => {
                let mut out = b"k:{".to_vec();
                for (at, (name, value)) in fields.iter().enumerate() {
                    if at > 0 {
                        out.push(b',');
                    }
                    write_canonical(name.as_str(), &mut out);
                    out.push(b':');
                    write_canonical(value, &mut out);
                }
                out.push(b'}');
                String::from_utf8_lossy(&out).into_owned()
            }
            Self::Value(value) => {
                let mut out = b"v:".to_vec();
                write_canonical(value, &mut out);
                String::from_utf8_lossy(&out).into_owned()
            }
            Self::Index(index) => format!("i:{index}"),
        }
    }

    /// Parses a `FieldsV1` member name. `None` is an element type this
    /// version does not know; readers skip it.
    ///
    /// # Errors
    ///
    /// The name has no type prefix or its content does not parse.
    pub fn decode(name: &str) -> Result<Option<Self>, PathElementError> {
        let bytes = name.as_bytes();
        if bytes.len() < 2 {
            return Err(PathElementError::TooShort);
        }
        if bytes[1] != b':' {
            return Err(PathElementError::MissingColon(name.to_owned()));
        }
        let rest = &name[2..];
        let json = |text: &str| -> Result<Value, PathElementError> {
            serde_json::from_str(text).map_err(|e| PathElementError::Json(e.to_string()))
        };
        Ok(Some(match bytes[0] {
            b'f' => Self::Field(rest.to_owned()),
            b'v' => Self::Value(json(rest)?),
            b'k' => match json(rest)? {
                Value::Null => Self::Key(Vec::new()),
                Value::Object(fields) => Self::Key(fields.into_iter().collect()),
                _ => return Err(PathElementError::KeyNotObject),
            },
            b'i' => Self::Index(
                rest.parse()
                    .map_err(|_| PathElementError::Index(format!("invalid index {rest:?}")))?,
            ),
            _ => return Ok(None),
        }))
    }
}

fn number_rank(value: &Value) -> u8 {
    match value {
        Value::Number(_) => 0,
        Value::String(_) => 1,
        Value::Bool(_) => 2,
        Value::Array(_) => 3,
        Value::Object(_) => 4,
        Value::Null => 5,
    }
}

/// Total order on values: numbers by magnitude whatever their
/// representation, then strings, booleans, lists, maps, null.
pub(crate) fn compare_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => match (a.as_i64(), b.as_i64()) {
            (Some(a), Some(b)) => a.cmp(&b),
            _ => {
                let (a, b) = (a.as_f64().unwrap_or(0.0), b.as_f64().unwrap_or(0.0));
                a.partial_cmp(&b).unwrap_or(Ordering::Equal)
            }
        },
        (Value::String(a), Value::String(b)) => a.cmp(b),
        (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
        (Value::Array(a), Value::Array(b)) => a
            .iter()
            .zip(b)
            .map(|(a, b)| compare_values(a, b))
            .find(|c| c.is_ne())
            .unwrap_or_else(|| a.len().cmp(&b.len())),
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort_unstable();
            keys.dedup();
            for (at, key) in keys.into_iter().enumerate() {
                let c = match (a.get(key), b.get(key)) {
                    _ if at == a.len() => Ordering::Less,
                    _ if at == b.len() => Ordering::Greater,
                    (None, _) => Ordering::Greater,
                    (_, None) => Ordering::Less,
                    (Some(a), Some(b)) => compare_values(a, b),
                };
                if c.is_ne() {
                    return c;
                }
            }
            Ordering::Equal
        }
        _ => number_rank(a).cmp(&number_rank(b)),
    }
}

impl Ord for PathElement {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Field(a), Self::Field(b)) => a.cmp(b),
            (Self::Key(a), Self::Key(b)) => a
                .iter()
                .zip(b)
                .map(|(a, b)| a.0.cmp(&b.0).then_with(|| compare_values(&a.1, &b.1)))
                .find(|c| c.is_ne())
                .unwrap_or_else(|| a.len().cmp(&b.len())),
            (Self::Value(a), Self::Value(b)) => compare_values(a, b),
            (Self::Index(a), Self::Index(b)) => a.cmp(b),
            _ => self.rank().cmp(&other.rank()),
        }
    }
}

impl PartialOrd for PathElement {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for PathElement {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for PathElement {}

fn write_value(f: &mut fmt::Formatter<'_>, value: &Value) -> fmt::Result {
    match value {
        Value::Null => f.write_str("null"),
        Value::Bool(b) => write!(f, "{b}"),
        Value::Number(n) => match n.as_i64() {
            Some(i) => write!(f, "{i}"),
            None => f.write_str(&gofmt::float(n.as_f64().unwrap_or(0.0), FloatStyle::Print)),
        },
        Value::String(s) => f.write_str(&gofmt::quote(s)),
        Value::Array(items) => {
            f.write_str("[")?;
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    f.write_str(",")?;
                }
                write_value(f, item)?;
            }
            f.write_str("]")
        }
        Value::Object(members) => {
            for (key, value) in members {
                write!(f, "{key}=")?;
                write_value(f, value)?;
            }
            Ok(())
        }
    }
}

impl fmt::Display for PathElement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Field(name) => write!(f, ".{name}"),
            Self::Key(fields) => {
                f.write_str("[")?;
                for (at, (name, value)) in fields.iter().enumerate() {
                    if at > 0 {
                        f.write_str(",")?;
                    }
                    write!(f, "{name}=")?;
                    write_value(f, value)?;
                }
                f.write_str("]")
            }
            Self::Value(value) => {
                f.write_str("[=")?;
                write_value(f, value)?;
                f.write_str("]")
            }
            Self::Index(index) => write!(f, "[{index}]"),
        }
    }
}

/// Writes a path the way conflict messages show it: `.spec.containers[name="a"].image`.
pub(crate) fn path_string(path: &[PathElement]) -> String {
    path.iter().map(ToString::to_string).collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn key(fields: Value) -> PathElement {
        let Value::Object(fields) = fields else {
            panic!("not an object")
        };
        PathElement::key(fields.into_iter().collect())
    }

    #[test]
    fn order_is_field_key_value_index() {
        let ordered = [
            (PathElement::field("anteater"), PathElement::field("zebra")),
            (PathElement::field("capybara"), key(json!({"dog": 3}))),
            (PathElement::field("elephant"), PathElement::Value(json!(4))),
            (PathElement::field("falcon"), PathElement::Index(5)),
            (key(json!({"horse": 1})), key(json!({"horse": 2}))),
            (key(json!({"ibex": 1})), key(json!({"jay": 1}))),
            (
                key(json!({"kite": 1})),
                key(json!({"kite": 1, "kite-2": 1})),
            ),
            (key(json!({"kite": 1})), PathElement::Value(json!(1))),
            (key(json!({"kite": 1})), PathElement::Index(5)),
            (PathElement::Value(json!(1)), PathElement::Value(json!(2))),
            (PathElement::Value(json!(1)), PathElement::Index(1)),
            (PathElement::Index(1), PathElement::Index(2)),
            (key(json!({"port": 80})), key(json!({"port": 443}))),
            (PathElement::Value(json!(1.5)), PathElement::Value(json!(2))),
            (PathElement::Value(json!(7)), PathElement::Value(json!("a"))),
            (
                PathElement::Value(json!("z")),
                PathElement::Value(json!(false)),
            ),
            (
                PathElement::Value(json!(true)),
                PathElement::Value(json!([])),
            ),
            (
                PathElement::Value(json!([1])),
                PathElement::Value(json!([1, 0])),
            ),
            (
                PathElement::Value(json!([9])),
                PathElement::Value(json!({})),
            ),
            (
                PathElement::Value(json!({"a": 1})),
                PathElement::Value(json!({"a": 1, "b": 0})),
            ),
            (
                PathElement::Value(json!({"a": 1})),
                PathElement::Value(json!(null)),
            ),
        ];
        for (a, b) in ordered {
            assert!(a < b, "{a} < {b}");
            assert!(b > a, "{b} > {a}");
            assert_eq!(a, a.clone());
        }
        assert_eq!(PathElement::Value(json!(1)), PathElement::Value(json!(1.0)));
    }

    #[test]
    fn names_round_trip() {
        for (name, element) in [
            ("i:0", PathElement::Index(0)),
            ("i:1234", PathElement::Index(1234)),
            ("f:", PathElement::field("")),
            (
                "f: string-with-spaces   ",
                PathElement::field(" string-with-spaces   "),
            ),
            (r"f:spec-\n", PathElement::field(r"spec-\n")),
            (r#"f:""#, PathElement::field("\"")),
            (
                r#"k:{"name":"my-container"}"#,
                key(json!({"name": "my-container"})),
            ),
            (
                r#"k:{"port":"8080","protocol":"TCP"}"#,
                key(json!({"protocol": "TCP", "port": "8080"})),
            ),
            (
                r#"k:{"optionalField":null}"#,
                key(json!({"optionalField": null})),
            ),
            (
                r#"k:{"jsonField":{"A":1,"B":null,"C":"D","E":{"F":"G"}}}"#,
                key(json!({"jsonField": {"A": 1, "B": null, "C": "D", "E": {"F": "G"}}})),
            ),
            (
                r#"k:{"listField":["1","2","3"]}"#,
                key(json!({"listField": ["1", "2", "3"]})),
            ),
            ("v:null", PathElement::Value(json!(null))),
            (
                r#"v:"some-string""#,
                PathElement::Value(json!("some-string")),
            ),
            ("v:1234", PathElement::Value(json!(1234))),
            ("v:1.25", PathElement::Value(json!(1.25))),
            (
                r#"v:{"some":"json"}"#,
                PathElement::Value(json!({"some": "json"})),
            ),
            (r#"k:{"name":"app-🚀"}"#, key(json!({"name": "app-🚀"}))),
            ("k:{}", key(json!({}))),
            (r#"v:"\"""#, PathElement::Value(json!("\""))),
            (r#"k:{"\\\\":{}}"#, key(json!({"\\\\": {}}))),
        ] {
            assert_eq!(
                PathElement::decode(name),
                Ok(Some(element.clone())),
                "{name}"
            );
            assert_eq!(element.encode(), name);
        }
    }

    #[test]
    fn lenient_names_decode() {
        for (name, element) in [
            (
                r#"v: {"some":"json"}"#,
                PathElement::Value(json!({"some": "json"})),
            ),
            (
                r#"k:{"name":"my-container"} "#,
                key(json!({"name": "my-container"})),
            ),
            (
                r#"k:{"name\u002dcontainer":"c"}"#,
                key(json!({"name-container": "c"})),
            ),
            (
                r#"v:"value-\ud83d\ude80""#,
                PathElement::Value(json!("value-🚀")),
            ),
            ("k:null", key(json!({}))),
            ("k: null ", key(json!({}))),
            (
                r#"v:{"g":"0","a":"0"}"#,
                PathElement::Value(json!({"a": "0", "g": "0"})),
            ),
        ] {
            assert_eq!(PathElement::decode(name), Ok(Some(element)), "{name}");
        }
        assert_eq!(PathElement::decode("r:aab"), Ok(None));
    }

    #[test]
    fn malformed_names_are_errors() {
        for name in [
            "",
            "no-colon",
            "i:index is not a number",
            "i:1.23",
            "i:",
            "v:",
            "k:",
            "v:invalid json",
            r#"v:"\""#,
            r#"v:""""#,
            "v:NaN",
            "v:Infinity",
            "k:invalid json",
            r#"k:{"name":invalid}"#,
            r#"v:{"some":" \x41"}"#,
            "v",
            "k",
            "f",
            "i",
            r#"v:{"a":"b""#,
            "i: 0",
            "i:0 ",
            r#"v:{"some":"json"} {"other":"json"}"#,
            r#"k:{"name":"my-container"} garbage"#,
            "k:true",
            "k:1",
            r#"k:"""#,
            "k:[]",
            "k:{",
            r#"k:{"key":{}"#,
        ] {
            assert!(PathElement::decode(name).is_err(), "{name}");
        }
    }

    #[test]
    fn paths_print_like_conflict_messages() {
        let path = [
            PathElement::field("spec"),
            PathElement::field("containers"),
            key(json!({"name": "a", "port": 80})),
            PathElement::field("args"),
            PathElement::Value(json!("x\"y")),
            PathElement::Index(3),
        ];
        assert_eq!(
            path_string(&path),
            r#".spec.containers[name="a",port=80].args[="x\"y"][3]"#
        );
        assert_eq!(PathElement::Value(json!(1.5)).to_string(), "[=1.5]");
        assert_eq!(PathElement::Value(json!(null)).to_string(), "[=null]");
        assert_eq!(
            PathElement::Value(json!([1, "a"])).to_string(),
            r#"[=[1,"a"]]"#
        );
    }
}
