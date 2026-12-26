//! The dynamic object value used on the request path.
//!
//! It is `serde_json::Value` as is: 32 bytes per node, integers kept exactly as `i64`/`u64`
//! and everything else as `f64` (the same split upstream makes), object keys in a sorted map.
//! What this module adds is the one serialisation that is stored and served.

use std::io;

use bytes::Bytes;
use serde::Serialize;
pub use serde_json::{Map, Number, Value};

use crate::gofmt::{self, FloatStyle};

/// The deepest nesting of objects and arrays a value may have. It is what the JSON
/// decoder reads back, so a deeper value could be stored and never read again, and it
/// keeps every recursive walk over a value far from the end of the stack.
pub const MAX_DEPTH: usize = 127;

/// The largest request body in bytes. What a request expands to is held to it as well.
pub const MAX_REQUEST_BODY: usize = 3 * 1024 * 1024;

/// How deep objects and arrays nest in `value`, `None` if deeper than `limit`. A scalar
/// has height zero. The walk itself never goes deeper than `limit`.
#[must_use]
pub fn height(value: &Value, limit: usize) -> Option<usize> {
    height_within(value, limit, &mut { usize::MAX })
}

/// [`height`] that visits at most `steps` values, `None` if there are more, and takes
/// those it visits from `steps`.
pub fn height_within(value: &Value, limit: usize, steps: &mut usize) -> Option<usize> {
    *steps = steps.checked_sub(1)?;
    let below = limit.checked_sub(1);
    let mut deepest = 0;
    match value {
        Value::Array(items) => {
            for item in items {
                deepest = deepest.max(height_within(item, below?, steps)?);
            }
        }
        Value::Object(members) => {
            for member in members.values() {
                deepest = deepest.max(height_within(member, below?, steps)?);
            }
        }
        _ => return Some(0),
    }
    below.map(|_| deepest + 1)
}

/// The most bytes the paths of all values of an object may have together.
pub const MAX_PATH_BYTES: usize = 256 * 1024 * 1024;

/// Whether the paths of all values in `value` together have at most `limit` bytes. What
/// names the fields it visits, as validation does, makes a path for each: one long key
/// above many elements costs far more than the text of both.
#[must_use]
pub fn paths_fit(value: &Value, limit: usize) -> bool {
    fn walk(value: &Value, above: usize, room: &mut usize) -> Option<()> {
        *room = room.checked_sub(above)?;
        match value {
            Value::Array(items) => {
                // An index with its brackets.
                items
                    .iter()
                    .try_for_each(|item| walk(item, above + 3, room))
            }
            Value::Object(members) => members
                .iter()
                .try_for_each(|(key, member)| walk(member, above + 1 + key.len(), room)),
            _ => Some(()),
        }
    }
    walk(value, 0, &mut { limit }).is_some()
}

struct Canonical;

impl serde_json::ser::Formatter for Canonical {
    fn write_f64<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: f64) -> io::Result<()> {
        // Zero loses the sign it may have: no reader of integers takes `-0`.
        writer.write_all(gofmt::float(value + 0.0, FloatStyle::Json).as_bytes())
    }
}

/// Appends the canonical JSON of `value`: compact, object keys sorted, integers exact, floats
/// in their shortest form with an integral float written without fraction.
pub(crate) fn write_canonical<T: Serialize + ?Sized>(value: &T, out: &mut Vec<u8>) {
    let mut serializer = serde_json::Serializer::with_formatter(out, Canonical);
    #[expect(
        clippy::expect_used,
        reason = "writing to a Vec cannot fail and the callers pass dynamic values and strings, \
                  which always serialise"
    )]
    value
        .serialize(&mut serializer)
        .expect("serialising a dynamic value to memory");
}

/// The canonical JSON of a value. Equal values give equal bytes.
#[must_use]
pub fn to_canonical_bytes(value: &Value) -> Bytes {
    let mut out = Vec::with_capacity(256);
    write_canonical(value, &mut out);
    out.into()
}

/// A value as Go's `fmt` prints it with `%v`: texts bare, `map[a:1 b:[x y]]`.
#[must_use]
pub fn go_print(value: &Value) -> String {
    gofmt::print_value(value)
}

/// A value as Go's `encoding/json` writes it: like the canonical JSON, with `<`, `>`, `&`,
/// U+2028 and U+2029 escaped.
#[must_use]
pub fn go_json(value: &Value) -> String {
    gofmt::json(value)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn canonical(text: &str) -> String {
        let value: Value = serde_json::from_str(text).unwrap();
        String::from_utf8(to_canonical_bytes(&value).to_vec()).unwrap()
    }

    #[test]
    fn height_counts_nested_containers() {
        let value: Value = serde_json::from_str(r#"{"a": [1, {"b": 2}], "c": 3}"#).unwrap();
        assert_eq!(height(&Value::Null, 0), Some(0));
        assert_eq!(height(&value, 3), Some(3));
        assert_eq!(height(&value, MAX_DEPTH), Some(3));
        assert_eq!(height(&value, 2), None);
    }

    #[test]
    fn a_long_key_counts_for_everything_below_it() {
        let value: Value = serde_json::from_str(r#"{"ab": [1, {"c": 2}], "d": 3}"#).unwrap();
        // ab, ab[0], ab[1], ab[1].c and d with a separator each.
        assert!(paths_fit(&value, 3 + 6 + 6 + 8 + 2));
        assert!(!paths_fit(&value, 3 + 6 + 6 + 8 + 1));

        let key = "k".repeat(1_500_000);
        let attack = Value::from_iter([(key, Value::from(vec![1; 750_000]))]);
        assert!(!paths_fit(&attack, MAX_PATH_BYTES));
        let plain: Value = (0..100_000)
            .map(|i| (format!("k{i}"), Value::from_iter([("name", "v")])))
            .collect();
        assert!(paths_fit(&plain, MAX_PATH_BYTES));
    }

    #[test]
    fn node_size_is_small() {
        assert!(size_of::<Value>() <= 32);
    }

    #[test]
    fn keys_are_sorted_and_output_is_compact() {
        assert_eq!(
            canonical(" { \"b\" : [ 1 , { \"z\" : null , \"a\" : true } ] , \"a\" : \"x\" } "),
            r#"{"a":"x","b":[1,{"a":true,"z":null}]}"#
        );
        assert_eq!(canonical(r#"{"b":1,"a":2}"#), canonical(r#"{"a":2,"b":1}"#));
    }

    #[test]
    fn integers_are_exact() {
        for n in [
            "0",
            "-1",
            "9223372036854775807",
            "-9223372036854775808",
            "18446744073709551615",
        ] {
            assert_eq!(canonical(n), n);
        }
        assert_eq!(canonical("9007199254740993"), "9007199254740993");
    }

    #[test]
    fn floats_are_written_like_upstream() {
        assert_eq!(canonical("1.0"), "1");
        assert_eq!(canonical("1e3"), "1000");
        assert_eq!(canonical("0.1"), "0.1");
        assert_eq!(canonical("-0"), "0");
        assert_eq!(canonical("-2.50"), "-2.5");
        assert_eq!(canonical("1e21"), "1e+21");
        assert_eq!(canonical("1e-7"), "1e-7");
        assert_eq!(canonical("0.30000000000000004"), "0.30000000000000004");
    }

    #[test]
    fn strings_are_escaped() {
        assert_eq!(
            canonical(r#""a\"b\n\u00e9\u0001""#),
            "\"a\\\"b\\né\\u0001\""
        );
        let v = json!({"k\"": "v"});
        assert_eq!(&to_canonical_bytes(&v)[..], br#"{"k\"":"v"}"#);
    }
}
