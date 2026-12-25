//! Text formats that reach clients inside messages and bodies and therefore have to look the
//! way the Go standard library renders them.

use std::fmt::Write;

/// `strconv.Quote`.
pub(crate) fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{07}' => out.push_str("\\a"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0b}' => out.push_str("\\v"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c if c.is_ascii() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if !c.is_control() && !c.is_whitespace() => out.push(c),
            c if (c as u32) > 0xffff => {
                let _ = write!(out, "\\U{:08x}", c as u32);
            }
            c => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
        }
    }
    out.push('"');
    out
}

/// How a float is laid out; both switch to exponent notation outside `[1e-6, 1e21)` resp.
/// `[1e-4, 1e21)` and differ in the exponent's minimum width.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FloatStyle {
    /// `encoding/json`.
    Json,
    /// `fmt` with `%v`.
    Print,
}

/// Formats a finite float with the shortest digits that round-trip.
pub(crate) fn float(v: f64, style: FloatStyle) -> String {
    if v == 0.0 {
        return if v.is_sign_negative() {
            "-0".to_owned()
        } else {
            "0".to_owned()
        };
    }
    if !v.is_finite() {
        return if v.is_nan() {
            "NaN".to_owned()
        } else if v > 0.0 {
            "+Inf".to_owned()
        } else {
            "-Inf".to_owned()
        };
    }
    let sci = format!("{v:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    let low = match style {
        FloatStyle::Json => -6,
        FloatStyle::Print => -4,
    };
    if exp < low || exp >= 21 {
        let sign = if exp < 0 { '-' } else { '+' };
        let abs = exp.unsigned_abs();
        return match style {
            FloatStyle::Print => format!("{mantissa}e{sign}{abs:02}"),
            FloatStyle::Json if exp < 0 => format!("{mantissa}e{sign}{abs}"),
            FloatStyle::Json => format!("{mantissa}e{sign}{abs:02}"),
        };
    }
    format!("{v}")
}

/// Formats a decoded JSON value like `fmt` does with `%v`: `map[a:1 b:[x y]]`.
pub(crate) fn print_value(value: &serde_json::Value) -> String {
    use serde_json::Value;
    match value {
        Value::Null => "<nil>".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match n.as_i64() {
            Some(i) => i.to_string(),
            None => float(n.as_f64().unwrap_or(0.0), FloatStyle::Print),
        },
        Value::String(s) => s.clone(),
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(print_value).collect();
            format!("[{}]", items.join(" "))
        }
        Value::Object(members) => {
            let members: Vec<String> = members
                .iter()
                .map(|(key, value)| format!("{key}:{}", print_value(value)))
                .collect();
            format!("map[{}]", members.join(" "))
        }
    }
}

/// The name `reflect.TypeOf` gives the Go value a JSON value decodes to.
pub(crate) fn type_name(value: &serde_json::Value) -> &'static str {
    use serde_json::Value;
    match value {
        Value::Null => "%!s(<nil>)",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_i64() => "int64",
        Value::Number(_) => "float64",
        Value::String(_) => "string",
        Value::Array(_) => "[]interface {}",
        Value::Object(_) => "map[string]interface {}",
    }
}

/// Encodes a value like `encoding/json` does: object keys sorted, and `<`,
/// `>`, `&`, U+2028 and U+2029 escaped in strings.
pub(crate) fn json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_json(value, &mut out);
    out
}

fn write_json(value: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => match n.as_f64().filter(|_| n.is_f64()) {
            Some(f) => out.push_str(&float(f, FloatStyle::Json)),
            None => out.push_str(&n.to_string()),
        },
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (at, (key, member)) in members.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                write_json(member, out);
            }
            out.push('}');
        }
    }
}

/// A string as `encoding/json` writes it.
pub(crate) fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_like_go() {
        assert_eq!(quote("abc"), r#""abc""#);
        assert_eq!(quote("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(quote("a\nb\tc"), r#""a\nb\tc""#);
        assert_eq!(quote("\u{1}\u{7f}"), r#""\x01\x7f""#);
        assert_eq!(quote("héllo ☃"), "\"héllo ☃\"");
        assert_eq!(quote("\u{a0}\u{2028}"), r#""\u00a0\u2028""#);
    }

    #[test]
    fn values_print_like_go() {
        let value = serde_json::json!({"b": [1, "x", 1.5, null, true], "a": {"k": "v"}});
        assert_eq!(
            print_value(&value),
            "map[a:map[k:v] b:[1 x 1.5 <nil> true]]"
        );
        assert_eq!(type_name(&value), "map[string]interface {}");
        assert_eq!(type_name(&value["b"]), "[]interface {}");
        assert_eq!(type_name(&value["b"][0]), "int64");
        assert_eq!(type_name(&value["b"][2]), "float64");
    }

    #[test]
    fn json_like_go() {
        let value =
            serde_json::json!({"b": [1, 1.5, 1e21, null, true], "a": "<&>\"\\\n\u{1}\u{2028}é"});
        assert_eq!(
            json(&value),
            r#"{"a":"\u003c\u0026\u003e\"\\\n\u0001\u2028é","b":[1,1.5,1e+21,null,true]}"#
        );
    }

    #[test]
    fn floats_like_go() {
        for (v, json, print) in [
            (1.0, "1", "1"),
            (1.5, "1.5", "1.5"),
            (-0.25, "-0.25", "-0.25"),
            (100_000_000.0, "100000000", "100000000"),
            (1e20, "100000000000000000000", "100000000000000000000"),
            (1e21, "1e+21", "1e+21"),
            (1.5e300, "1.5e+300", "1.5e+300"),
            (0.000_001, "0.000001", "1e-06"),
            (0.000_000_1, "1e-7", "1e-07"),
            (0.0001, "0.0001", "0.0001"),
            (1.234e-10, "1.234e-10", "1.234e-10"),
        ] {
            assert_eq!(float(v, FloatStyle::Json), json);
            assert_eq!(float(v, FloatStyle::Print), print);
        }
    }
}
