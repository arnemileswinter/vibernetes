//! `intstr.IntOrString`: a field that holds either a 32-bit integer or a string.

use core::fmt;
use core::num::IntErrorKind;

use crate::gofmt::quote;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IntOrString {
    Int(i32),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntOrStringError {
    #[error("invalid value for IntOrString: invalid type: string is not a percentage")]
    NotPercentage,
    #[error(
        "invalid value for IntOrString: invalid value {}: strconv.Atoi: parsing {}: {cause}",
        quote(value),
        quote(digits)
    )]
    InvalidNumber {
        value: Box<str>,
        digits: Box<str>,
        cause: &'static str,
    },
}

impl IntOrString {
    /// An integer if `s` is a decimal that fits 32 bits, otherwise the string itself.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        // Go's ParseInt takes a leading '+', and so does Rust's.
        s.parse().map_or_else(|_| Self::String(s.into()), Self::Int)
    }

    /// The integer, or the string read as a decimal; 0 if it is not one.
    #[must_use]
    pub fn int_value(&self) -> i64 {
        match self {
            Self::Int(i) => i64::from(*i),
            Self::String(s) => s.parse().unwrap_or(0),
        }
    }

    /// An integer as is, or `N%` of `total`. A string without a trailing `%` is an error.
    pub fn scaled_value(&self, total: i32, round_up: bool) -> Result<i32, IntOrStringError> {
        match self {
            Self::Int(i) => Ok(*i),
            Self::String(s) => {
                let digits = s.strip_suffix('%').ok_or(IntOrStringError::NotPercentage)?;
                Ok(scale(atoi(s, digits)?, total, round_up))
            }
        }
    }

    /// Like [`Self::scaled_value`], but every `%` is dropped wherever it stands and any string
    /// counts as a percentage. Upstream keeps this lenient form for existing callers.
    pub fn value_from_int_or_percent(
        &self,
        total: i32,
        round_up: bool,
    ) -> Result<i32, IntOrStringError> {
        match self {
            Self::Int(i) => Ok(*i),
            Self::String(s) => Ok(scale(atoi(s, &s.replace('%', ""))?, total, round_up)),
        }
    }
}

fn atoi(value: &str, digits: &str) -> Result<i64, IntOrStringError> {
    digits.parse().map_err(
        |e: core::num::ParseIntError| IntOrStringError::InvalidNumber {
            value: value.into(),
            digits: digits.into(),
            cause: match e.kind() {
                IntErrorKind::PosOverflow | IntErrorKind::NegOverflow => "value out of range",
                _ => "invalid syntax",
            },
        },
    )
}

#[expect(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "upstream computes in float64; the float-to-int cast saturates"
)]
fn scale(percent: i64, total: i32, round_up: bool) -> i32 {
    let v = percent as f64 * f64::from(total) / 100.0;
    (if round_up { v.ceil() } else { v.floor() }) as i32
}

impl fmt::Display for IntOrString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(i) => write!(f, "{i}"),
            Self::String(s) => f.write_str(s),
        }
    }
}

impl From<i32> for IntOrString {
    fn from(i: i32) -> Self {
        Self::Int(i)
    }
}

impl From<&str> for IntOrString {
    fn from(s: &str) -> Self {
        Self::String(s.into())
    }
}

impl From<String> for IntOrString {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

impl Serialize for IntOrString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Int(i) => serializer.serialize_i32(*i),
            Self::String(s) => serializer.serialize_str(s),
        }
    }
}

impl<'de> Deserialize<'de> for IntOrString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl de::Visitor<'_> for Visitor {
            type Value = IntOrString;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 32-bit integer or a string")
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<IntOrString, E> {
                i32::try_from(v)
                    .map(IntOrString::Int)
                    .map_err(|_| E::invalid_value(de::Unexpected::Signed(v), &self))
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<IntOrString, E> {
                i32::try_from(v)
                    .map(IntOrString::Int)
                    .map_err(|_| E::invalid_value(de::Unexpected::Unsigned(v), &self))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<IntOrString, E> {
                Ok(IntOrString::String(v.into()))
            }

            fn visit_string<E: de::Error>(self, v: String) -> Result<IntOrString, E> {
                Ok(IntOrString::String(v))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Holder {
        val: IntOrString,
    }

    #[test]
    fn json_round_trip() {
        for (json, value) in [
            (r#"{"val":123}"#, IntOrString::Int(123)),
            (r#"{"val":-2147483648}"#, IntOrString::Int(i32::MIN)),
            (r#"{"val":"123"}"#, IntOrString::from("123")),
            (r#"{"val":"50%"}"#, IntOrString::from("50%")),
            (r#"{"val":""}"#, IntOrString::from("")),
        ] {
            let holder = Holder { val: value };
            assert_eq!(
                serde_json::from_str::<Holder>(json).unwrap(),
                holder,
                "{json}"
            );
            assert_eq!(serde_json::to_string(&holder).unwrap(), json);
        }
        assert_eq!(
            serde_json::from_str::<Holder>(r#"{"val":"a\"b"}"#)
                .unwrap()
                .val,
            IntOrString::from("a\"b")
        );
        for json in [
            r#"{"val":2147483648}"#,
            r#"{"val":-2147483649}"#,
            r#"{"val":1.0}"#,
            r#"{"val":1.5}"#,
            r#"{"val":true}"#,
            r#"{"val":[1]}"#,
            r#"{"val":{}}"#,
        ] {
            assert!(serde_json::from_str::<Holder>(json).is_err(), "{json}");
        }
    }

    #[test]
    fn display_and_int_value() {
        assert_eq!(IntOrString::from(93).to_string(), "93");
        assert_eq!(IntOrString::from("93%").to_string(), "93%");
        assert_eq!(IntOrString::from(93).int_value(), 93);
        assert_eq!(IntOrString::from("93").int_value(), 93);
        assert_eq!(IntOrString::from("93%").int_value(), 0);
        assert_eq!(
            IntOrString::from(String::from("x")),
            IntOrString::String("x".into())
        );
    }

    #[test]
    fn scaled_value_requires_a_percentage() {
        // (input, total, round up, expected; None = error)
        let cases: [(IntOrString, i32, bool, Option<i32>); 17] = [
            (200.into(), 0, false, Some(200)),
            (123.into(), 0, false, Some(123)),
            ("200".into(), 100, false, None),
            ("30%0".into(), 100, false, None),
            ("40%".into(), 100, false, Some(40)),
            ("%".into(), 100, false, None),
            ("a%".into(), 100, false, None),
            ("a".into(), 100, false, None),
            ("40#".into(), 100, false, None),
            ("40%%".into(), 100, false, None),
            ("90%".into(), 100, true, Some(90)),
            ("90%".into(), 95, true, Some(86)),
            ("90%".into(), 95, false, Some(85)),
            ("90#".into(), 0, false, None),
            ("#%".into(), 0, false, None),
            ("90".into(), 0, false, None),
            ("-10%".into(), 95, false, Some(-10)),
        ];
        for (input, total, round_up, want) in cases {
            assert_eq!(input.scaled_value(total, round_up).ok(), want, "{input}");
        }
    }

    #[test]
    fn value_from_int_or_percent_is_lenient() {
        let cases: [(IntOrString, i32, bool, Option<i32>); 8] = [
            (123.into(), 0, false, Some(123)),
            ("90%".into(), 100, true, Some(90)),
            ("90%".into(), 95, true, Some(86)),
            ("90%".into(), 95, false, Some(85)),
            ("90".into(), 95, false, Some(85)),
            ("9%0".into(), 95, false, Some(85)),
            ("%".into(), 0, false, None),
            ("#%".into(), 0, false, None),
        ];
        for (input, total, round_up, want) in cases {
            assert_eq!(
                input.value_from_int_or_percent(total, round_up).ok(),
                want,
                "{input}"
            );
        }
    }

    #[test]
    fn error_texts() {
        assert_eq!(
            IntOrString::from("90")
                .scaled_value(1, true)
                .unwrap_err()
                .to_string(),
            "invalid value for IntOrString: invalid type: string is not a percentage"
        );
        assert_eq!(
            IntOrString::from("a%")
                .scaled_value(1, true)
                .unwrap_err()
                .to_string(),
            "invalid value for IntOrString: invalid value \"a%\": strconv.Atoi: parsing \"a\": invalid syntax"
        );
        assert_eq!(
            IntOrString::from("%")
                .value_from_int_or_percent(1, true)
                .unwrap_err()
                .to_string(),
            "invalid value for IntOrString: invalid value \"%\": strconv.Atoi: parsing \"\": invalid syntax"
        );
        assert_eq!(
            IntOrString::from("99999999999999999999%")
                .scaled_value(1, true)
                .unwrap_err()
                .to_string(),
            "invalid value for IntOrString: invalid value \"99999999999999999999%\": strconv.Atoi: parsing \"99999999999999999999\": value out of range"
        );
    }

    #[test]
    fn parse() {
        assert_eq!(IntOrString::parse("0"), IntOrString::Int(0));
        assert_eq!(IntOrString::parse("2147483647"), IntOrString::Int(i32::MAX));
        assert_eq!(
            IntOrString::parse("-2147483648"),
            IntOrString::Int(i32::MIN)
        );
        for s in [
            "2147483648",
            "-2147483649",
            "9223372036854775807",
            "-9223372036854775808",
            "9223372036854775808",
            "-9223372036854775809",
            "http",
            "",
        ] {
            assert_eq!(IntOrString::parse(s), IntOrString::String(s.into()));
        }
    }
}
