//! Detection of unknown and duplicate fields in a JSON document, for
//! `fieldValidation=Strict` (errors) and `Warn` (warnings).

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;

use serde::Deserialize as _;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::{Kind, Schema};
use crate::gofmt;
use crate::status::field::Reported;

/// A field that strict decoding rejects. The path is dotted with `[i]` for
/// array elements: `spec.containers[0].imagePullPolicy`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum StrictError {
    /// The schema does not declare the field.
    Unknown(String),
    /// The field occurs more than once in its object.
    Duplicate(String),
}

/// The text of the warning for one violation. The error for a strict request
/// is `strict decoding error: ` followed by all of them joined with `, `.
impl fmt::Display for StrictError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (what, path) = match self {
            Self::Unknown(path) => ("unknown field", path),
            Self::Duplicate(path) => ("duplicate field", path),
        };
        write!(f, "{what} {}", gofmt::quote(path))
    }
}

/// Finds the fields of a JSON document that are unknown to `schema` or occur
/// twice, in document order, each reported once, as many as [`Reported`] has room for.
///
/// With a schema this is what decoding into the built-in type reports:
/// nothing is looked at below values of free-form kinds. Without a schema
/// only duplicates are found, everywhere; that is the first half of the
/// check for a custom resource, whose unknown fields [`prune`](super::prune)
/// reports.
///
/// # Errors
///
/// The document is not valid JSON.
pub fn strict_errors(
    schema: Option<Schema<'_>>,
    json: &[u8],
) -> Result<Vec<StrictError>, serde_json::Error> {
    let mut found = Found::default();
    let mut path = String::new();
    let scope = schema.map_or(Scope::Free, Scope::Known);
    let mut deserializer = serde_json::Deserializer::from_slice(json);
    Check {
        scope,
        path: &mut path,
        found: &mut found,
    }
    .deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(found.errors)
}

#[derive(Default)]
struct Found {
    errors: Vec<StrictError>,
    seen: HashSet<StrictError>,
    reported: Reported,
}

impl Found {
    fn add(&mut self, kind: fn(String) -> StrictError, path: &str) {
        if self.reported.is_full() {
            return;
        }
        let error = kind(path.to_owned());
        if self.seen.insert(error.clone()) {
            self.reported.take(path.len());
            self.errors.push(error);
        }
    }
}

#[derive(Clone, Copy)]
enum Scope<'a> {
    /// Fields are checked against the schema.
    Known(Schema<'a>),
    /// Every field is known; only duplicates are reported.
    Free,
}

impl Scope<'_> {
    /// Whether nothing below a value of this scope is checked.
    fn opaque(self) -> bool {
        match self {
            Self::Free => false,
            Self::Known(schema) => matches!(
                schema.kind(),
                Kind::Untyped | Kind::Any | Kind::RawExtension | Kind::IntOrString | Kind::Quantity
            ),
        }
    }
}

struct Check<'a, 'p> {
    scope: Scope<'a>,
    path: &'p mut String,
    found: &'p mut Found,
}

impl<'de> DeserializeSeed<'de> for Check<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        if self.scope.opaque() {
            IgnoredAny::deserialize(deserializer).map(drop)
        } else {
            deserializer.deserialize_any(self)
        }
    }
}

impl<'de> Visitor<'de> for Check<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let scope = match self.scope {
            Scope::Free => Some(Scope::Free),
            Scope::Known(schema) => schema.items().map(Scope::Known),
        };
        let base = self.path.len();
        let mut index = 0usize;
        loop {
            self.path.truncate(base);
            self.path.push_str(&format!("[{index}]"));
            let more = match scope {
                Some(scope) => seq
                    .next_element_seed(Check {
                        scope,
                        path: self.path,
                        found: self.found,
                    })?
                    .is_some(),
                None => seq.next_element::<IgnoredAny>()?.is_some(),
            };
            if !more {
                break;
            }
            index += 1;
        }
        self.path.truncate(base);
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let base = self.path.len();
        let mut seen: HashSet<String> = HashSet::new();
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            self.path.truncate(base);
            if base != 0 {
                self.path.push('.');
            }
            self.path.push_str(&key);
            let scope = match self.scope {
                Scope::Free => Some(Scope::Free),
                Scope::Known(schema) if !schema.describes_objects() => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
                Scope::Known(schema) => schema.child(&key).map(Scope::Known),
            };
            let Some(scope) = scope else {
                self.found.add(StrictError::Unknown, self.path);
                map.next_value::<IgnoredAny>()?;
                continue;
            };
            if !seen.insert(key.into_owned()) {
                self.found.add(StrictError::Duplicate, self.path);
            }
            map.next_value_seed(Check {
                scope,
                path: self.path,
                found: self.found,
            })?;
        }
        self.path.truncate(base);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Tables;
    use super::*;

    fn check(kind: &str, json: &str) -> Vec<String> {
        let schema = Tables::builtin().kind("", "v1", kind).unwrap();
        let errors = strict_errors(Some(schema), json.as_bytes()).unwrap();
        errors.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn valid_document_has_no_violations() {
        let pod = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"a","labels":{"x":"y"}},
            "spec":{"containers":[{"name":"c","image":"i","resources":{"limits":{"cpu":"1"}}}]}}"#;
        assert!(check("Pod", pod).is_empty());
    }

    #[test]
    fn unknown_fields_are_reported_with_their_path() {
        let pod = r#"{"apiVersion":"v1","kind":"Pod","unknown1":1,
            "metadata":{"name":"a","unknownMeta":{"deep":1}},
            "spec":{"containers":[{"name":"c"},{"name":"d","imagePullPolicy":"Always","unknownNested":"x"}]}}"#;
        assert_eq!(
            check("Pod", pod),
            [
                r#"unknown field "unknown1""#,
                r#"unknown field "metadata.unknownMeta""#,
                r#"unknown field "spec.containers[1].unknownNested""#,
            ]
        );
    }

    #[test]
    fn duplicate_fields_are_reported_once_in_document_order() {
        let pod = r#"{"kind":"Pod","kind":"Pod","spec":{"dnsPolicy":"a","x":1,"dnsPolicy":"b","dnsPolicy":"c","x":2},
            "metadata":{"labels":{"a":"1","a":"2"}}}"#;
        assert_eq!(
            check("Pod", pod),
            [
                r#"duplicate field "kind""#,
                r#"unknown field "spec.x""#,
                r#"duplicate field "spec.dnsPolicy""#,
                r#"duplicate field "metadata.labels.a""#,
            ]
        );
    }

    #[test]
    fn free_form_values_are_not_inspected() {
        let revision = r#"{"kind":"ControllerRevision","data":{"a":1,"a":2,"anything":{"b":[]}},"revision":1}"#;
        let schema = Tables::builtin()
            .kind("apps", "v1", "ControllerRevision")
            .unwrap();
        assert!(
            strict_errors(Some(schema), revision.as_bytes())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn without_a_schema_only_duplicates_are_found_everywhere() {
        let errors = strict_errors(None, br#"{"a":{"b":[{"c":1,"c":2}]},"x":1,"a":2}"#).unwrap();
        assert_eq!(
            errors,
            [
                StrictError::Duplicate("a.b[0].c".into()),
                StrictError::Duplicate("a".into())
            ]
        );
    }

    #[test]
    fn violations_are_capped() {
        let fields: Vec<String> = (0..150).map(|i| format!(r#""u{i}":1"#)).collect();
        assert_eq!(
            check("Pod", &format!("{{{}}}", fields.join(","))).len(),
            Reported::MAX_COUNT
        );
    }

    #[test]
    fn malformed_json_is_an_error() {
        assert!(strict_errors(None, b"{\"a\":").is_err());
        assert!(strict_errors(None, b"{} x").is_err());
    }
}
