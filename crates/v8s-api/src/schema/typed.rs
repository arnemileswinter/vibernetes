//! That values have the JSON type their schema declares, and that a number is what every
//! reader takes it for.
//!
//! JSON knows only numbers. `80.0`, `8e1` and `-0` read as floats, which a reader that
//! asks for an integer does not see, while the canonical form writes the first two as `80`.
//! A quantity may be a bare number, which a reader that asks for a string does not see.

use serde_json::{Number, Value};

use super::prune::object_meta;
use super::{Kind, Schema};
use crate::quantity::Quantity;
use crate::status::field::{Error, ErrorList, Path};

/// What becomes of a whole number written with a fraction or an exponent, such as `80.0`
/// or `8e1`, where the schema has an integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Floats {
    /// It is an error, as in the JSON of a built-in type upstream.
    Refused,
    /// It becomes the integer.
    Converted,
}

/// Every integer up to this one has a float of its own.
const LARGEST_EXACT: f64 = 9_007_199_254_740_991.0;

#[expect(
    clippy::cast_possible_truncation,
    reason = "guarded by the range check"
)]
pub(super) fn whole(n: f64) -> Option<i64> {
    (n.fract() == 0.0 && n.abs() <= LARGEST_EXACT).then_some(n as i64)
}

fn fits_i32(n: i64) -> bool {
    i32::try_from(n).is_ok()
}

/// Makes every number an integer where `schema` has an integer or an integer or string, and
/// a string where it has a quantity. Returns the numbers that are none of these or are out
/// of the range of their format. Those stay as they are.
///
/// `-0` becomes `0` everywhere, as Go reads it, also where no schema says what it is.
/// The metadata of an embedded resource is read as object metadata.
#[must_use]
pub fn fit_numbers(
    value: &mut Value,
    schema: Schema<'_>,
    path: &Path,
    floats: Floats,
) -> ErrorList {
    let mut fitter = Fitter {
        base: path,
        floats,
        name: String::new(),
        errors: ErrorList::new(),
    };
    fitter.walk(value, Some(schema));
    fitter.errors
}

/// [`fit_numbers`] for object metadata, whatever the schema of the object says about it.
#[must_use]
pub fn fit_metadata_numbers(metadata: &mut Value, path: &Path, floats: Floats) -> ErrorList {
    match object_meta() {
        Some(schema) => fit_numbers(metadata, schema, path, floats),
        None => ErrorList::new(),
    }
}

/// The integer that `number` stands for, if it is a whole float where `schema` has an
/// integer.
pub(super) fn converted(number: &Number, schema: Schema<'_>) -> Option<Number> {
    let integer = matches!(schema.kind(), Kind::Int32 | Kind::Int64 | Kind::IntOrString);
    if !integer || !number.is_f64() {
        return None;
    }
    number.as_f64().and_then(whole).map(Number::from)
}

/// Whether a value is a quantity, written as a string or as a bare number.
pub(super) fn is_quantity(value: &Value) -> bool {
    match value {
        Value::String(text) => text.parse::<Quantity>().is_ok(),
        Value::Number(number) => quantity(number).is_some(),
        _ => false,
    }
}

/// The quantity that a bare number stands for.
fn quantity(number: &Number) -> Option<Quantity> {
    let integer = number
        .as_f64()
        .filter(|_| number.is_f64())
        .and_then(whole)
        .map(|n| n.to_string());
    integer.unwrap_or_else(|| number.to_string()).parse().ok()
}

struct Fitter<'p> {
    base: &'p Path,
    floats: Floats,
    /// Where the value is, below `base`.
    name: String,
    errors: ErrorList,
}

impl Fitter<'_> {
    fn walk(&mut self, value: &mut Value, schema: Option<Schema<'_>>) {
        match value {
            Value::Number(number) if schema.is_some_and(|s| s.kind() == Kind::Quantity) => {
                match quantity(number) {
                    Some(quantity) => *value = Value::String(quantity.to_string()),
                    None => {
                        let got = number.to_string();
                        self.wrong("quantity", got);
                    }
                }
            }
            Value::Number(number) => {
                let negative_zero = number
                    .as_f64()
                    .is_some_and(|n| n == 0.0 && n.is_sign_negative());
                if negative_zero {
                    *number = Number::from(0);
                }
                if let Some(schema) = schema {
                    self.integer(number, schema);
                }
            }
            Value::Array(items) => {
                let schema = schema.and_then(Schema::items);
                let base = self.name.len();
                for (i, item) in items.iter_mut().enumerate() {
                    self.name.push_str(&format!("[{i}]"));
                    self.walk(item, schema);
                    self.name.truncate(base);
                }
            }
            Value::Object(object) => {
                let embedded = schema.is_some_and(Schema::embedded_resource);
                let base = self.name.len();
                for (key, child) in object.iter_mut() {
                    let schema = if embedded && key == "metadata" {
                        object_meta()
                    } else {
                        schema.and_then(|schema| schema.child(key))
                    };
                    if base != 0 {
                        self.name.push('.');
                    }
                    self.name.push_str(key);
                    self.walk(child, schema);
                    self.name.truncate(base);
                }
            }
            _ => {}
        }
    }

    fn integer(&mut self, number: &mut Number, schema: Schema<'_>) {
        let (expected, wide) = match schema.kind() {
            Kind::Int32 => ("int32", false),
            Kind::Int64 => ("int64", true),
            Kind::IntOrString => ("int32 or string", false),
            _ => return,
        };
        if self.floats == Floats::Converted
            && let Some(integer) = converted(number, schema)
        {
            *number = integer;
        }
        if number.as_i64().is_none_or(|n| !wide && !fits_i32(n)) {
            self.wrong(expected, number.to_string());
        }
    }

    fn wrong(&mut self, expected: &str, got: String) {
        if self.errors.is_full() {
            return;
        }
        let at = if self.name.is_empty() {
            self.base.clone()
        } else {
            self.base.child(&self.name)
        };
        let detail = format!("{} in body must be of type {expected}: {got:?}", self.name);
        self.errors.push(Error::type_invalid(&at, got, detail));
    }
}

/// The path of the first value that `schema` declares another JSON type for, of an
/// integer out of the range of its format, or of a quantity that is none. A null field is
/// one that is left out; a null in a list is a value.
///
/// A reader that asks such a value for what it should be finds nothing, as if it were not
/// there. What is judged by its fields is checked with this first.
#[must_use]
pub fn find_untyped(value: &Value, schema: Schema<'_>) -> Option<String> {
    if value.is_null() {
        return None;
    }
    untyped(value, schema).map(|path| match path.strip_prefix('.') {
        Some(path) => path.to_owned(),
        None => path,
    })
}

fn untyped(value: &Value, schema: Schema<'_>) -> Option<String> {
    let typed = match schema.kind() {
        Kind::Bool => value.is_boolean(),
        Kind::Int32 => value.as_i64().is_some_and(fits_i32),
        Kind::Int64 => value.as_i64().is_some(),
        Kind::IntOrString => value.is_string() || value.as_i64().is_some_and(fits_i32),
        Kind::Double => value.is_number(),
        Kind::Quantity => is_quantity(value),
        Kind::String | Kind::Bytes | Kind::Time | Kind::MicroTime => value.is_string(),
        Kind::Struct | Kind::Map | Kind::RawExtension => value.is_object(),
        Kind::List => value.is_array(),
        Kind::Untyped
        | Kind::Any
        | Kind::SchemaOrBool
        | Kind::SchemaOrArray
        | Kind::SchemaOrStringArray => true,
    };
    if !typed {
        return Some(String::new());
    }
    match value {
        Value::Array(items) => {
            let schema = schema.items()?;
            items
                .iter()
                .enumerate()
                .find_map(|(i, item)| untyped(item, schema).map(|below| format!("[{i}]{below}")))
        }
        Value::Object(object) => object
            .iter()
            .filter(|(_, child)| !child.is_null())
            .find_map(|(key, child)| {
                untyped(child, schema.child(key)?).map(|below| format!(".{key}{below}"))
            }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::{OwnedSchema, Tables};
    use super::*;

    fn read(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn deployment() -> Schema<'static> {
        Tables::builtin().kind("apps", "v1", "Deployment").unwrap()
    }

    /// What `text` becomes as an int32, an int64 and an integer or string of the pod
    /// template of a Deployment, `None` where it is an error.
    fn fitted(text: &str, floats: Floats) -> [Option<Value>; 3] {
        [
            (r#""ports": [{"hostPort": HERE}]"#, "/ports/0/hostPort"),
            (
                r#""securityContext": {"runAsUser": HERE}"#,
                "/securityContext/runAsUser",
            ),
            (
                r#""livenessProbe": {"httpGet": {"port": HERE}}"#,
                "/livenessProbe/httpGet/port",
            ),
        ]
        .map(|(field, pointer)| {
            let container = read(&format!("{{{}}}", field.replace("HERE", text)));
            let mut object = json!({"spec": {"template": {"spec": {"containers": [container]}}}});
            let errors = fit_numbers(&mut object, deployment(), &Path::default(), floats);
            let value = object
                .pointer(&format!("/spec/template/spec/containers/0{pointer}"))
                .cloned();
            value.filter(|_| errors.is_empty())
        })
    }

    #[test]
    fn a_number_is_an_integer_in_range_or_an_error() {
        let all = |n: i64| [Some(json!(n)), Some(json!(n)), Some(json!(n))];
        let wide = |n: i64| [None, Some(json!(n)), None];
        let none = || [None, None, None];
        for (text, refused, converted) in [
            ("80", all(80), all(80)),
            ("80.0", none(), all(80)),
            ("8e1", none(), all(80)),
            ("0.0", none(), all(0)),
            ("-0", all(0), all(0)),
            ("-5.0", none(), all(-5)),
            ("99999.0", none(), all(99_999)),
            ("80.5", none(), none()),
            ("80.00000001", none(), none()),
            ("1e300", none(), none()),
            ("9223372036854775808", none(), none()),
            ("2147483648", wide(2_147_483_648), wide(2_147_483_648)),
            ("2147483648.0", none(), wide(2_147_483_648)),
        ] {
            assert_eq!(fitted(text, Floats::Refused), refused, "{text}");
            assert_eq!(fitted(text, Floats::Converted), converted, "{text}");
        }
        assert_eq!(fitted("\"80\"", Floats::Refused)[2], Some(json!("80")));
    }

    #[test]
    fn a_quantity_is_a_string() {
        let claim = Tables::builtin()
            .kind("", "v1", "PersistentVolumeClaim")
            .unwrap();
        for (text, stored) in [
            ("107374182400", "107374182400"),
            ("1000", "1k"),
            ("1000.0", "1k"),
            ("0.5", "500m"),
            ("-0", "0"),
            ("-1", "-1"),
            ("\"100Gi\"", "100Gi"),
        ] {
            let mut object = read(&format!(
                r#"{{"spec": {{"resources": {{"requests": {{"storage": {text}}}}}}}}}"#
            ));
            let errors = fit_numbers(&mut object, claim, &Path::default(), Floats::Refused);
            assert!(errors.is_empty(), "{text}");
            let storage = &object["spec"]["resources"]["requests"]["storage"];
            assert_eq!(*storage, json!(stored), "{text}");
        }
    }

    #[test]
    fn the_error_names_the_field_and_what_it_holds() {
        let mut object = read(r#"{"spec": {"replicas": 3.0}}"#);
        let errors = fit_numbers(&mut object, deployment(), &Path::default(), Floats::Refused);
        let texts: Vec<String> = errors.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts,
            [
                r#"spec.replicas: Invalid value: "3.0": spec.replicas in body must be of type int32: "3.0""#
            ]
        );
    }

    #[test]
    fn a_negative_zero_is_zero_where_nothing_declares_it() {
        let schema = OwnedSchema::from_openapi(&json!({
            "type": "object", "x-kubernetes-preserve-unknown-fields": true,
        }))
        .unwrap();
        let mut object = read(r#"{"a": [-0, {"b": -0}], "c": 1.0}"#);
        let errors = fit_numbers(
            &mut object,
            schema.root(),
            &Path::default(),
            Floats::Refused,
        );
        assert!(errors.is_empty());
        assert_eq!(object, json!({"a": [0, {"b": 0}], "c": 1.0}));
    }

    #[test]
    fn the_metadata_of_an_embedded_resource_is_object_metadata() {
        let schema = OwnedSchema::from_openapi(&json!({
            "type": "object", "properties": {"pod": {
                "type": "object",
                "x-kubernetes-embedded-resource": true,
                "x-kubernetes-preserve-unknown-fields": true,
            }},
        }))
        .unwrap();
        let mut object = read(r#"{"pod": {"metadata": {"generation": 2.0}}}"#);
        let errors = fit_numbers(
            &mut object,
            schema.root(),
            &Path::default(),
            Floats::Converted,
        );
        assert!(errors.is_empty());
        assert_eq!(object["pod"]["metadata"]["generation"], json!(2));
    }

    #[test]
    fn a_value_of_another_type_is_found() {
        let pod = Tables::builtin().kind("", "v1", "Pod").unwrap();
        let found = |spec: &str| find_untyped(&json!({"spec": read(spec)}), pod);
        for (spec, path) in [
            (r#"{"hostNetwork": "true"}"#, "spec.hostNetwork"),
            (r#"{"nodeName": 5}"#, "spec.nodeName"),
            (r#"{"containers": {}}"#, "spec.containers"),
            (r#"{"containers": [null]}"#, "spec.containers[0]"),
            (
                r#"{"containers": [{}, {"ports": [{"hostPort": 80.0}]}]}"#,
                "spec.containers[1].ports[0].hostPort",
            ),
            (
                r#"{"containers": [{"ports": [{"hostPort": 2147483648}]}]}"#,
                "spec.containers[0].ports[0].hostPort",
            ),
            (
                r#"{"securityContext": {"runAsUser": -0}}"#,
                "spec.securityContext.runAsUser",
            ),
            (
                r#"{"containers": [{"resources": {"limits": {"cpu": true}}}]}"#,
                "spec.containers[0].resources.limits.cpu",
            ),
            (
                r#"{"containers": [{"resources": {"limits": {"cpu": "much"}}}]}"#,
                "spec.containers[0].resources.limits.cpu",
            ),
        ] {
            assert_eq!(found(spec).as_deref(), Some(path), "{spec}");
        }
        for spec in [
            r#"{"hostNetwork": null, "containers": []}"#,
            r#"{"containers": [{"resources": {"limits": {"cpu": 2, "memory": "1Gi"}}}]}"#,
            r#"{"securityContext": {"runAsUser": 2147483648}, "unknown": 1.5}"#,
        ] {
            assert_eq!(found(spec), None, "{spec}");
        }
    }
}
